package http

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// POST /master-key/state and POST /master-key/start, and what a touch begun for the
// instance's master key leads to
//
// Every secret the instance stores is sealed with one key. On the page at /master-key
// (component/identity/web) an owner has all of them sealed again under another one:
// they touch their passkey, are shown where that stands, start it, and watch it end.
// What does the work is behind MasterKey. Here is who may ask for it. So:
//
//   - WHOEVER IS NO OWNER IS NOT TOLD SO. They are answered as somebody is whose
//     passkey nobody registered here, and so the page is no way to find out who is an
//     owner. Where it stands is not even looked up for them: that takes a while, and
//     the time would tell. Why they were refused is on the audit trail.
//   - EVERY REQUEST ASKS AGAIN whether its person is active and an owner, and goes by
//     their row as it is at that moment.
//   - IT IS NO SIGN-IN. The touch makes no code, starts no session and sets no cookie.
//     It counts only on the page that says what it is for, which is on the host where
//     the instance's own people sign in and on no other: this key is no account's
//     business.
//   - NO KEY COMES THIS WAY, not in and not out. Both are in the settings of the
//     nodes, and all that is said of one is its mark.
//
// A start is one event on the audit trail, master_key_replacement_started, and each
// refusal another, master_key_replacement_refused, with its reason. The node that
// comes to the end writes that one. Neither they nor the log name a ticket. A start
// that has begun nothing is no event. Its answer says so, and which nodes are in the
// way: where it stands reads as if all were well when a backup has come back.

// forMasterKey is the purpose of a touch, and of the ticket it leaves, that shows an
// owner where replacing the master key stands and lets them start it.
const forMasterKey = "master-key"

// masterKeyTicketTTL is how long that ticket asks where it stands, so that somebody
// can watch the work end. It starts the work for no longer than any other ticket
// works (identity.ConnectTicketTTL).
const masterKeyTicketTTL = time.Hour

// masterKeyAsksPerMinute is how often one person may ask. The page asks every five
// seconds while the work goes on, and may be open in five windows.
const masterKeyAsksPerMinute = 60

// MasterKey is this node's part in replacing the instance's master key.
type MasterKey interface {
	// Status is where that stands, in the form in which everybody who asks is told.
	Status(ctx context.Context) (any, error)
	// Start begins to replace the key in the name of a person. That nothing begins,
	// because it cannot yet or has begun already, is no error. On a node that holds
	// one key it is ErrNoSecondKey.
	Start(ctx context.Context, by string) (MasterKeyStart, error)
}

// MasterKeyStart is what came of a start: the marks of the key that goes and of the
// one that takes its place, or neither when nothing has begun. WaitsFor is then the
// nodes that have to hold both keys first, if there are any, in Status's form.
type MasterKeyStart struct {
	From, To string
	WaitsFor any
}

// NothingBegan is what the page is told of a start that has begun nothing.
type NothingBegan struct {
	WaitsFor any `json:"waitsFor"`
}

// ErrNoSecondKey is a node that holds one key, and so has none to put in its place.
var ErrNoSecondKey = errors.New("this node holds one key, and replacing it takes two")

var errNoMasterKey = errors.New("this node has no part in replacing the master key")

// MasterKeyRequest is the JSON body for POST /master-key/state and for
// POST /master-key/start: the ticket that login/finish gave.
type MasterKeyRequest struct {
	Ticket string `json:"ticket"`
}

// onInstancesHost reports whether a request came to the host where the instance's own
// people sign in.
func (s *Server) onInstancesHost(r *http.Request) bool {
	return webauthn.OnHost(webauthn.SignInOrigin(s.Cfg.BaseURL, ""), r.Host)
}

// beginsFor reports whether a touch may begin for a purpose, on the host a request
// came to: for a person's connections where the instance accepts an assistant, and for
// the master key on the instance's own host.
func (s *Server) beginsFor(r *http.Request, purpose string) bool {
	switch purpose {
	case forConnections:
		return s.Cfg.AssistantsOn()
	case forMasterKey:
		return s.onInstancesHost(r)
	}
	return false
}

// ofMasterKeyPage serves a request of the page on the page's own host. Any other
// answers as to a path that nobody serves, as it does to the page itself.
func (s *Server) ofMasterKeyPage(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.onInstancesHost(r) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	}
}

// finishMasterKey is what handleWebAuthnLoginFinish does with a verified touch that was
// begun for the master key. It answers an owner with where replacing it stands, and
// with the ticket that asks again and starts it.
func (s *Server) finishMasterKey(w http.ResponseWriter, r *http.Request, store *webauthn.Store, asserted *webauthn.AssertedLogin) {
	by := identity.ConnectTicketRow{Purpose: forMasterKey, UserId: asserted.Row.UserId, IdentityId: asserted.Row.ID}
	page := ""
	if s.onInstancesHost(r) {
		page, _ = s.signInPage(r) // which is never in doubt on this host
	}
	if refused := touchedElsewhere(asserted, page); refused != nil {
		s.refuseMasterKey(w, r, by, asAStranger(refused))
		return
	}
	var ok bool
	if by.UserId, ok = s.personOfTouch(w, r, asserted); !ok {
		return
	}
	answer := WebAuthnLoginFinishResponse{Success: true}
	refused := s.stillOwner(r.Context(), by.UserId)
	if refused == nil {
		answer.MasterKey, refused = s.masterKeyStands(r.Context())
	}
	if refused == nil {
		answer.Ticket, refused = s.newTicket(r, by, masterKeyTicketTTL)
	}
	if refused != nil {
		s.refuseMasterKey(w, r, by, refused)
		return
	}
	s.recordTouch(r, store, asserted, s.now())
	writeConnectAnswer(w, answer)
}

// handleMasterKeyState tells a ticket's person where replacing the master key stands.
//
// A TICKET THAT DOES NOT WORK COUNTS FOR ITS ADDRESS AS A TOUCH DOES. So nobody can
// fill the trail with made-up ones, or have the node look for them all day. Whoever
// watches asks far more often than that budget allows. But that their ticket works is
// known only once it is read, so each request is counted first and given back then.
func (s *Server) handleMasterKeyState(w http.ResponseWriter, r *http.Request) {
	var body MasterKeyRequest
	if !s.admitTicketRequest(w, r, &body) {
		return
	}
	ticket, refused := s.presentedTicket(r, body.Ticket, forMasterKey)
	if ticket == nil {
		ticket = &identity.ConnectTicketRow{}
	}
	if refused == nil {
		refused = s.stillOwner(r.Context(), ticket.UserId)
	}
	switch {
	case refused == nil:
		passkeyLoginLimiter(s).GiveBack(clientIP(r))
		if !s.withinBudget(w, r, masterKeyLimiter(s), ticket.UserId, "it was asked too often where replacing the master key stands") {
			return
		}
	case refused.err == nil:
		s.refuseMasterKey(w, r, *ticket, refused)
		return
	}
	s.answerMasterKey(w, r, nil, refused)
}

// handleMasterKeyStart begins to replace the master key for a ticket's person, and
// answers with where that stands then.
func (s *Server) handleMasterKeyStart(w http.ResponseWriter, r *http.Request) {
	var body MasterKeyRequest
	if !s.admitTicketRequest(w, r, &body) {
		return
	}
	// The person may close the page right after they pressed the button. What began then
	// is on the trail all the same.
	r, cancel := toItsEnd(r)
	defer cancel()
	ticket, refused := s.presentedTicket(r, body.Ticket, forMasterKey)
	if ticket == nil {
		ticket = &identity.ConnectTicketRow{}
	}
	if refused == nil && !s.now().Before(ticket.ExpiresAt.Add(identity.ConnectTicketTTL-masterKeyTicketTTL)) {
		refused = ticketRefused("ticket_expired")
	}
	if refused == nil {
		refused = s.stillOwner(r.Context(), ticket.UserId)
	}
	var nothing *NothingBegan
	if refused == nil {
		nothing, refused = s.startMasterKey(r, *ticket)
	}
	if refused != nil {
		s.refuseMasterKey(w, r, *ticket, refused)
		return
	}
	s.answerMasterKey(w, r, nothing, nil)
}

// startMasterKey begins to replace the key in the name of a ticket's person, or says
// that nothing has begun.
func (s *Server) startMasterKey(r *http.Request, by identity.ConnectTicketRow) (*NothingBegan, *connectRefusal) {
	var began MasterKeyStart
	err := errNoMasterKey
	if s.MasterKey != nil {
		began, err = s.MasterKey.Start(r.Context(), by.UserId)
	}
	switch {
	case errors.Is(err, ErrNoSecondKey):
		return nil, &connectRefusal{status: http.StatusConflict, code: "no_second_key", diagnosis: ErrNoSecondKey.Error()}
	case err != nil:
		return nil, connectFailed("persist_failed", "replacing the master key could not begin", err)
	case began.From == "" && began.To == "":
		return &NothingBegan{WaitsFor: began.WaitsFor}, nil
	}
	s.audit(r, identity.AuditEvent{
		Category: identity.AuditCategoryConfiguration, Action: "master_key_replacement_started", Outcome: identity.AuditOutcomeSuccess,
		ActorUserId: by.UserId, ActorIdentity: by.IdentityId,
		Detail: map[string]any{"from": began.From, "to": began.To},
	})
	return nil, nil
}

// masterKeyStands is where replacing the master key stands.
//
// WHAT CANNOT BE READ IS NO STATE. It fails the request. An answer that there is one
// key, or that all is done, could have somebody throw away the key they need.
func (s *Server) masterKeyStands(ctx context.Context) (any, *connectRefusal) {
	var is any
	err := errNoMasterKey
	if s.MasterKey != nil {
		is, err = s.MasterKey.Status(ctx)
	}
	if err != nil {
		return nil, connectFailed("lookup_failed", "it cannot be told where replacing the master key stands", err)
	}
	return is, nil
}

// answerMasterKey tells an owner where it stands, and of a start that has begun
// nothing, unless something has failed before.
//
// THAT IT CANNOT BE TOLD IS ON THE LOG ALONE. A page that watches asks every five
// seconds for up to an hour, and nothing is ever taken off the trail.
func (s *Server) answerMasterKey(w http.ResponseWriter, r *http.Request, nothing *NothingBegan, failed *connectRefusal) {
	answer := WebAuthnLoginFinishResponse{Success: true, NothingBegan: nothing}
	if failed == nil {
		answer.MasterKey, failed = s.masterKeyStands(r.Context())
	}
	if failed != nil {
		s.writeCodedError(w, r, failed.status, failed.code, failed.diagnosis, "error", failed.err.Error())
		return
	}
	writeConnectAnswer(w, answer)
}

// stillOwner refuses everybody but an active owner of the instance. One may have been
// switched off since their touch, or given another role.
func (s *Server) stillOwner(ctx context.Context, person string) *connectRefusal {
	row, err := s.Store.LookupUserById(memqlengine.ContextWithFreshRead(ctx), person)
	switch {
	case err != nil:
		return connectFailed("lookup_failed", "the person cannot be read", err)
	case row == nil || !row.Active:
		return asAStranger(&connectRefusal{code: "person_inactive", diagnosis: "the person is not active"})
	case row.Role != string(auth.RoleOwner):
		return asAStranger(&connectRefusal{code: "not_an_owner", diagnosis: "the person is no owner of the instance"})
	}
	return nil
}

// asAStranger is a refusal that is answered as a passkey is that nobody registered
// here. On the trail it is what it was.
func asAStranger(refused *connectRefusal) *connectRefusal {
	status, code := passkeyLoginErrorCode(webauthn.ErrCredentialUnknown)
	return &connectRefusal{status: status, code: code, reason: refused.code, diagnosis: refused.diagnosis, detail: refused.detail}
}

// refuseMasterKey answers a request that is told nothing and starts nothing, and
// writes why.
func (s *Server) refuseMasterKey(w http.ResponseWriter, r *http.Request, by identity.ConnectTicketRow, refused *connectRefusal) {
	s.refuse(w, r, refused, identity.AuditEvent{
		Category: identity.AuditCategoryConfiguration, Action: "master_key_replacement_refused", Outcome: identity.AuditOutcomeBlocked,
		ActorUserId: by.UserId, ActorIdentity: by.IdentityId, TargetType: "user", TargetId: by.UserId,
	})
}

// masterKeyLimiter counts how often each person asked where it stands. Two who watch
// from one address do not count for each other.
func masterKeyLimiter(s *Server) *abuse.IPRateLimiter {
	s.masterKeyLimiterOnce.Do(func() {
		s.masterKeyLimiter = abuse.NewRateLimiter(masterKeyAsksPerMinute, time.Minute, s.Logger)
	})
	return s.masterKeyLimiter
}
