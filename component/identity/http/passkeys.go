package http

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// POST /passkeys/find and POST /passkeys/remove, and what a touch begun for a person's
// passkeys leads to
//
// On the page at /passkeys (component/identity/web) a person sees which passkeys let them in
// here, and removes one that they no longer have. The owner of the instance finds somebody
// else's there by their address, and removes any of those. It works as the page of a person's
// connections does (assistant_connections.go): the touch says who they are and is no sign-in,
// the ticket that it leaves does the rest for five minutes, and every request asks again
// whether the person is active. It is there without assistants too.
//
// THE ENGINE SAYS WHO MAY REMOVE WHICH, in the write that removes it, and ends there what was
// opened with it (component/memql, passkey_removal.go). That write leaves passkey_removed on
// the audit log. Each refusal is another entry, passkeys_refused, with its reason.

// forPasskeys is the purpose of a touch, and of the ticket it leaves, that shows a person
// their passkeys and lets them remove one.
const forPasskeys = "passkeys"

// PasskeyView is one passkey that lets somebody in, as the page shows it.
type PasskeyView struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Person   string `json:"person,omitempty"`   // whose it is, when somebody else's were asked for
	Since    string `json:"since"`              // when it was added, RFC 3339
	LastUsed string `json:"lastUsed,omitempty"` // when it was last touched, RFC 3339; absent when it never was
	Touched  bool   `json:"touched,omitempty"`  // the page was opened with this one
}

// PasskeysRequest is the JSON body of both: the ticket that login/finish gave, the address of
// the person whose passkeys they are, or none for one's own, and the passkey to remove.
type PasskeysRequest struct {
	Ticket    string `json:"ticket"`
	Address   string `json:"address,omitempty"`
	PasskeyId string `json:"passkeyId,omitempty"`
}

// showPasskeys fills in an answer what the page shows of the passkeys that a person asks for.
func (s *Server) showPasskeys(ctx context.Context, by identity.ConnectTicketRow, address string, answer *WebAuthnLoginFinishResponse) *connectRefusal {
	asked, refused := s.passkeysAsked(ctx, by.UserId, address)
	if refused != nil {
		return refused
	}
	answer.AnybodysPasskeys = asked.anybodys
	answer.Passkeys = []PasskeyView{} // and not nil, which would leave the list out of the answer
	for _, row := range asked.rows {
		if !row.Active {
			continue
		}
		view := PasskeyView{ID: memqlengine.BareShortId(row.ID), Label: row.Label, Person: asked.names[row.UserId], Since: timeShown(row.CreatedAt),
			Touched: memqlengine.BareShortId(row.ID) == memqlengine.BareShortId(by.IdentityId)}
		if !row.LastUsedAt.IsZero() {
			view.LastUsed = timeShown(row.LastUsedAt)
		}
		answer.Passkeys = append(answer.Passkeys, view)
	}
	return nil
}

// passkeysAsked is what somebody may ask for on the page: every passkey of theirs, removed
// ones too, or of whoever has an address.
type passkeysAsked struct {
	rows     []webauthn.Row
	names    map[string]string // each person's name, by their id, when they are somebody else's
	anybodys bool              // whether whoever asks is the owner of the instance
}

// passkeysAsked reads them as they are stored now.
//
// A LIST THAT CANNOT BE READ IS NOT AN EMPTY ONE, which would tell a person that no passkey
// lets anybody in as them. It fails the request.
func (s *Server) passkeysAsked(ctx context.Context, by, address string) (asked passkeysAsked, refused *connectRefusal) {
	ctx = memqlengine.ContextWithFreshRead(ctx)
	unread := func(err error) (passkeysAsked, *connectRefusal) {
		return passkeysAsked{}, connectFailed("lookup_failed", "the passkeys cannot be read", err)
	}
	asker, err := s.Store.LookupUserById(ctx, by)
	if err != nil {
		return unread(err)
	}
	if asker == nil || !asker.Active {
		return passkeysAsked{}, personInactive()
	}
	asked.anybodys = asker.Role == string(auth.RoleOwner)
	people := []*identity.UserRow{asker}
	if address = strings.TrimSpace(address); address != "" {
		if !asked.anybodys {
			return passkeysAsked{}, passkeyRefused(memqlengine.ErrPasskeyOfAnother)
		}
		if people, err = s.Store.UsersByEmailIncludingInactive(ctx, address); err != nil {
			return unread(err)
		}
		if len(people) == 0 {
			return passkeysAsked{}, &connectRefusal{status: http.StatusNotFound, code: "unknown_person", diagnosis: "nobody here has this address"}
		}
		asked.names = map[string]string{}
	}
	store := webauthn.Store{Engine: s.Store.Engine, Logger: s.Logger}
	for _, person := range people {
		theirs, err := store.ListForSelf(auth.ContextWithUserActor(ctx, person.ID))
		if err != nil {
			return unread(err)
		}
		for i := range theirs {
			theirs[i].UserId = person.ID
		}
		asked.rows = append(asked.rows, theirs...)
		if asked.names != nil {
			asked.names[person.ID] = personName(person)
		}
	}
	return asked, nil
}

// handleFindPasskeys shows the owner of the instance the passkeys of whoever has an address.
func (s *Server) handleFindPasskeys(w http.ResponseWriter, r *http.Request) {
	s.answerPasskeys(w, r, func(*http.Request, identity.ConnectTicketRow, PasskeysRequest) (bool, *connectRefusal) {
		return false, nil
	})
}

// handleRemovePasskey removes a passkey, and answers with the ones that are left.
func (s *Server) handleRemovePasskey(w http.ResponseWriter, r *http.Request) {
	s.answerPasskeys(w, r, s.removePasskey)
}

// answerPasskeys is a request that brings a ticket: it does what was asked, which says whether
// every sign-in of somebody ended with it, and shows the passkeys as they are then.
func (s *Server) answerPasskeys(w http.ResponseWriter, r *http.Request, does func(*http.Request, identity.ConnectTicketRow, PasskeysRequest) (everySignIn bool, refused *connectRefusal)) {
	var body PasskeysRequest
	if !s.admitTicketRequest(w, r, &body) {
		return
	}
	// The person may close the page right after they pressed "Remove". It is removed all the same.
	r, cancel := toItsEnd(r)
	defer cancel()
	ticket, refused := s.presentedTicket(r, body.Ticket, forPasskeys)
	if ticket == nil {
		ticket = &identity.ConnectTicketRow{}
	}
	answer := WebAuthnLoginFinishResponse{Success: true}
	if refused == nil {
		answer.EverySignInEnded, refused = does(r, *ticket, body)
	}
	if refused == nil {
		refused = s.showPasskeys(r.Context(), *ticket, body.Address, &answer)
	}
	if refused != nil {
		s.refusePasskeys(w, r, *ticket, refused)
		return
	}
	writeConnectAnswer(w, answer)
}

// removePasskey removes one of the passkeys that the page shows for this request.
func (s *Server) removePasskey(r *http.Request, by identity.ConnectTicketRow, body PasskeysRequest) (everySignIn bool, refused *connectRefusal) {
	asked, refused := s.passkeysAsked(r.Context(), by.UserId, body.Address)
	if refused != nil {
		return false, refused
	}
	at := slices.IndexFunc(asked.rows, func(row webauthn.Row) bool {
		return memqlengine.BareShortId(row.ID) == memqlengine.BareShortId(strings.TrimSpace(body.PasskeyId))
	})
	if at < 0 {
		return false, passkeyRefused(memqlengine.ErrNoSuchPasskey)
	}
	// One that somebody else removed a moment ago is what the person asked for, and no failure.
	removed, err := s.Store.RemovePasskey(r.Context(), memqlengine.PasskeyRemoval{
		PasskeyID: asked.rows[at].ID, Person: asked.rows[at].UserId, By: by.UserId, Ways: s.waysIn(),
		SourceIP: clientIP(r), UserAgent: r.UserAgent(),
	})
	if refusal := (*memqlengine.BuiltinRefusal)(nil); errors.As(err, &refusal) {
		refused = passkeyRefused(refusal)
	} else if err != nil {
		refused = connectFailed("persist_failed", "the passkey could not be removed", err)
	}
	if refused != nil {
		refused.detail = map[string]any{"passkeyId": asked.rows[at].ID}
	}
	return removed.EverySignIn, refused
}

// passkeyRefused is the engine's refusal for the page.
func passkeyRefused(refusal *memqlengine.BuiltinRefusal) *connectRefusal {
	status := map[string]int{
		memqlengine.ErrNoSuchPasskey.Code:    http.StatusNotFound,
		memqlengine.ErrPasskeyOfAnother.Code: http.StatusForbidden,
	}[refusal.Code]
	if status == 0 {
		status = http.StatusConflict
	}
	return &connectRefusal{status: status, code: refusal.Code, diagnosis: refusal.Sentence}
}

// waysIn is what lets people in here besides a passkey.
func (s *Server) waysIn() memqlengine.WaysIn {
	return memqlengine.WaysIn{Letters: s.sendsSignInEmails(), Directory: s.oidcEnabled() && !s.Cfg.LocalPasskeyOnly()}
}

// refusePasskeys answers a request that is shown no passkeys, or removes none, and writes why.
func (s *Server) refusePasskeys(w http.ResponseWriter, r *http.Request, by identity.ConnectTicketRow, refused *connectRefusal) {
	s.refuse(w, r, refused, identity.AuditEvent{
		Category: identity.AuditCategoryAuth, Action: "passkeys_refused", Outcome: identity.AuditOutcomeBlocked,
		ActorUserId: by.UserId, ActorIdentity: by.IdentityId, TargetType: "user", TargetId: by.UserId,
	})
}
