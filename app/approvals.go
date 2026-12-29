package app

// approvals.go -- what an app asks a person to approve with a touch of their
// passkey, on a page of the sign-in node. ASSISTANT_DOOR.md is its page.
//
// The two nodes meet in the row of a request (component/identity/approval_store.go).
// This one writes what is asked, and takes the approval. The sign-in node shows
// it, and writes the person's answer (component/identity/http/approvals.go).

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	memqlgrpc "github.com/MemQL/Engine/component/grpc"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/identity/web"
	"github.com/MemQL/Engine/component/identity/webauthn"
	"github.com/MemQL/Engine/component/memql"
)

// ApprovalAsk is what a person is asked to approve.
type ApprovalAsk struct {
	Says    string   // what the person approves, at most 300 characters
	Details []string // at most 60 lines of at most 120 characters
	Digest  string   // hex SHA-256 of exactly what is to be done
	Subject string   // the task, such as "notices.noticeAnswer", for the audit trail
	Number  string   // six digits that a device shows and the person types, or ""
}

const (
	mostSaysCharacters   = 300
	mostDetails          = identity.MostApprovalLines
	mostDetailCharacters = identity.MostApprovalLineCharacters
)

var (
	approvalDigest = regexp.MustCompile(`\A[0-9a-f]{64}\z`)
	approvalNumber = regexp.MustCompile(`\A([0-9]{6})?\z`)
)

// PendingApproval is a request that waits for a person.
type PendingApproval struct {
	ID string
	// URL is the page on which the person answers, https://<sign-in host>/approve?request=<ID>.
	URL     string
	Expires time.Time
}

// ApprovalState is what became of a request.
type ApprovalState string

const (
	// ApprovalWaiting: nobody has answered yet.
	ApprovalWaiting ApprovalState = "waiting"
	// ApprovalApproved: a person approved it, and this answer uses it up.
	ApprovalApproved ApprovalState = "approved"
	// ApprovalDeclined: a person declined it.
	ApprovalDeclined ApprovalState = "declined"
	// ApprovalEnded: there is nothing here to go by, and never will be.
	ApprovalEnded ApprovalState = "ended"
)

// Approvals asks people to approve what an app is about to do.
type Approvals struct {
	app *App
	// actor is what the rows are written as: the app, and no person.
	actor string
}

// errNotOfAnAssistant is for a request that did not come in at the door.
var errNotOfAnAssistant = errors.New("the request is not one of an assistant that the door let in, so there is nobody to ask")

// Approvals is what an app asks for approvals with, on the API node and on an app's
// own node alike. It is an error where the instance has no page for a person to
// answer on.
//
// Ask and Take are for a request that came in at the door, which the API node alone
// has. On an app's own node they refuse every request.
func (w *Wiring) Approvals() (*Approvals, error) {
	if err := w.open("Approvals asked for"); err != nil {
		return nil, err
	}
	if err := w.app.checkApprovalPage(); err != nil {
		return nil, fmt.Errorf("app %s: nobody can be asked to approve anything: %w", w.name, err)
	}
	return &Approvals{app: w.app, actor: "system:app:" + w.name}, nil
}

// checkApprovalPage says why the sign-in node has no page for a request, as far as
// this node can tell. The page is there while the instance accepts assistants, and the
// address of their door is what every node can read of that. An app's own node has no
// door and reads the address for this alone, so a wrong one does not stop the node.
func (a *App) checkApprovalPage() error {
	if a.authDisabled {
		return errors.New("authentication is switched off")
	}
	on := a.assistantDoor != nil
	if a.appNode {
		door, err := identity.AssistantDoorURLFromEnv()
		if err != nil {
			return err
		}
		on = door != ""
	}
	if !on {
		return errors.New(assistantDoorSetting + " is not set")
	}
	return nil
}

// checkInvitationPage says why the sign-in node has no page for the link of an invitation,
// as far as this node can tell. Whoever is invited has only that link, so this asks all that
// the node asks before it mounts its pages (web.On), with the settings of this one. Where
// people sign in is asked again for every link, and may come from the instance's settings.
func (a *App) checkInvitationPage() error {
	if err := a.checkApprovalPage(); err != nil {
		return err
	}
	cfg, err := identity.AssistantSettingsFromEnv()
	if err != nil {
		return err
	}
	if !cfg.AssistantsOn() {
		return errors.New("MEMQL_ASSISTANT_CLIENTS names no assistant")
	}
	if cfg.BaseURL = strings.TrimSpace(os.Getenv("MEMQL_IDENTITY_BASE_URL")); cfg.BaseURL != "" && !web.On(cfg) {
		return errors.New("MEMQL_IDENTITY_BASE_URL is no web address")
	}
	return nil
}

// atTheDoor is the assistant a request is of and the door it came in at. Both are what
// the door's check found. A request that has only one of them did not come in there.
func atTheDoor(r *http.Request) (Assistant, doorway, error) {
	who, ok := AssistantFrom(r.Context())
	door, at := doorwayOf(r)
	if !ok || !at {
		return Assistant{}, doorway{}, errNotOfAnAssistant
	}
	return who, door, nil
}

// Ask makes a request for the person, the account and the session of the
// assistant whose request r is. Nobody else can approve it, and no other session
// can take it.
//
// The page is on the sign-in host of the door that r came in at. A passkey belongs
// to one host, and it was there that the person touched theirs to connect this
// assistant.
func (a *Approvals) Ask(r *http.Request, ask ApprovalAsk) (PendingApproval, error) {
	who, door, err := atTheDoor(r)
	if err != nil {
		return PendingApproval{}, err
	}
	ctx, store, err := a.rows(r.Context())
	if err != nil {
		return PendingApproval{}, err
	}
	connection, err := store.LookupAuthSessionById(ctx, who.SessionID)
	if err != nil {
		return PendingApproval{}, err
	}
	if connection == nil {
		return PendingApproval{}, errNotOfAnAssistant
	}
	return a.ask(ctx, store, door.reservedName, ask, identity.ApprovalRequestRow{
		// The name that the person's page of connections has for it.
		Assistant: cmp.Or(identity.ShownName(connection.ClientLabel), who.Label),
		UserId:    who.UserID, SessionId: who.SessionID, Account: who.Account, AccountName: identity.ShownName(who.AccountName),
	})
}

// AskAnyone makes a request of a device: whoever touches is the person. The device shows
// its Number, and whoever has the page can approve it once they typed that. The app goes
// by who TakeAnyone says it was.
func (a *Approvals) AskAnyone(ctx context.Context, ask ApprovalAsk) (PendingApproval, error) {
	ctx, store, err := a.rows(ctx)
	if err != nil {
		return PendingApproval{}, err
	}
	return a.ask(ctx, store, "", ask, identity.ApprovalRequestRow{})
}

// ask writes a request for whoever row says, or for anyone. reservedName is the
// front door whose sign-in host has the page, or "" for the instance's own. Where that
// is comes from the settings and from the live front doors, never from a request: a
// device may name any host.
func (a *Approvals) ask(ctx context.Context, store *identity.Store, reservedName string, ask ApprovalAsk, row identity.ApprovalRequestRow) (PendingApproval, error) {
	ask, err := ask.shown()
	if err != nil {
		return PendingApproval{}, err
	}
	page := webauthn.SignInOrigin(a.app.publicIdentityBaseURL(ctx), reservedName)
	if page == "" {
		return PendingApproval{}, errors.New("where people sign in is not known: MEMQL_IDENTITY_BASE_URL is not set to the address where people sign in, and no domain could be read from the instance's settings")
	}
	row.ID, err = identity.NewRandomId("")
	if err != nil {
		return PendingApproval{}, err
	}
	// 130 random bits. The row holds their digest, so reading one opens no page and
	// takes no approval.
	id := rand.Text()
	row.RequestHash, row.ExpiresAt = identity.HashSessionToken(id), time.Now().Add(identity.ApprovalRequestTTL)
	row.Says, row.Details, row.Digest, row.Subject, row.Number = ask.Says, ask.Details, ask.Digest, ask.Subject, ask.Number
	if err := store.CreateApprovalRequest(ctx, row); err != nil {
		return PendingApproval{}, err
	}
	return PendingApproval{ID: id, URL: page + "/approve?request=" + id, Expires: row.ExpiresAt}, nil
}

// shown is what is asked as the page shows it: each text on one line, without the
// characters that turn the direction of the text, and no empty line. A text that is
// too long is refused and never cut, because the end of it could be what matters. The
// error holds none of it.
func (ask ApprovalAsk) shown() (ApprovalAsk, error) {
	refuse := func(field, why string) (ApprovalAsk, error) {
		return ApprovalAsk{}, fmt.Errorf("nobody is asked to approve this: %s %s", field, why)
	}
	given := ask.Details
	ask.Says, ask.Details = identity.ShownName(ask.Says), nil
	switch {
	case ask.Says == "":
		return refuse("Says", "says nothing")
	case utf8.RuneCountInString(ask.Says) > mostSaysCharacters:
		return refuse("Says", fmt.Sprintf("has more than %d characters", mostSaysCharacters))
	case len(given) > mostDetails:
		return refuse("Details", fmt.Sprintf("has more than %d lines", mostDetails))
	case !approvalDigest.MatchString(ask.Digest):
		return refuse("Digest", "is not a SHA-256 digest in lower-case hex")
	case strings.TrimSpace(ask.Subject) == "":
		return refuse("Subject", "is missing")
	case !approvalNumber.MatchString(ask.Number):
		return refuse("Number", "is not six digits")
	}
	for _, line := range given {
		line = identity.ShownName(line)
		if utf8.RuneCountInString(line) > mostDetailCharacters {
			return refuse("Details", fmt.Sprintf("has a line of more than %d characters", mostDetailCharacters))
		}
		if line != "" {
			ask.Details = append(ask.Details, line)
		}
	}
	return ask, nil
}

// Take says what became of a request that Ask made for the assistant whose
// request r is. digest is the one of what is to be done now.
//
// It answers ApprovalApproved exactly once. After that, and for a request that is
// unknown, over, another session's or for another digest, it answers ApprovalEnded. So it
// does when the person ended the connection, or was given another role, after r had been
// let in. A request that the person declined is ApprovalDeclined for every digest.
// An error is no answer, and the same request can be asked about again. It is one while
// nobody can read what the assistant's person may do, because the change would be refused
// then. If it came while the approval was being used up, the next answer may be
// ApprovalEnded.
func (a *Approvals) Take(r *http.Request, id, digest string) (ApprovalState, error) {
	who, _, err := atTheDoor(r)
	if err != nil {
		return "", err
	}
	state, asked, err := a.take(r.Context(), id, digest, func(asked *identity.ApprovalRequestRow) bool {
		return asked.OfAnAssistant() && sameRow(asked.UserId, who.UserID) &&
			sameRow(asked.SessionId, who.SessionID) && sameRow(asked.Account, who.Account)
	}, func() error {
		// As the door asked when it let r in (verifier.HTTPMiddleware).
		admitted, _ := verifier.VerifiedFromContext(r.Context())
		if err := a.app.identityVerifier.CheckStanding(r.Context(), admitted); err != nil {
			return err
		}
		return a.rightsUnread(r)
	})
	if state == ApprovalApproved {
		a.app.approvalsTaken.keep(a.actor, id, takenApproval{row: memql.BareShortId(asked.ID), by: who, until: asked.ExpiresAt.Add(approvalKept)}, time.Now())
	}
	return state, err
}

// rightsUnread is an error while what the assistant's person may do cannot be read. The
// change would be refused then, and an approval that was given out for it would be used up.
// It is asked where the change runs, with their credential. A question that fails, for
// whatever reason, has not said what they may do. A refusal is for the change to get itself.
func (a *Approvals) rightsUnread(r *http.Request) error {
	if a.app.doorGateway == nil {
		return nil // nor does any change run here
	}
	credential, err := credentialOf(r)
	if err != nil {
		return err
	}
	_, err = a.app.doorGateway.Query(r.Context(), credential, "builtin effectiveCapabilitiesForActor()", "")
	var refusal *memqlgrpc.QueryRefusal
	if errors.As(err, &refusal) && refusal.Status < http.StatusInternalServerError {
		return nil
	}
	if err != nil {
		return fmt.Errorf("what the person may do cannot be read, so the approval is not given out: %w", err)
	}
	return nil
}

// With is r for running the change that was approved: give it to CallerQuery.Run, right
// after Take answered ApprovalApproved for this id on this node. What runs with it may
// leave one link for the person on the page where they approved, as the Engine's
// personInvite does, and is told by nothing else that it was approved
// (auth.AssistantCaller.Approval).
//
// The mark lasts until a minute after the request's ten: an approval may be taken in the
// last second, and is used up by that. For any other id, and for a request of another
// connection, the answer is r without a mark.
func (a *Approvals) With(r *http.Request, id string) *http.Request {
	who, _, err := atTheDoor(r)
	if err != nil {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), approvedChangeKey{}, a.app.approvalsTaken.of(a.actor, id, who, time.Now())))
}

// approvalKept is how long after the end of its request an approval that was taken still
// marks what runs.
const approvalKept = time.Minute

// approvedChangeKey is where the context of a request has the approval that the app's
// calls for it run with, as the row of the request it was. No other package can name it.
type approvedChangeKey struct{}

// givenOut is the approvals that this node's apps took, for With. It is in memory: the
// request that took one is on this node, and so is the change that it runs.
type givenOut struct {
	mu    sync.Mutex
	taken map[takenKey]takenApproval
}

type takenKey struct{ app, id string }

// takenApproval is one of them: its row, whose it is, and until when it marks what runs.
type takenApproval struct {
	row   string
	by    Assistant
	until time.Time
}

// keep keeps one that an app took, and forgets those that are over.
func (g *givenOut) keep(app, id string, given takenApproval, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	maps.DeleteFunc(g.taken, func(_ takenKey, old takenApproval) bool { return !now.Before(old.until) })
	if g.taken == nil {
		g.taken = map[takenKey]takenApproval{}
	}
	g.taken[takenKey{app, id}] = given
}

// of is the row of the one that an app took by this id for this assistant, or "".
func (g *givenOut) of(app, id string, who Assistant, now time.Time) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	given, ok := g.taken[takenKey{app, id}]
	if !ok || !now.Before(given.until) || !sameRow(given.by.UserID, who.UserID) ||
		!sameRow(given.by.SessionID, who.SessionID) || !sameRow(given.by.Account, who.Account) {
		return ""
	}
	return given.row
}

// TakeAnyone is Take for a request that AskAnyone made. person is who approved it,
// as Assistant.UserID names people, and "" with every other state.
func (a *Approvals) TakeAnyone(ctx context.Context, id, digest string) (state ApprovalState, person string, err error) {
	state, asked, err := a.take(ctx, id, digest, func(asked *identity.ApprovalRequestRow) bool { return !asked.OfAnAssistant() },
		func() error { return nil }) // a device has no session
	if state == ApprovalApproved {
		person = "v1:identity:user:" + memql.BareShortId(asked.ApprovedBy)
	}
	return state, person, err
}

// take is Take and TakeAnyone. mine is whether a request is one of whoever wants the
// approval, and stands whether they may still come in and be asked what they may do: a
// refusal as verifier.CheckStanding says it, or why that is not known. The request comes
// along with an approval, and with no other answer.
func (a *Approvals) take(ctx context.Context, id, digest string, mine func(*identity.ApprovalRequestRow) bool, stands func() error) (state ApprovalState, asked *identity.ApprovalRequestRow, err error) {
	ctx, store, err := a.rows(ctx)
	if err != nil {
		return "", nil, err
	}
	asked, err = store.LookupApprovalRequest(ctx, identity.HashSessionToken(id))
	if err != nil {
		return "", nil, err
	}
	now := time.Now()
	if asked == nil || !now.Before(asked.ExpiresAt) {
		return ApprovalEnded, nil, nil
	}
	if !mine(asked) {
		a.notGiven(asked, "somebody who did not ask for it wanted it")
		return ApprovalEnded, nil, nil
	}
	// A person's "no" is told whatever is wanted by now. It opens nothing, and "ended" would
	// have the app ask them again.
	became := asked.StateAt(now)
	if asked.Digest != digest && became != identity.ApprovalRefused {
		a.notGiven(asked, "it was wanted for something else than the person was asked")
		return ApprovalEnded, nil, nil
	}
	switch became {
	case identity.ApprovalWaiting:
		return ApprovalWaiting, nil, nil
	case identity.ApprovalRefused:
		return ApprovalDeclined, nil, nil
	case identity.ApprovalGiven:
	default:
		return ApprovalEnded, nil, nil
	}
	// Up to ten minutes have gone by since the touch.
	active, _, err := store.PersonStanding(ctx, asked.ApprovedBy)
	if err != nil {
		return "", nil, err
	}
	if !active {
		a.notGiven(asked, "whoever approved it is no longer active")
		return ApprovalEnded, nil, nil
	}
	// The app may have waited for the answer with a request that was let in before it.
	if err := stands(); verifier.StandingRefused(err) {
		a.notGiven(asked, "the connection it is for no longer stands: "+verifier.DescribeStanding(err))
		return ApprovalEnded, nil, nil
	} else if err != nil {
		return "", nil, err
	}
	// By the time that it is now: the questions above can take a while.
	err = store.TakeApprovalRequest(ctx, asked, time.Now())
	if errors.Is(err, identity.ErrApprovalRequestMoved) {
		return ApprovalEnded, nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	return ApprovalApproved, asked, nil
}

// notGiven writes why a request that is there was called ended. The app is not told,
// because whoever asks it could learn from that whose request it is.
func (a *Approvals) notGiven(asked *identity.ApprovalRequestRow, why string) {
	a.app.Logger.Warn("an approval was not given out", "app", strings.TrimPrefix(a.actor, "system:app:"),
		"reason", why, "request", asked.ID, "subject", asked.Subject)
}

// rows is this node's access to the requests, and the context to use it under. It is
// the app that asks and takes, not the assistant or its person: neither may read or
// write one, whatever their role.
func (a *Approvals) rows(ctx context.Context) (context.Context, *identity.Store, error) {
	ctx, err := memql.ContextAsInstance(ctx, a.actor)
	if err != nil {
		return nil, nil, err
	}
	if a.app.engine == nil {
		return nil, nil, errors.New("the node has no engine to keep a request with")
	}
	return ctx, &identity.Store{Engine: a.app.engine, Logger: a.app.Logger}, nil
}

// sameRow is whether two ids name one row. An id is written in full or without its kind.
func sameRow(one, other string) bool { return memql.BareShortId(one) == memql.BareShortId(other) }
