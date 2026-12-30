package http

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// manager.go -- POST /auth/manager, with which the Owner names a Manager and has them stop, and
// with which somebody takes the place (component/memql, manager.go).
//
//	{"action": "read"}                 who the Manager is, or who is invited
//	{"action": "invite", "email"}      invites somebody
//	{"action": "withdraw"}             takes the invitation back
//	{"action": "end", "roles", "keep"} the Manager is a member with these roles from then on
//	{"action": "end", "remove": true, "keep"} or is taken off the team
//	{"action": "accept", "key"}        takes the place, with the key of the letter and no sign-in
//
// Invite, end and accept take three calls. The first answers what it comes to and a "revision".
// The same call with that revision answers {challenge, options}, and with the challenge and the
// credential as well it is done. So a passkey is touched for exactly what was shown and chosen.
// Somebody new says their "name" too and makes a passkey instead ("create").
//
// No answer has the key: it goes to the address and nowhere else. Where roles decide there is
// no such call.

// namesManagers is what the engine does for it.
type namesManagers interface {
	ManagerNow(ctx context.Context, asker string) (memqlengine.ManagerNow, error)
	CheckOfferManager(ctx context.Context, act memqlengine.ManagerAct) (memqlengine.ManagerOffer, error)
	OfferManager(ctx context.Context, act memqlengine.ManagerAct) error
	EndManagerOffer(ctx context.Context, act memqlengine.ManagerAct) error
	CheckBecomingManager(ctx context.Context, digest string) (memqlengine.ManagerOffer, error)
	BecomeManager(ctx context.Context, act memqlengine.ManagerAct) error
	CheckStepDown(ctx context.Context, act memqlengine.ManagerAct) (memqlengine.Removal, error)
	StepDown(ctx context.Context, act memqlengine.ManagerAct) error
}

var _ namesManagers = (*memqlengine.MemQLEngine)(nil)

type managerInput struct {
	Action, Email, Key, Name, Revision, Challenge string
	Roles, Keep                                   []string
	Remove                                        bool
	Credential                                    json.RawMessage
}

// personNamed is somebody, by their id and their name. Where their access may end, it has what of
// an app goes on through them.
type personNamed struct {
	UserID string `json:"userId"`
	Name   string `json:"name"`

	Suspended bool                 `json:"suspended,omitempty"`
	GoesOn    []memqlengine.GoesOn `json:"goesOn,omitempty"`
}

// daysAfterRemoval says for how many days somebody who is removed can be brought back, and after
// how many their data is erased, which is absent where the instance keeps it.
type daysAfterRemoval struct {
	DaysToBringBack int `json:"daysToBringBack,omitempty"`
	ErasedAfterDays int `json:"erasedAfterDays,omitempty"`
}

func daysNow() (days daysAfterRemoval) {
	days.DaysToBringBack = int(memqlengine.RemovedDataStays.Hours() / 24)
	if erases, err := memqlengine.ErasingIsOn(); err == nil && erases {
		days.ErasedAfterDays = days.DaysToBringBack
	}
	return days
}

// managerAnswer is what an act comes to, for whoever does it.
type managerAnswer struct {
	Manager        *personNamed                    `json:"manager,omitempty"`
	Invited        string                          `json:"invited,omitempty"` // the address
	Until          string                          `json:"until,omitempty"`
	New            bool                            `json:"new,omitempty"`  // nobody here has this address yet
	Name           string                          `json:"name,omitempty"` // of whoever becomes the Manager or stops
	Roles          []string                        `json:"roles,omitempty"`
	Permissions    []string                        `json:"permissions,omitempty"`    // of their own. These and the roles end
	PermissionsEnd []memqlengine.PermissionInWords `json:"permissionsEnd,omitempty"` // the same, as their apps say them
	BroughtIn      []personNamed                   `json:"broughtIn,omitempty"`      // by the Manager who stops
	GoesOn         []memqlengine.GoesOn            `json:"goesOn,omitempty"`         // through the Manager who stops
	DaysToKeep     int                             `json:"daysToKeep,omitempty"`
	Revision       string                          `json:"revision,omitempty"`
	Challenge      string                          `json:"challenge,omitempty"`
	Options        any                             `json:"options,omitempty"`
	Create         bool                            `json:"create,omitempty"` // the options make a passkey
	Done           bool                            `json:"done,omitempty"`
	daysAfterRemoval
}

func (s *Server) managerRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !auth.PlacesDecide() {
		http.NotFound(w, r)
		return
	}
	if !s.requireSecureRequest(w, r) {
		return
	}
	if shell := s.Cfg.ShellOrigin(); shell == "" || r.Header.Get("Origin") != shell || r.URL.RawQuery != "" {
		s.writeCodedError(w, r, http.StatusForbidden, "forbidden_origin", "the Manager is named on the instance's own page")
		return
	}
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var in managerInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPasskeyRegisterBody))
	dec.DisallowUnknownFields()
	if kind != "application/json" || dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF ||
		!slices.Contains([]string{"read", "invite", "withdraw", "end", "accept"}, in.Action) {
		s.writeCodedError(w, r, http.StatusBadRequest, "bad_request", "invalid JSON body or unknown action")
		return
	}
	act := memqlengine.ManagerAct{Email: strings.ToLower(strings.TrimSpace(in.Email)), Roles: in.Roles, Keep: in.Keep, Remove: in.Remove, Revision: in.Revision}
	if in.Action != "accept" {
		claims, ok := s.requireStandingBearer(w, r)
		if !ok {
			return
		}
		if claims.SessionId == "" || claims.Class != "" && claims.Class != identity.ClassUser {
			s.writeCodedError(w, r, http.StatusForbidden, auth.PersonSessionRequired, "sign in yourself to decide who is the Manager")
			return
		}
		act.Actor, act.Session = memqlengine.BareShortId(claims.Subject), claims.SessionId
	}
	if in.Action != "read" {
		if ok, _ := passkeyLimiter(s).Allow(clientIP(r)); !ok {
			s.writeCodedError(w, r, http.StatusTooManyRequests, "rate_limited", "too many attempts from this address")
			return
		}
	}
	r, cancel := toItsEnd(r)
	defer cancel()
	engine, ok := s.Store.Engine.(namesManagers)
	if !ok {
		s.refuseManager(w, r, errors.New("this node keeps no team"))
		return
	}
	ctx := memqlengine.ContextWithFreshRead(r.Context())
	var out managerAnswer
	var err error
	switch in.Action {
	case "read":
		var now memqlengine.ManagerNow
		if now, err = engine.ManagerNow(ctx, act.Actor); err == nil {
			out.Invited, out.Until = now.Offered, timeForPage(now.Until)
			if now.Manager.ID != "" {
				out.Manager = &personNamed{UserID: now.Manager.ID, Name: now.Manager.Name}
			}
		}
	case "withdraw":
		err = engine.EndManagerOffer(ctx, act)
		out.Done = err == nil
	case "invite":
		out, err = s.invitesManager(ctx, r, engine, in, act)
	case "end":
		out, err = s.endsManager(ctx, r, engine, in, act)
	case "accept":
		out, err = s.becomesManager(ctx, r, engine, in, act)
	}
	if err != nil {
		s.refuseManager(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func timeForPage(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.UTC().Format(time.RFC3339)
}

func (s *Server) invitesManager(ctx context.Context, r *http.Request, engine namesManagers, in managerInput, act memqlengine.ManagerAct) (out managerAnswer, err error) {
	if !ownerAddress(act.Email) {
		return out, &memqlengine.RoleRefusal{Code: "manager_address_missing", Message: "Say to which address the invitation goes."}
	}
	if !s.sendsWaysBack() {
		return out, &memqlengine.RoleRefusal{Code: "manager_no_letters", Message: "This instance sends no letters yet, so nobody can be invited."}
	}
	is, err := engine.CheckOfferManager(ctx, act)
	if err != nil {
		return out, err
	}
	out.saysWhatEnds(is)
	if goesOn, err := s.touchForManager(ctx, r, in, &act, &out, act.Email); err != nil || !goesOn {
		return out, err
	}
	if is.New {
		if act.NewID, err = identity.NewRandomId(""); err != nil {
			return out, err
		}
	}
	key := newSecret()
	act.Digest = digest(key)
	if err := engine.OfferManager(ctx, act); err != nil {
		return out, err
	}
	until := s.now().Add(memqlengine.ManagerOfferLasts)
	if err := s.RecoveryLetters(ctx, magiclink.RecoveryLetter{To: act.Email, About: "manager", OpensAt: until, Link: s.Cfg.ShellOrigin() + "/identity/setup#manager=" + key}); err != nil {
		// Why is the mail sender's to log: what a provider answers can hold the link.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := engine.EndManagerOffer(cleanup, act); err != nil {
			s.Logger.Warn("an invitation to be the Manager was not sent, and is open still", "error", err.Error())
		}
		return out, errManagerLetter
	}
	return managerAnswer{Invited: act.Email, Until: timeForPage(until), Done: true}, nil
}

var errManagerLetter = errors.New("the invitation was not sent: its mail sender failed")

// saysWhatEnds puts in whom an offer is about, and what they have now.
func (out *managerAnswer) saysWhatEnds(is memqlengine.ManagerOffer) {
	out.New, out.Name, out.Permissions, out.Revision = is.New, is.Person.Name, is.Person.Ticks, is.Revision
	out.PermissionsEnd = memqlengine.TicksInWords(is.Person.Ticks)
	for _, role := range is.Person.Roles {
		out.Roles = append(out.Roles, role.Name)
	}
}

func (s *Server) endsManager(ctx context.Context, r *http.Request, engine namesManagers, in managerInput, act memqlengine.ManagerAct) (out managerAnswer, err error) {
	is, err := engine.CheckStepDown(ctx, act)
	if err != nil {
		return out, err
	}
	out.Name, out.Permissions, out.Revision, out.DaysToKeep = is.Name, is.Ticks, is.Revision, int(memqlengine.StaysWithoutManager.Hours()/24)
	out.GoesOn, out.PermissionsEnd, out.daysAfterRemoval = is.GoesOn, memqlengine.TicksInWords(is.Ticks), daysNow()
	for _, one := range is.BroughtIn {
		out.BroughtIn = append(out.BroughtIn, personNamed{UserID: one.ID, Name: one.Name, Suspended: one.Suspended, GoesOn: one.GoesOn})
	}
	chosen, err := json.Marshal([]any{in.Roles, in.Keep, in.Remove}) // no list says something else than an empty one
	if err != nil {
		return out, err
	}
	if goesOn, err := s.touchForManager(ctx, r, in, &act, &out, string(chosen)); err != nil || !goesOn {
		return out, err
	}
	return managerAnswer{Done: true}, engine.StepDown(ctx, act)
}

func (s *Server) becomesManager(ctx context.Context, r *http.Request, engine namesManagers, in managerInput, act memqlengine.ManagerAct) (out managerAnswer, err error) {
	if len(in.Key) != 43 {
		in.Key = "" // which is no key either
	} else {
		act.Digest = digest(in.Key)
	}
	if in.Challenge != "" {
		// As for a hand-over: of two who come with one key, no more than one leaves a passkey.
		release, err := s.Store.AcquireBootstrapGate(ctx)
		if err != nil {
			return out, err
		}
		defer release()
	}
	is, err := engine.CheckBecomingManager(ctx, act.Digest)
	if err != nil {
		return out, err
	}
	act.Actor = is.Person.ID
	out.saysWhatEnds(is)
	if !is.New {
		if goesOn, err := s.touchForManager(ctx, r, in, &act, &out, act.Digest); err != nil || !goesOn {
			return out, err
		}
	} else if goesOn, err := s.newManager(ctx, r, in, &act, &out, is); err != nil || !goesOn {
		return out, err
	}
	return managerAnswer{Done: true}, engine.BecomeManager(ctx, act)
}

// touchForManager has the actor touch a passkey for what they saw and chose, and puts which one
// into the act. goesOn is false while the answer is what it comes to, or a challenge.
func (s *Server) touchForManager(ctx context.Context, r *http.Request, in managerInput, act *memqlengine.ManagerAct, out *managerAnswer, chosen string) (goesOn bool, err error) {
	if in.Revision == "" {
		return false, nil
	}
	if in.Revision != out.Revision {
		return false, errLookAgain
	}
	ceremony, err := s.webauthnCeremonyFor(r)
	if err != nil {
		return false, err
	}
	binding := digest(strings.Join([]string{"manager", in.Action, act.Actor, act.Session, in.Revision, chosen}, "\x00"))
	if in.Challenge == "" {
		challenge, err := ceremony.BeginOwnership(binding)
		if err == nil {
			out.Challenge, out.Options = challenge.ChallengeId, challenge.Options
		}
		return false, err
	}
	act.Passkey, err = s.touched(ctx, r, ceremony, in.Challenge, binding, in.Credential, act.Actor)
	return err == nil, err
}

// newManager is touchForManager for somebody who is not here yet: they make a passkey.
func (s *Server) newManager(ctx context.Context, r *http.Request, in managerInput, act *memqlengine.ManagerAct, out *managerAnswer, is memqlengine.ManagerOffer) (goesOn bool, err error) {
	if in.Revision == "" {
		return false, nil
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 120 {
		return false, &memqlengine.RoleRefusal{Code: "manager_name_missing", Message: "Say your name, in at most 120 letters."}
	}
	if in.Revision != out.Revision {
		return false, errLookAgain
	}
	ceremony, err := s.webauthnCeremonyFor(r)
	if err != nil {
		return false, err
	}
	binding := digest(strings.Join([]string{"manager", in.Action, is.Person.ID, in.Revision, act.Digest, name}, "\x00"))
	if in.Challenge == "" {
		challenge, err := ceremony.BeginOwnershipRegistration(&webauthn.User{Id: is.Person.ID, Name: is.Email, DisplayName: name}, binding)
		if err == nil {
			out.Challenge, out.Options, out.Create = challenge.ChallengeId, challenge.Options, true
		}
		return false, err
	}
	made, err := ceremony.FinishOwnershipRegistration(in.Challenge, is.Person.ID, binding, bytes.NewReader(in.Credential))
	if err != nil {
		return false, errPasskeyRefused
	}
	passkey, theirs, err := keepNewcomersPasskey(ctx, &webauthn.Store{Engine: s.Store.Engine, Logger: s.Logger}, is.Person.ID, "Manager passkey", made)
	if err == nil && !theirs {
		err = errPasskeyRefused
	}
	act.Passkey = passkey
	act.Newcomer = &memqlengine.Arrival{UserID: is.Person.ID, DisplayName: name, Email: is.Email}
	return err == nil, err
}

var errLookAgain = &memqlengine.RoleRefusal{Code: "roles_look_again", Message: "Something about this has changed in the meantime. Look again, and then confirm."}

// refuseManager answers a refusal of the engine, or that it could not say.
func (s *Server) refuseManager(w http.ResponseWriter, r *http.Request, err error) {
	var no *memqlengine.RoleRefusal
	var refusal *memqlengine.BuiltinRefusal
	switch {
	case errors.As(err, &no):
		s.writeCodedError(w, r, http.StatusForbidden, no.Code, no.Message)
	case errors.Is(err, errPasskeyRefused):
		s.writeCodedError(w, r, http.StatusForbidden, "passkey_refused", "this needs a passkey of the person who confirms, touched for it on this page")
	case errors.Is(err, errManagerLetter):
		s.writeCodedError(w, r, http.StatusServiceUnavailable, "invitation_not_sent", errManagerLetter.Error())
	case errors.As(err, &refusal) && refusal.Code != memqlengine.CodeAccessUnavailable:
		s.writeCodedError(w, r, http.StatusForbidden, refusal.Code, refusal.Sentence)
	default:
		w.Header().Set("Retry-After", "1")
		s.writeCodedError(w, r, http.StatusServiceUnavailable, "manager_unavailable", "who is the Manager could not be read or stored; look before you try again", "error", err.Error())
	}
}
