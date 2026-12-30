package http

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	"github.com/MemQL/Engine/component/memql"
)

type Ownership struct {
	Engine *memql.MemQLEngine
	Client string
	Send   func(context.Context, string, string, string) error
}

func NewOwnership(e *memql.MemQLEngine, client string, send func(context.Context, string, string, string) error) (*Ownership, error) {
	if e == nil || send == nil || client != "" && !ownerAddress(client) {
		return nil, errSetup
	}
	return &Ownership{Engine: e, Client: client, Send: send}, nil
}

// handsOn is what hands an instance on here, and the origin of the one page that asks for it. With
// invitations to the first owner it is theirs. Where places decide every instance hands on.
func (s *Server) handsOn() (*Ownership, string) {
	switch {
	case s.FirstOwner != nil:
		return s.FirstOwner.Ownership, s.FirstOwner.Origin
	case auth.PlacesDecide():
		return s.HandOver, s.Cfg.ShellOrigin()
	}
	return nil, ""
}

func ownerAddress(email string) bool {
	a, err := mail.ParseAddress(email)
	return err == nil && len(email) <= 254 && a.Address == email && !strings.ContainsAny(email, "\r\n")
}

type ownershipInput struct {
	Intent, Expected                             string
	Action, Scope, Email, Proof, Challenge, Name string
	Credential                                   json.RawMessage

	// Where places decide (component/memql, handing_on.go).
	Team            []string     // with "invite": whom the Owner ticks as their own team
	Revision        string       // with "accept": of what "review" answered
	Former, Manager becomesInput // with "accept": what becomes of them
}

type becomesInput struct {
	Is          memql.Becomes
	Roles, Keep []string
}

func (in *ownershipInput) answer() *memql.HandOverAnswer {
	return &memql.HandOverAnswer{Revision: in.Revision, Former: memql.AfterHandOver(in.Former), Manager: memql.AfterHandOver(in.Manager)}
}

// handOverAnswer is what whoever accepts is asked about.
type handOverAnswer struct {
	Scope      string        `json:"scope"`
	Create     bool          `json:"create"`
	Former     *personNamed  `json:"former,omitempty"`
	Manager    *personNamed  `json:"manager,omitempty"`   // where there is one, who is somebody else
	Team       []personNamed `json:"team,omitempty"`      // whom the former Owner ticked as their own
	BroughtIn  []personNamed `json:"broughtIn,omitempty"` // by the Manager
	Roles      []roleNamed   `json:"roles,omitempty"`     // to choose from
	DaysToKeep int           `json:"daysToKeep,omitempty"`
	Revision   string        `json:"revision,omitempty"`
	daysAfterRemoval
}

type roleNamed struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (out *handOverAnswer) asks(is memql.HandOver) {
	named := func(people ...memql.TickedPerson) (names []personNamed) {
		for _, one := range people {
			names = append(names, personNamed{UserID: one.ID, Name: one.Name, Suspended: one.Suspended, GoesOn: is.GoesOn[one.ID]})
		}
		return names
	}
	out.Former, out.daysAfterRemoval = &named(is.Former)[0], daysNow()
	if is.Manager.ID != "" {
		out.Manager, out.DaysToKeep = &named(is.Manager)[0], int(memql.StaysWithoutManager.Hours()/24)
	}
	out.Team, out.BroughtIn, out.Revision = named(is.Team...), named(is.BroughtIn...), is.Revision
	for _, role := range is.Roles {
		out.Roles = append(out.Roles, roleNamed{ID: role.ID, Name: role.Name})
	}
}

// ownershipRequest answers the ownership page. Whoever is no person signed in as themselves is told
// that, so it asks for the class of a token itself, before whether its session stands.
func (s *Server) ownershipRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	deny := func() { http.Error(w, "unavailable", 403) }
	if !s.requireSecureRequest(w, r) {
		return
	}
	o, shell := s.handsOn()
	if o == nil || shell == "" || r.Method != "POST" || r.Header.Get("Origin") != shell || r.URL.RawQuery != "" {
		deny()
		return
	}
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var in ownershipInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPasskeyRegisterBody))
	dec.DisallowUnknownFields()
	if kind != "application/json" || dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid", 400)
		return
	}
	if s.FirstOwner == nil && !slices.Contains([]string{"read", "invite", "cancel", "review", "accept"}, in.Action) {
		deny() // all else is about the two roles and the first owner
		return
	}
	// failed answers what may be no refusal. When something could not be read or stored on the
	// way, whose role it is has not changed. When that alone is not known, the answer says so.
	failed := func(err error) {
		var no *memql.RoleRefusal
		switch {
		case errors.As(err, &no):
			s.writeCodedError(w, r, http.StatusForbidden, no.Code, no.Message)
		case memql.OwnershipRefused(err):
			deny()
		case errors.Is(err, memql.ErrOwnershipUncertain):
			s.writeCodedError(w, r, http.StatusServiceUnavailable, "ownership_uncertain",
				"whether the role was handed over could not be read; look who holds it before you try again", "error", err.Error())
		default:
			s.writeCodedError(w, r, http.StatusServiceUnavailable, "ownership_not_changed",
				"an owner role was not handed over: something could not be read or stored, and who holds it has not changed", "error", err.Error())
		}
	}
	ctx := memql.ContextWithFreshRead(r.Context())
	cmd := memql.OwnershipRequest{Action: in.Action}
	accepting := in.Action == "review" || in.Action == "accept"
	if accepting {
		if in.Intent != "" || in.Expected != "" {
			deny()
			return
		}
		if len(in.Proof) != 43 {
			deny()
			return
		}
		cmd.Digest = digest(in.Proof)
	} else {
		claims, ok := s.requireBearer(w, r)
		if !ok {
			return
		}
		if claims.SessionId == "" || !claims.IsPersonsOwnSession() {
			s.writeCodedError(w, r, http.StatusForbidden, auth.PersonSessionRequired, "sign in yourself to hand the instance on")
			return
		}
		if err := s.sessionStands(r.Context(), claims); err != nil {
			s.writeStandingError(w, r, claims, err)
			return
		}
		cmd.Actor = memql.BareShortId(claims.Subject)
		if in.Intent != "" || in.Expected != "" || in.Action == "settings" {
			cmd.Session, cmd.Intent, cmd.Expected = claims.SessionId, in.Intent, in.Expected
		}
	}
	switch in.Action {
	case "settings", "home", "read", "snooze", "disable", "enable", "defer", "claim":
		out, err := o.Engine.Ownership(ctx, cmd)
		if err != nil {
			failed(err)
			return
		}
		writeJSON(w, 200, out)
		return
	case "invite", "cancel", "review", "accept":
	default:
		deny()
		return
	}
	if ok, _ := passkeyLimiter(s).Allow(clientIP(r)); !ok {
		http.Error(w, "busy", 429)
		return
	}
	// Cancellation, delivery and enrollment share the bootstrap gate. No lock
	// is held while waiting for the recipient or a device prompt.
	release, err := s.Store.AcquireBootstrapGate(ctx)
	if err != nil {
		failed(err)
		return
	}
	defer func() {
		if release != nil {
			release()
		}
	}()
	if in.Action == "cancel" {
		out, err := o.Engine.Ownership(ctx, cmd)
		if no := (*memql.RoleRefusal)(nil); errors.As(err, &no) {
			failed(err)
			return
		} else if err != nil {
			deny()
			return
		}
		writeJSON(w, 200, out)
		return
	}
	var target, scope, email string
	if accepting {
		v, err := o.Engine.Ownership(ctx, memql.OwnershipRequest{Action: "inspect", Digest: cmd.Digest})
		if err != nil {
			failed(err)
			return
		}
		target, scope, email = v.Subject, v.Pending, v.Recipient
		if target == "" {
			deny()
			return
		}
	} else {
		scope, email = in.Scope, strings.ToLower(strings.TrimSpace(in.Email))
		// Where places decide the Owner hands on all there is at once.
		if !ownerAddress(email) || (scope != "instance" && (scope != "organization" || auth.PlacesDecide())) {
			deny()
			return
		}
		check := cmd
		check.Action, check.Scope, check.Email, check.Team = "settings", scope, email, in.Team
		v, err := o.Engine.Ownership(ctx, check)
		if no := (*memql.RoleRefusal)(nil); errors.As(err, &no) {
			failed(err)
			return
		}
		if err != nil || v.Pending != "" || scope == "instance" && (!v.Instance || v.Choose) || scope == "organization" && !v.Choose && !v.Organization || v.Choose && v.Managed && v.Recipient != email {
			deny()
			return
		}
	}
	ceremony, err := s.webauthnCeremonyFor(r)
	if err != nil {
		deny()
		return
	}
	store := &webauthn.Store{Engine: s.Store.Engine, Logger: s.Logger}
	user, err := s.Store.LookupUserByEmail(ctx, email)
	if err != nil {
		failed(err)
		return
	}
	if user != nil && (!user.Active || accepting && memql.BareShortId(user.ID) != target) {
		deny()
		return
	}
	if user == nil {
		// The passkey of somebody new is written before the person, so this is
		// where somebody's address is refused: they are suspended, or have it in
		// other letters. Whoever asks is the owner, or holds what was mailed to
		// that address.
		holder, err := s.Store.HolderOfAddress(ctx, email)
		if err != nil {
			failed(err)
			return
		}
		if holder != nil {
			code, refusal := holder.AddressRefusal()
			s.writeCodedError(w, r, http.StatusForbidden, code, refusal.Error())
			return
		}
	}
	if user.AddressNotShown() {
		// The engine refuses it too. Asked here, nobody has touched their passkey for it.
		s.writeCodedError(w, r, http.StatusForbidden, memql.ErrAddressNotShown.Code, memql.ErrAddressNotShown.Error())
		return
	}
	if in.Action == "review" {
		out := handOverAnswer{Scope: scope, Create: user == nil}
		if auth.PlacesDecide() {
			is, err := o.Engine.CheckHandOver(ctx, cmd.Digest, nil)
			if err != nil {
				failed(err)
				return
			}
			out.asks(is)
		}
		writeJSON(w, 200, out)
		return
	}
	if accepting && auth.PlacesDecide() {
		cmd.Answer = in.answer()
		if _, err := o.Engine.CheckHandOver(ctx, cmd.Digest, cmd.Answer); err != nil {
			failed(err)
			return
		}
	}
	// A passkey is good for all that was chosen, and no list says something else than an empty one.
	chosen, err := json.Marshal([]any{in.Team, cmd.Answer})
	if err != nil {
		failed(err)
		return
	}
	name := strings.TrimSpace(in.Name)
	parts := []string{cmd.Action, cmd.Actor, scope, email, cmd.Digest, name, string(chosen)}
	if cmd.Expected != "" {
		parts = append(parts, cmd.Session, cmd.Intent, cmd.Expected)
	}
	binding := digest(strings.Join(parts, "\x00"))
	if in.Challenge == "" {
		if accepting && user == nil {
			if name == "" || utf8.RuneCountInString(name) > 120 {
				deny()
				return
			}
			ch, err := ceremony.BeginOwnershipRegistration(&webauthn.User{Id: target, Name: email, DisplayName: name}, binding)
			if err != nil {
				deny()
				return
			}
			writeJSON(w, 200, map[string]any{"challenge": ch.ChallengeId, "options": ch.Options, "create": true})
		} else {
			ch, err := ceremony.BeginOwnership(binding)
			if err != nil {
				deny()
				return
			}
			writeJSON(w, 200, map[string]any{"challenge": ch.ChallengeId, "options": ch.Options})
		}
		return
	}
	if accepting && user == nil {
		if name == "" || utf8.RuneCountInString(name) > 120 {
			deny()
			return
		}
		cred, err := ceremony.FinishOwnershipRegistration(in.Challenge, target, binding, bytes.NewReader(in.Credential))
		if err != nil {
			deny()
			return
		}
		if _, theirs, err := keepNewcomersPasskey(ctx, store, target, "Owner passkey", cred); err != nil {
			failed(err)
			return
		} else if !theirs {
			deny()
			return
		}
		if auth.PlacesDecide() {
			// They are stored with the handover, as the Owner that they are from the first moment.
			cmd.Newcomer = &memql.Arrival{UserID: target, DisplayName: name, Email: email}
		} else if err = s.Store.CreateUserOnFirstLogin(ctx, target, name, email, "viewer", false, identity.UserProfileSeed{}); err != nil {
			failed(err)
			return
		} else if err = s.Store.SetUserSignInPolicy(ctx, target, identity.SignInPolicyPasskeyOnly); err != nil {
			failed(err)
			return
		}
	} else {
		var unread error // a passkey that could not be read is not a wrong one
		asserted, err := ceremony.FinishOwnership(in.Challenge, binding, bytes.NewReader(in.Credential), func(id string) (row *webauthn.Row, err error) {
			row, unread = store.LookupByCredentialId(ctx, id)
			return row, unread
		})
		if unread != nil {
			failed(unread)
			return
		}
		actor := cmd.Actor
		if accepting {
			actor = target
		}
		if err != nil || asserted.Origin != shell || memql.BareShortId(asserted.Row.UserId) != actor {
			deny()
			return
		}
		if err := s.callOffRecovery(r, actor, asserted.Row.ID, "passkey"); errors.Is(err, identity.ErrAccessEnded) {
			deny()
			return
		} else if err != nil {
			failed(err)
			return
		}
		if err := store.RecordAssertion(identity.ContextWithSystemCredentialActor(ctx), &asserted.Row, asserted.SignCount, asserted.BackupState, s.now()); err != nil {
			failed(err)
			return
		}
		cmd.Passkey = asserted.Row.ID
	}
	if accepting {
		cmd.Actor = target
		if _, err := o.Engine.Ownership(ctx, cmd); err != nil {
			failed(err)
			return
		}
		// The handover ended the recovery key that the program had made for them. Whoever took
		// the organization over may be the Instance Owner, too.
		s.ownerClaimed(ctx)
		writeJSON(w, 200, map[string]bool{"accepted": true})
		return
	}
	if user == nil {
		target, err = identity.NewRandomId("")
		if err != nil {
			deny()
			return
		}
	} else {
		target = memql.BareShortId(user.ID)
	}
	raw := newSecret()
	cmd.Scope, cmd.Email, cmd.Subject, cmd.Digest, cmd.Team = scope, email, target, digest(raw), in.Team
	out, err := o.Engine.Ownership(ctx, cmd)
	if no := (*memql.RoleRefusal)(nil); errors.As(err, &no) {
		failed(err)
		return
	} else if err != nil {
		deny()
		return
	}
	// SMTP must not hold a database connection or the setup gate.
	// A later delivery failure can only cancel this exact invitation.
	release()
	release = nil
	if o.Send(ctx, email, scope, raw) != nil {
		cmd.Action = "deliveryFailure"
		cmd.Session, cmd.Intent, cmd.Expected = "", "", ""
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = o.Engine.Ownership(cleanup, cmd)
		// The person inviting is the owner, so the answer says what happened.
		// Why it happened is the mail sender's to log: what a provider answers
		// can hold the link.
		s.audit(r, identity.AuditEvent{Category: identity.AuditCategoryAdmin, Action: "ownership_invite",
			ActorUserId: "v1:identity:user:" + cmd.Actor, TargetType: "account", TargetId: "self", TargetEmail: email,
			Outcome: identity.AuditOutcomeFailure, FailureReason: "delivery_failed", Detail: map[string]any{"scope": scope}})
		s.writeCodedError(w, r, 503, "invitation_not_sent", "an owner invitation was not sent: its mail sender failed")
		return
	}
	writeJSON(w, 200, out)
}

// keepNewcomersPasskey stores the passkey that somebody new has just made, before they are stored
// themselves, and answers its id. One that is there already is good where it is theirs, from a
// time before when what comes after it could not be stored.
func keepNewcomersPasskey(ctx context.Context, store *webauthn.Store, person, label string, made *webauthn.RegisteredCredential) (id string, theirs bool, err error) {
	existing, err := store.LookupByCredentialId(ctx, made.CredentialId)
	if err != nil {
		return "", false, err
	}
	if existing != nil {
		return existing.ID, auth.PlacesDecide() && memql.BareShortId(existing.UserId) == person && existing.Active && existing.PublicKey == made.PublicKey, nil
	}
	if id, err = identity.NewRandomId(""); err != nil {
		return "", false, err
	}
	return id, true, store.Create(identity.ContextWithSystemCredentialActor(ctx), id, person, label, made, person)
}
