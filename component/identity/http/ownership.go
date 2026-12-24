package http

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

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

func ownerAddress(email string) bool {
	a, err := mail.ParseAddress(email)
	return err == nil && len(email) <= 254 && a.Address == email && !strings.ContainsAny(email, "\r\n")
}

type ownershipInput struct {
	Intent, Expected                             string
	Action, Scope, Email, Proof, Challenge, Name string
	Credential                                   json.RawMessage
}

func (s *Server) ownershipRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	deny := func() { http.Error(w, "unavailable", 403) }
	if !s.requireSecureRequest(w, r) {
		return
	}
	if s.FirstOwner == nil || r.Method != "POST" || r.Header.Get("Origin") != s.FirstOwner.Origin || r.URL.RawQuery != "" {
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
	o := s.FirstOwner.Ownership
	if o == nil {
		deny()
		return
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
		claims, ok := s.requireStandingBearer(w, r)
		if !ok {
			return
		}
		cmd.Actor = memql.BareShortId(claims.Subject)
		if in.Intent != "" || in.Expected != "" || in.Action == "settings" {
			if claims.SessionId == "" || (claims.Class != "" && claims.Class != identity.ClassUser) {
				deny()
				return
			}
			cmd.Session, cmd.Intent, cmd.Expected = claims.SessionId, in.Intent, in.Expected
		}
	}
	switch in.Action {
	case "settings", "home", "read", "snooze", "disable", "enable", "defer", "claim":
		out, err := o.Engine.Ownership(ctx, cmd)
		if err != nil {
			deny()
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
		deny()
		return
	}
	defer func() {
		if release != nil {
			release()
		}
	}()
	if in.Action == "cancel" {
		out, err := o.Engine.Ownership(ctx, cmd)
		if err != nil {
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
			deny()
			return
		}
		target, scope, email = v.Subject, v.Pending, v.Recipient
		if target == "" {
			deny()
			return
		}
	} else {
		scope, email = in.Scope, strings.ToLower(strings.TrimSpace(in.Email))
		if !ownerAddress(email) || (scope != "instance" && scope != "organization") {
			deny()
			return
		}
		check := cmd
		check.Action, check.Scope = "settings", scope
		v, err := o.Engine.Ownership(ctx, check)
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
	if err != nil || user != nil && (!user.Active || accepting && memql.BareShortId(user.ID) != target) {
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
			deny()
			return
		}
		if holder != nil {
			code, refusal := holder.AddressRefusal()
			s.writeCodedError(w, r, http.StatusForbidden, code, refusal.Error())
			return
		}
	}
	if in.Action == "review" {
		writeJSON(w, 200, map[string]any{"scope": scope, "create": user == nil})
		return
	}
	parts := []string{cmd.Action, cmd.Actor, scope, email, cmd.Digest}
	if cmd.Expected != "" {
		parts = append(parts, cmd.Session, cmd.Intent, cmd.Expected)
	}
	binding := digest(strings.Join(parts, "\x00"))
	if in.Challenge == "" {
		if accepting && user == nil {
			name := strings.TrimSpace(in.Name)
			if name == "" || utf8.RuneCountInString(name) > 120 {
				deny()
				return
			}
			ch, err := ceremony.BeginRegistration(&webauthn.User{Id: target, Name: email, DisplayName: name})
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
		name := strings.TrimSpace(in.Name)
		if name == "" || utf8.RuneCountInString(name) > 120 {
			deny()
			return
		}
		cred, err := ceremony.FinishRegistration(in.Challenge, target, bytes.NewReader(in.Credential))
		if err != nil {
			deny()
			return
		}
		existing, err := store.LookupByCredentialId(ctx, cred.CredentialId)
		if err != nil || existing != nil {
			deny()
			return
		}
		iid, err := identity.NewRandomId("")
		if err != nil {
			deny()
			return
		}
		if err = store.Create(identity.ContextWithSystemCredentialActor(ctx), iid, target, "Owner passkey", cred, target); err != nil {
			deny()
			return
		}
		if err = s.Store.CreateUserOnFirstLogin(ctx, target, name, email, "viewer", false, identity.UserProfileSeed{}); err != nil {
			deny()
			return
		}
		if err = s.Store.SetUserSignInPolicy(ctx, target, identity.SignInPolicyPasskeyOnly); err != nil {
			deny()
			return
		}
	} else {
		asserted, err := ceremony.FinishOwnership(in.Challenge, binding, bytes.NewReader(in.Credential), func(id string) (*webauthn.Row, error) { return store.LookupByCredentialId(ctx, id) })
		actor := cmd.Actor
		if accepting {
			actor = target
		}
		if err != nil || asserted.Origin != s.FirstOwner.Origin || memql.BareShortId(asserted.Row.UserId) != actor {
			deny()
			return
		}
		if err := store.RecordAssertion(identity.ContextWithSystemCredentialActor(ctx), &asserted.Row, asserted.SignCount, asserted.BackupState, time.Now().UTC()); err != nil {
			deny()
			return
		}
	}
	if accepting {
		cmd.Actor = target
		if _, err := o.Engine.Ownership(ctx, cmd); err != nil {
			deny()
			return
		}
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
	cmd.Scope, cmd.Email, cmd.Subject, cmd.Digest = scope, email, target, digest(raw)
	out, err := o.Engine.Ownership(ctx, cmd)
	if err != nil {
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
