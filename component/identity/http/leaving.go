package http

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// leaving.go -- POST /auth/leave, with which somebody leaves the team (component/memql,
// person_removal.go).
//
//	{}                                     what it comes to, and a challenge for their passkey
//	{"revision", "challenge", "credential"} leaves, when that is still what it comes to
//
// Whoever has no passkey gets no challenge, and is told whom to ask instead.
//
// All their access ends with it, also the sign-in that asked. The Owner can't leave. Where roles
// decide there is no such call.

// leavesTeam is what the engine does for it.
type leavesTeam interface {
	CheckLeaving(ctx context.Context, person string) (memqlengine.Removal, error)
	LeaveTeam(ctx context.Context, person, revision string) (memqlengine.Removal, error)
}

var _ leavesTeam = (*memqlengine.MemQLEngine)(nil)

type leavingInput struct {
	Revision, Challenge string
	Credential          json.RawMessage
}

// leavingAnswer is what leaving comes to, for the person themselves.
type leavingAnswer struct {
	Place           string               `json:"place"`
	Roles           []string             `json:"roles"` // by name
	GoesOn          []memqlengine.GoesOn `json:"goesOn"`
	BroughtIn       []string             `json:"broughtIn"` // whom they brought in, by name
	DaysToKeep      int                  `json:"daysToKeep"`
	DaysToBringBack int                  `json:"daysToBringBack"`
	// What ends of theirs, as it is counted now, and after how many days their data is
	// erased, 0 where the instance keeps it. Says has it in sentences.
	SignInKeys      int      `json:"signInKeys"`
	Sessions        int      `json:"sessions"`
	Connections     int      `json:"connections"`
	Invitations     int      `json:"invitations"`
	ErasedAfterDays int      `json:"erasedAfterDays"`
	Says            []string `json:"says"`
	Revision        string   `json:"revision"`
	HasPasskey      bool     `json:"hasPasskey"` // without one there is no challenge
	Challenge       string   `json:"challenge"`
	Options         any      `json:"options"`
}

func (s *Server) leavingRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !auth.PlacesDecide() {
		http.NotFound(w, r)
		return
	}
	if !s.requireSecureRequest(w, r) {
		return
	}
	shell := s.Cfg.ShellOrigin()
	if shell == "" || r.Header.Get("Origin") != shell || r.URL.RawQuery != "" {
		s.writeCodedError(w, r, http.StatusForbidden, "forbidden_origin", "somebody leaves on the instance's own page")
		return
	}
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var in leavingInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPasskeyRegisterBody))
	dec.DisallowUnknownFields()
	if kind != "application/json" || dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
		s.writeCodedError(w, r, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	claims, ok := s.requireStandingBearer(w, r)
	if !ok {
		return
	}
	if claims.SessionId == "" || claims.Class != "" && claims.Class != identity.ClassUser {
		s.writeCodedError(w, r, http.StatusForbidden, auth.PersonSessionRequired, "sign in yourself to leave the team")
		return
	}
	if ok, _ := passkeyLimiter(s).Allow(clientIP(r)); !ok {
		s.writeCodedError(w, r, http.StatusTooManyRequests, "rate_limited", "too many passkey attempts from this address")
		return
	}
	r, cancel := toItsEnd(r)
	defer cancel()
	ctx := memqlengine.ContextWithFreshRead(r.Context())
	ceremony, err := s.webauthnCeremonyFor(r)
	if err != nil {
		s.refuseLeaving(w, r, err)
		return
	}
	team, ok := s.Store.Engine.(leavesTeam)
	if !ok {
		s.refuseLeaving(w, r, errors.New("this node keeps no team"))
		return
	}
	person := memqlengine.BareShortId(claims.Subject)
	// A touch is good for leaving alone, as it was shown.
	binding := func(revision string) string {
		return digest(strings.Join([]string{"leave", person, claims.SessionId, revision}, "\x00"))
	}
	if in.Challenge == "" {
		is, err := team.CheckLeaving(ctx, person)
		if err != nil {
			s.refuseLeaving(w, r, err)
			return
		}
		answer := leavingAnswer{Place: string(is.Place), Roles: []string{}, GoesOn: append([]memqlengine.GoesOn{}, is.GoesOn...), BroughtIn: []string{},
			DaysToKeep: int(memqlengine.StaysWithoutManager.Hours() / 24), DaysToBringBack: int(memqlengine.RemovedDataStays.Hours() / 24),
			SignInKeys: is.Keys, Sessions: is.Sessions, Connections: is.Connections, Invitations: is.Invitations,
			Says:     []string{"All your access ends at once: your passkeys and tokens, your sign-ins, the connections of your agent providers, and the invitations that you sent and nobody has accepted yet."},
			Revision: is.Revision, HasPasskey: is.Passkeys > 0}
		if erases, err := memqlengine.ErasingIsOn(); err == nil && erases {
			answer.ErasedAfterDays = answer.DaysToBringBack
			answer.Says = append(answer.Says, fmt.Sprintf("After %d days your data is erased. Your name stays, with what you did for the organization.", answer.ErasedAfterDays))
		}
		for _, role := range is.Roles {
			answer.Roles = append(answer.Roles, role.Name)
		}
		for _, one := range is.BroughtIn {
			answer.BroughtIn = append(answer.BroughtIn, one.Name)
		}
		if !answer.HasPasskey {
			whom := "the Owner or a Manager"
			if is.Place == auth.PlaceManager {
				whom = "the Owner"
			}
			answer.Says = append(answer.Says, "Leaving needs a passkey, and you have none. Add one first, or ask "+whom+" to remove you from the team.")
			writeJSON(w, http.StatusOK, answer)
			return
		}
		challenge, err := ceremony.BeginOwnership(binding(is.Revision))
		if err != nil {
			s.refuseLeaving(w, r, err)
			return
		}
		answer.Challenge, answer.Options = challenge.ChallengeId, challenge.Options
		writeJSON(w, http.StatusOK, answer)
		return
	}
	store := &webauthn.Store{Engine: s.Store.Engine, Logger: s.Logger}
	var unread error // a passkey that could not be read is not a wrong one
	asserted, err := ceremony.FinishOwnership(in.Challenge, binding(in.Revision), bytes.NewReader(in.Credential), func(id string) (row *webauthn.Row, err error) {
		row, unread = store.LookupByCredentialId(ctx, id)
		return row, unread
	})
	if unread != nil {
		s.refuseLeaving(w, r, unread)
		return
	}
	if err != nil || asserted.Origin != shell || memqlengine.BareShortId(asserted.Row.UserId) != person {
		s.writeCodedError(w, r, http.StatusForbidden, "passkey_refused", "this needs a passkey of the person who leaves, touched for it on this page")
		return
	}
	if err := s.callOffRecovery(r, person, asserted.Row.ID, "passkey"); err != nil {
		if errors.Is(err, identity.ErrAccessEnded) {
			err = memqlengine.ErrSignInEnded
		}
		s.refuseLeaving(w, r, err)
		return
	}
	if err := store.RecordAssertion(identity.ContextWithSystemCredentialActor(ctx), &asserted.Row, asserted.SignCount, asserted.BackupState, s.now()); err != nil {
		s.refuseLeaving(w, r, err)
		return
	}
	if _, err := team.LeaveTeam(ctx, person, in.Revision); err != nil {
		s.refuseLeaving(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"left": true})
}

// refuseLeaving answers a refusal of the engine, or that it could not say.
func (s *Server) refuseLeaving(w http.ResponseWriter, r *http.Request, err error) {
	var no *memqlengine.RoleRefusal
	var ended *memqlengine.BuiltinRefusal
	switch {
	case errors.As(err, &no):
		s.writeCodedError(w, r, http.StatusForbidden, no.Code, no.Message)
	case errors.Is(err, memqlengine.ErrSignInEnded) && errors.As(err, &ended):
		s.writeCodedError(w, r, http.StatusForbidden, ended.Code, ended.Sentence)
	default:
		w.Header().Set("Retry-After", "1")
		s.writeCodedError(w, r, http.StatusServiceUnavailable, "leaving_unavailable", "whether you left could not be read or stored; look before you try again", "error", err.Error())
	}
}
