package http

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/magiclink"
	"github.com/MemQL/Engine/component/identity/webauthn"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// way_back.go -- POST /auth/way-back, with which the Manager helps the Owner back in, and asks
// for the instance when the Owner is gone (component/memql, way_back.go).
//
//	{"action": "read"}                  the ways back that stand, for the Owner and the Manager
//	{"action": "start", "kind": "link"} starts one, or reads how it stands
//	{"action": "end", "kind": "link"}   ends it, for either of the two
//	{"action": "start", "kind": "instance"}, {"action": "finish", "kind": "instance"}
//	                                    ask for the instance, and take it once it is ready
//
// The last two need a passkey. The first call answers {challenge, options}, and the same call
// with that challenge and the credential does it.
//
// Each answers {"waysBack": [...]}. No answer has an address or a link: the link goes to the
// Owner's address and nowhere else. Where roles decide there is no such call.

type wayBackInput struct {
	Action, Kind, Challenge string
	Credential              json.RawMessage
}

type wayBackAnswer struct {
	WaysBack []memqlengine.WayBack `json:"waysBack"`
	Taken    bool                  `json:"taken,omitempty"` // the instance is theirs now
}

func (s *Server) wayBackRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !auth.PlacesDecide() {
		http.NotFound(w, r)
		return
	}
	if !s.requireSecureRequest(w, r) {
		return
	}
	if shell := s.Cfg.ShellOrigin(); shell == "" || r.Header.Get("Origin") != shell || r.URL.RawQuery != "" {
		s.writeCodedError(w, r, http.StatusForbidden, "forbidden_origin", "a way back is asked for on the instance's own page")
		return
	}
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var in wayBackInput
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
		s.refuseWayBack(w, r, memqlengine.ErrWayBackNotYours)
		return
	}
	if in.Action != "read" {
		if ok, _ := passkeyLimiter(s).Allow(clientIP(r)); !ok {
			s.writeCodedError(w, r, http.StatusTooManyRequests, "rate_limited", "too many attempts from this address")
			return
		}
	}
	act := memqlengine.WayBackAct{Actor: claims.Subject, Session: claims.SessionId, Kind: in.Kind, Letters: s.sendsWaysBack(),
		Now: s.now(), SourceIP: clientIP(r), UserAgent: r.UserAgent()}
	r, cancel := toItsEnd(r)
	defer cancel()
	var err error
	taken := false
	if in.Kind == memqlengine.WayBackInstance && (in.Action == "start" || in.Action == "finish") {
		var goesOn bool
		if act.Passkey, goesOn, err = s.touchForWayBack(w, r, in, act); err == nil && !goesOn {
			return
		}
	}
	if err != nil {
		s.refuseWayBack(w, r, err)
		return
	}
	switch in.Action {
	case "read":
	case "finish":
		if err = s.Store.TakeOver(r.Context(), act); err == nil || errors.Is(err, memqlengine.ErrOwnershipUncertain) {
			taken = err == nil
			s.ownerClaimed(r.Context()) // they get a recovery key as every Owner does, if they are the Owner
			go s.SendLetters(context.WithoutCancel(r.Context()))
		}
	case "start":
		if _, err = s.Store.StartWayBack(r.Context(), act); err == nil {
			go s.SendLetters(context.WithoutCancel(r.Context()))
		}
	case "end":
		err = s.Store.EndWayBack(r.Context(), act)
	default:
		s.writeCodedError(w, r, http.StatusBadRequest, "bad_request", "unknown action")
		return
	}
	out := wayBackAnswer{WaysBack: []memqlengine.WayBack{}, Taken: taken}
	if err == nil && !taken {
		var stand []memqlengine.WayBack
		stand, err = s.Store.WaysBack(r.Context(), claims.Subject, act.Now)
		out.WaysBack = append(out.WaysBack, stand...)
	}
	if err != nil {
		s.refuseWayBack(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// touchForWayBack has a Manager touch their passkey for the instance, and answers with which one
// they did. Before that it asks whether they may. goesOn is false once the request is answered.
func (s *Server) touchForWayBack(w http.ResponseWriter, r *http.Request, in wayBackInput, act memqlengine.WayBackAct) (passkey string, goesOn bool, err error) {
	ctx := memqlengine.ContextWithFreshRead(r.Context())
	ceremony, err := s.webauthnCeremonyFor(r)
	if err != nil {
		return "", false, err
	}
	actor := memqlengine.BareShortId(act.Actor)
	binding := digest(strings.Join([]string{"way-back", in.Action, in.Kind, actor, act.Session}, "\x00"))
	if in.Challenge == "" {
		if in.Action == "finish" {
			err = s.Store.TakeOver(ctx, act)
		} else {
			var stands memqlengine.WayBack
			if stands, err = s.Store.StartWayBack(ctx, act); stands.Kind != "" {
				return "", true, err // they have asked, and read how it stands
			}
		}
		if err != nil {
			return "", false, err
		}
		challenge, err := ceremony.BeginOwnership(binding)
		if err != nil {
			return "", false, err
		}
		writeJSON(w, http.StatusOK, map[string]any{"challenge": challenge.ChallengeId, "options": challenge.Options})
		return "", false, nil
	}
	passkey, err = s.touched(ctx, r, ceremony, in.Challenge, binding, in.Credential, actor)
	if errors.Is(err, errPasskeyRefused) {
		s.writeCodedError(w, r, http.StatusForbidden, "passkey_refused", "this needs a passkey of the person who asks, touched for it on this page")
		return "", false, nil
	}
	return passkey, err == nil, err
}

var errPasskeyRefused = errors.New("this is no passkey of theirs that was touched for this")

// touched is the id of the passkey that somebody touched on the instance's own page for what
// binding says, as the use that it is: it calls off what waits for them not to be there.
func (s *Server) touched(ctx context.Context, r *http.Request, ceremony *webauthn.Ceremony, challenge, binding string, credential []byte, actor string) (string, error) {
	store := &webauthn.Store{Engine: s.Store.Engine, Logger: s.Logger}
	var unread error // a passkey that could not be read is not a wrong one
	asserted, err := ceremony.FinishOwnership(challenge, binding, bytes.NewReader(credential), func(id string) (row *webauthn.Row, err error) {
		row, unread = store.LookupByCredentialId(ctx, id)
		return row, unread
	})
	if unread != nil {
		return "", unread
	}
	if err != nil || asserted.Origin != s.Cfg.ShellOrigin() || memqlengine.BareShortId(asserted.Row.UserId) != actor {
		return "", errPasskeyRefused
	}
	if err := s.callOffRecovery(r, actor, asserted.Row.ID, "passkey"); errors.Is(err, identity.ErrAccessEnded) {
		return "", memqlengine.ErrSignInEnded
	} else if err != nil {
		return "", err
	}
	return asserted.Row.ID, store.RecordAssertion(identity.ContextWithSystemCredentialActor(ctx), &asserted.Row, asserted.SignCount, asserted.BackupState, s.now())
}

// refuseWayBack answers a refusal of the engine, or that it could not say.
func (s *Server) refuseWayBack(w http.ResponseWriter, r *http.Request, err error) {
	var refusal *memqlengine.BuiltinRefusal
	if errors.As(err, &refusal) {
		s.writeCodedError(w, r, http.StatusForbidden, refusal.Code, refusal.Sentence)
		return
	}
	if errors.Is(err, memqlengine.ErrOwnershipUncertain) {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, "ownership_uncertain",
			"whether the instance changed hands could not be read; look who holds it before you try again. If it is you, make yourself a recovery key", "error", err.Error())
		return
	}
	w.Header().Set("Retry-After", "1")
	s.writeCodedError(w, r, http.StatusServiceUnavailable, "way_back_unavailable", "how a way back stands could not be read or stored; try again", "error", err.Error())
}

// sendsWaysBack reports whether this instance can write to its Owner and has a page for the link.
func (s *Server) sendsWaysBack() bool { return s.RecoveryLetters != nil && s.Cfg.ShellOrigin() != "" }

// sendWayBack sends a letter of a way back. The link is made here, for this letter alone, and
// only its hash is stored. Nothing that is returned or logged has the link.
func (s *Server) sendWayBack(ctx context.Context, letter memqlengine.IdentityLetter) error {
	said := magiclink.RecoveryLetter{To: letter.To, About: letter.Kind, DaysLeft: letter.DaysLeft, Name: letter.Name, OpensAt: letter.OpensAt}
	if letter.Kind == memqlengine.LetterWayBackLink {
		if !s.sendsWaysBack() {
			return errors.New("there is no page for the link")
		}
		plain, hash, err := enrolment.Mint()
		if err != nil {
			return err
		}
		id, err := enrolment.NewId()
		if err != nil {
			return err
		}
		if said.OpensAt, err = s.Store.WayBackLinkFor(ctx, letter, memqlengine.NewLink{ID: id, Hash: hash}, s.now()); err != nil {
			return err
		}
		said.Link = s.Cfg.ShellOrigin() + "/identity/enroll#code=" + url.QueryEscape(plain)
	}
	return s.RecoveryLetters(ctx, said)
}
