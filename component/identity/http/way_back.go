package http

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/enrolment"
	"github.com/MemQL/Engine/component/identity/magiclink"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// way_back.go -- POST /auth/way-back, with which the Manager helps the Owner back in
// (component/memql, way_back.go).
//
//	{"action": "read"}                  the ways back that stand, for the Owner and the Manager
//	{"action": "start", "kind": "link"} starts one, or reads how it stands
//	{"action": "end", "kind": "link"}   ends it, for either of the two
//
// Each answers {"waysBack": [...]}. No answer has an address or a link: the link goes to the
// Owner's address and nowhere else. Where roles decide there is no such call.

type wayBackInput struct{ Action, Kind string }

type wayBackAnswer struct {
	WaysBack []memqlengine.WayBack `json:"waysBack"`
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
	act := memqlengine.WayBackAct{Actor: claims.Subject, Session: claims.SessionId, Kind: in.Kind, Letters: s.sendsWaysBack(),
		Now: s.now(), SourceIP: clientIP(r), UserAgent: r.UserAgent()}
	r, cancel := toItsEnd(r)
	defer cancel()
	var err error
	switch in.Action {
	case "read":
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
	out := wayBackAnswer{WaysBack: []memqlengine.WayBack{}}
	if err == nil {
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

// refuseWayBack answers a refusal of the engine, or that it could not say.
func (s *Server) refuseWayBack(w http.ResponseWriter, r *http.Request, err error) {
	var refusal *memqlengine.BuiltinRefusal
	if errors.As(err, &refusal) {
		s.writeCodedError(w, r, http.StatusForbidden, refusal.Code, refusal.Sentence)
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
	said := magiclink.RecoveryLetter{To: letter.To, About: letter.Kind}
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
