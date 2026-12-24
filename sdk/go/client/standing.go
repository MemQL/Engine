package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// standing.go -- whether a sign-in still stands, asked of the sign-in node
// with the sign-in's own access token.
//
// A server that keeps work for a signed-in person asks this to learn that the
// sign-in has ended, or that what its person may do has changed: nothing is
// pushed to it. The answer is the sign-in node's GET /auth/standing.

// StandingPath is the sign-in node's route that answers whether a sign-in
// stands.
const StandingPath = "/auth/standing"

// Standing is the sign-in node's answer about one sign-in. Either it has
// ended (SignedOut), or it stands and its person's access has Revision: 64 hex
// digits, the same for the same access. A refresh, a second tab and a re-read
// keep it; a change of role, a grant, a group membership or an organization's
// apps move it.
type Standing struct {
	SignedOut bool   `json:"signedOut"`
	Revision  string `json:"revision,omitempty"`
}

// StandingError is a read the sign-in node did not answer with a standing. It
// says nothing about the sign-in: keep what you had and ask again.
type StandingError struct {
	StatusCode int    // the HTTP status
	Code       string // the node's errorCode, such as session_check_unavailable
	Message    string // the node's message: its fixed public message
	// Reference is the node's errorId, the reference of the line on its log
	// that says what went wrong. Quote it to whoever runs the node.
	Reference string
}

func (e *StandingError) Error() string {
	text := fmt.Sprintf("standing read: the sign-in node answered %d", e.StatusCode)
	if e.Code != "" {
		text += " " + e.Code
	}
	if e.Reference != "" {
		text += " (reference " + e.Reference + ")"
	}
	return text
}

// TokenRejected reports that the node did not accept the access token: none,
// not a token, or an expired one. Refresh it and ask again. An expired token
// is not a sign-out; a refresh of a sign-in that has ended fails on its own.
//
// It is false for a good token of a kind this route never takes, such as an
// assistant's, which is answered 401 too: a refresh gives another of that kind.
func (e *StandingError) TokenRejected() bool {
	return e != nil && e.StatusCode == http.StatusUnauthorized && e.Code != "caller_class_rejected"
}

// maxStandingBody bounds what is read of an answer.
const maxStandingBody = 64 << 10

// ReadStanding asks the sign-in node at signInBaseURL (such as
// "http://identity:8085") whether the sign-in accessToken belongs to still
// stands. A nil hc uses http.DefaultClient.
//
// Every answer other than a well-formed standing is an error, never a
// Standing: a refusal is a *StandingError, and a body that says neither
// "signed out" nor a revision is an error of its own. So no failure can be
// read as a sign-out or as a revision.
func ReadStanding(ctx context.Context, hc *http.Client, signInBaseURL, accessToken string) (Standing, error) {
	accessToken = strings.TrimSpace(accessToken)
	if accessToken == "" {
		return Standing{}, errors.New("standing read: no access token")
	}
	base, err := url.Parse(strings.TrimRight(strings.TrimSpace(signInBaseURL), "/"))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return Standing{}, fmt.Errorf("standing read: %q is not the sign-in node's http or https address", signInBaseURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String()+StandingPath, nil)
	if err != nil {
		return Standing{}, fmt.Errorf("standing read: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return Standing{}, fmt.Errorf("standing read: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxStandingBody))
	if err != nil {
		return Standing{}, fmt.Errorf("standing read: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		refused := &StandingError{StatusCode: resp.StatusCode}
		var reason struct {
			ErrorCode string `json:"errorCode"`
			Error     string `json:"error"`
			ErrorId   string `json:"errorId"`
		}
		if json.Unmarshal(body, &reason) == nil {
			refused.Code, refused.Message, refused.Reference = reason.ErrorCode, reason.Error, reason.ErrorId
		}
		return Standing{}, refused
	}
	var standing Standing
	if err := json.Unmarshal(body, &standing); err != nil {
		return Standing{}, fmt.Errorf("standing read: the answer is not a standing: %w", err)
	}
	if standing.SignedOut == (standing.Revision != "") {
		return Standing{}, errors.New("standing read: the answer is neither a sign-out nor a revision")
	}
	return standing, nil
}
