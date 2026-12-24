package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// standing_test.go -- ReadStanding against canned answers of the sign-in
// node's standing route. app's fresh-nodes test asks the real route.

// standingNode answers the standing route with one status and body, and
// records what it was asked.
func standingNode(t *testing.T, status int, body string) (*httptest.Server, *http.Request) {
	t.Helper()
	asked := &http.Request{}
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*asked = *r.Clone(context.Background())
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(node.Close)
	return node, asked
}

func TestReadStandingReturnsTheRevisionOfASignInThatStands(t *testing.T) {
	revision := "4ef733d5a5317a939ab5e8aadd3077267c87e2fc7f5da18dc46d13790897f9c7"
	node, asked := standingNode(t, http.StatusOK, `{"signedOut":false,"revision":"`+revision+`"}`)

	standing, err := ReadStanding(context.Background(), nil, node.URL+"/", "access-1")
	require.NoError(t, err)
	require.Equal(t, Standing{Revision: revision}, standing)
	require.Equal(t, http.MethodGet, asked.Method)
	require.Equal(t, StandingPath, asked.URL.Path)
	require.Equal(t, "Bearer access-1", asked.Header.Get("Authorization"))
}

func TestReadStandingReturnsASignOut(t *testing.T) {
	node, _ := standingNode(t, http.StatusOK, `{"signedOut":true}`)

	standing, err := ReadStanding(context.Background(), node.Client(), node.URL, "access-1")
	require.NoError(t, err)
	require.Equal(t, Standing{SignedOut: true}, standing)
}

// AN ANSWER THAT IS NOT A STANDING IS AN ERROR. A refusal, an outage and a
// body that says neither "signed out" nor a revision all come back as errors,
// so a caller never mistakes one for a sign-out or for a revision. A refused
// token says so, for the caller to refresh it and ask again, unless it is of a
// kind that is refused however new it is.
func TestReadStandingTurnsEveryOtherAnswerIntoAnError(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		code     string
		rejected bool
	}{
		{"an expired token", http.StatusUnauthorized, `{"success":false,"errorCode":"unauthenticated","error":"token rejected"}`, "unauthenticated", true},
		{"not a person's own session", http.StatusForbidden, `{"success":false,"errorCode":"caller_class_rejected"}`, "caller_class_rejected", false},
		{"an assistant's token", http.StatusUnauthorized, `{"success":false,"errorCode":"caller_class_rejected"}`, "caller_class_rejected", false},
		{"a read that failed", http.StatusServiceUnavailable, `{"success":false,"errorCode":"session_check_unavailable"}`, "session_check_unavailable", false},
		{"a body that is not JSON", http.StatusOK, `<html>`, "", false},
		{"neither signed out nor a revision", http.StatusOK, `{"signedOut":false}`, "", false},
		{"signed out with a revision", http.StatusOK, `{"signedOut":true,"revision":"abc"}`, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			node, _ := standingNode(t, c.status, c.body)

			standing, err := ReadStanding(context.Background(), nil, node.URL, "access-1")
			require.Error(t, err)
			require.Equal(t, Standing{}, standing)
			var refused *StandingError
			if c.status != http.StatusOK {
				require.True(t, errors.As(err, &refused), "%v", err)
				require.Equal(t, c.status, refused.StatusCode)
				require.Equal(t, c.code, refused.Code)
				require.Equal(t, c.rejected, refused.TokenRejected())
			}
		})
	}
}

func TestReadStandingAsksNothingWithoutATokenOrANode(t *testing.T) {
	node, asked := standingNode(t, http.StatusOK, `{"signedOut":true}`)

	_, err := ReadStanding(context.Background(), nil, node.URL, " ")
	require.Error(t, err)
	_, err = ReadStanding(context.Background(), nil, "", "access-1")
	require.Error(t, err)
	_, err = ReadStanding(context.Background(), nil, "identity.internal:8085", "access-1")
	require.Error(t, err)
	require.Empty(t, asked.Method, "a read without a token or a node address was sent")
}
