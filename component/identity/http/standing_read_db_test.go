package http

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// standing_read_db_test.go -- the standing read against a real store: two
// identity servers over one database, a person signed in through the token
// endpoint, and the sign-out, the role change and the grant made the way the
// instance makes them.

// newStandingFixture is newLimitFixture with no limit, each server resolving
// access with its own engine, and grant resolution in place, as a node's
// engine puts it in place when it starts.
func newStandingFixture(t *testing.T) *limitFixture {
	t.Helper()
	f := newLimitFixture(t, 0)
	if f == nil {
		return nil
	}
	grants, members := auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	t.Cleanup(func() {
		auth.SetGrantSource(grants)
		auth.SetMembershipSource(members)
	})
	for _, s := range f.servers {
		engine := s.Store.Engine.(*memqlengine.MemQLEngine)
		engine.InstallGrantResolution()
		s.Access = engine
	}
	return f
}

// readStanding asks s's mounted route with an access token and requires an
// answer.
func readStanding(t *testing.T, s *Server, accessToken string) standingAnswer {
	t.Helper()
	mux := http.NewServeMux()
	s.Mount(mux)
	req := httptest.NewRequest(http.MethodGet, StandingPath, nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("the standing read answered %d %s", rec.Code, rec.Body.String())
	}
	var answer standingAnswer
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	return answer
}

// requireStands requires an answer that the sign-in stands, and returns its
// revision.
func requireStands(t *testing.T, answer standingAnswer) string {
	t.Helper()
	if answer.SignedOut || len(answer.Revision) != 64 {
		t.Fatalf("want a sign-in that stands with a revision, got %+v", answer)
	}
	return answer.Revision
}

// writeAsTheInstance runs a mutation the way the instance's own server-side
// code does: internal, under the system's credential.
func (f *limitFixture) writeAsTheInstance(t *testing.T, mutation string) {
	t.Helper()
	ctx := auth.ContextWithInternalOrigin(identity.ContextWithSystemCredentialActor(context.Background()))
	if _, err := f.servers[0].Store.Engine.Execute(ctx, mutation); err != nil {
		t.Fatalf("%s: %v", mutation, err)
	}
}

// THE SAME SIGN-IN, THE SAME REVISION. A re-read, a read on the other
// server, and a read with the token a refresh returned all answer the
// revision the first read did.
func TestAStandingSignInKeepsItsRevisionAcrossReadsServersAndARefresh(t *testing.T) {
	f := newStandingFixture(t)
	if f == nil {
		return
	}
	tokens := f.signIn(t, f.servers[0])

	first := requireStands(t, readStanding(t, f.servers[0], tokens.AccessToken))
	if again := requireStands(t, readStanding(t, f.servers[0], tokens.AccessToken)); again != first {
		t.Fatalf("a re-read moved the revision from %s to %s", first, again)
	}
	if other := requireStands(t, readStanding(t, f.servers[1], tokens.AccessToken)); other != first {
		t.Fatalf("the other server answered %s, the first %s", other, first)
	}

	rec := postMountedToken(t, f.servers[1], url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}, "client_id": {f.client},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh: %d %s", rec.Code, rec.Body.String())
	}
	var refreshed tokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &refreshed); err != nil {
		t.Fatal(err)
	}
	if after := requireStands(t, readStanding(t, f.servers[0], refreshed.AccessToken)); after != first {
		t.Fatalf("a refresh moved the revision from %s to %s", first, after)
	}
}

// A SIGN-OUT THROUGH THE REAL ENTRY POINT IS ANSWERED SIGNED OUT, on both
// servers, for the token the sign-in held before it signed out, which still
// has most of its life.
func TestASignOutIsAnsweredSignedOutOnEveryServer(t *testing.T) {
	f := newStandingFixture(t)
	if f == nil {
		return
	}
	tokens := f.signIn(t, f.servers[0])
	requireStands(t, readStanding(t, f.servers[1], tokens.AccessToken))

	mux := http.NewServeMux()
	f.servers[0].Mount(mux)
	body, err := json.Marshal(map[string]string{"refresh_token": tokens.RefreshToken})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/auth/logout", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d %s", rec.Code, rec.Body.String())
	}

	for i, s := range f.servers {
		if answer := readStanding(t, s, tokens.AccessToken); !answer.SignedOut || answer.Revision != "" {
			t.Fatalf("server %d answered %+v after the sign-out, want signed out and no revision", i, answer)
		}
	}
}

// A ROLE CHANGE MOVES THE REVISION AND ENDS NO SIGN-IN. The person's role is
// written as the administration writes it, which raises their counter; the
// token they held is now older than their role, and is still answered, with
// the new revision, which then holds still.
func TestARoleChangeMovesTheRevisionWithoutEndingTheSignIn(t *testing.T) {
	f := newStandingFixture(t)
	if f == nil {
		return
	}
	tokens := f.signIn(t, f.servers[0])
	before := requireStands(t, readStanding(t, f.servers[0], tokens.AccessToken))

	f.writeAsTheInstance(t, fmt.Sprintf(`mutation updateUser(userId: %s, payload: {role: "admin"})`, parser.QuoteString(f.person)))

	after := requireStands(t, readStanding(t, f.servers[1], tokens.AccessToken))
	if after == before {
		t.Fatal("a change of role left the revision where it was")
	}
	if again := requireStands(t, readStanding(t, f.servers[0], tokens.AccessToken)); again != after {
		t.Fatalf("the revision after the change moved again, from %s to %s", after, again)
	}
}

// A GRANT MOVES THE REVISION, AND ITS REVOKE MOVES IT BACK. A grant to the
// person of something their role lacks changes what they may do; taking it
// away gives them exactly the access they had, so the revision they had.
func TestAGrantMovesTheRevisionAndItsRevokeMovesItBack(t *testing.T) {
	authtest.RolesDecide(t)
	f := newStandingFixture(t)
	if f == nil {
		return
	}
	tokens := f.signIn(t, f.servers[0])
	before := requireStands(t, readStanding(t, f.servers[0], tokens.AccessToken))

	grantId := auth.GrantRowID(auth.SubjectKindUser, f.person, auth.VerbRead, "app:standing-probe")
	t.Cleanup(func() {
		_, _ = f.db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:rbac:grant' AND id=?`, grantId)
	})
	f.writeAsTheInstance(t, fmt.Sprintf(
		`mutation writeGrant(grantId: %s, subjectKind: "user", subjectId: %s, verb: "read", resourceType: "app:standing-probe", effect: "allow", grantedBy: "standing-test")`,
		parser.QuoteString(grantId), parser.QuoteString(f.person)))

	granted := requireStands(t, readStanding(t, f.servers[1], tokens.AccessToken))
	if granted == before {
		t.Fatal("a grant left the revision where it was")
	}

	f.writeAsTheInstance(t, fmt.Sprintf(`mutation deactivateGrant(grantId: %s)`, parser.QuoteString(grantId)))
	if revoked := requireStands(t, readStanding(t, f.servers[0], tokens.AccessToken)); revoked != before {
		t.Fatalf("revoking the grant answered %s, want the revision before it, %s", revoked, before)
	}
}
