package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// own_session_db_test.go -- a session ended for the person it signs in, and a
// session written for them. POSTGRES-GATED for the reason
// session_standing_db_test.go gives.

// A PERSON ENDS THEIR OWN SESSION AND NO OTHER. The operation writes under the
// server's origin, so whose session it is, is its own question, whatever the
// caller asked before.
func TestAPersonEndsTheirOwnSessionAndNoOther(t *testing.T) {
	store, engine, db := standingReplica(t)
	other, _, _ := standingReplica(t) // another node, which only reads
	if store == nil || other == nil {
		return
	}
	system := ContextWithSystemActor(context.Background())
	person, colleague := standingPerson(t, store, db, "writer"), standingPerson(t, store, db, "owner")
	theirs := standingSessionRow(t, store, db, colleague)
	// The schema allows a session that names its person by the subject alone, and one
	// that names nobody at all. No sign-in writes either.
	withoutUser := func(subject string) string {
		t.Helper()
		sid, _ := NewRandomId("")
		t.Cleanup(func() {
			_, _ = db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND id=?`, "v1:identity:authSession:"+sid)
		})
		if _, err := engine.Execute(auth.ContextWithInternalOrigin(system), `insert("v1:identity:authSession", id=`+dslJSONString(sid)+`, payload={"subject":`+dslJSONString(subject)+
			`,"tokenHash":`+dslJSONString(HashSessionToken(sid))+`,"source":"oidc_cookie","expiresAt":`+dslJSONString(time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano))+`})`); err != nil {
			t.Fatal(err)
		}
		return sid
	}
	bySubject, nobodys := withoutUser(colleague), withoutUser("")
	stands := func(sid string) bool {
		t.Helper()
		found, revoked, _, err := other.SessionRevocation(context.Background(), sid)
		if err != nil || !found {
			t.Fatalf("session %s: found=%v err=%v", sid, found, err)
		}
		return !revoked
	}

	for name, tc := range map[string]struct{ sid, person string }{
		"another person's session":                 {theirs, person},
		"another person's session, canonical id":   {"v1:identity:authSession:" + theirs, person},
		"another person's session, by its subject": {bySubject, person},
		"a session no row has":                     {"no-such-session", person},
		"no session":                               {" ", person},
		"nobody":                                   {theirs, ""},
		"nobody, and a session without a user":     {bySubject, ""},
		"nobody, and a session that names nobody":  {nobodys, ""},
		"a person's kind and no id":                {theirs, "v1:identity:user:"},
		"the subject the server writes as":         {theirs, SystemActorSubject},
		"the session's own id for a person":        {theirs, memqlengine.BareShortId(theirs)},
	} {
		if ended, err := store.RevokeOwnAuthSession(system, tc.sid, tc.person, "user_action"); ended || !errors.Is(err, ErrSessionOfAnother) {
			t.Errorf("%s: ended=%v, %v, want ErrSessionOfAnother", name, ended, err)
		}
	}
	if !stands(theirs) || !stands(bySubject) || !stands(nobodys) {
		t.Fatal("a session was ended for somebody it does not sign in")
	}
	if ended, err := store.RevokeOwnAuthSession(system, bySubject, memqlengine.BareShortId(colleague), "user_action"); !ended || err != nil || stands(bySubject) {
		t.Errorf("a session that names its person by the subject alone does not end for them: ended=%v, %v", ended, err)
	}

	// Their own, whichever way the two ids are spelled.
	for name, tc := range map[string]struct{ prefix, person string }{
		"bare ids":      {"", memqlengine.BareShortId(person)},
		"canonical ids": {"v1:identity:authSession:", person},
	} {
		sid := standingSessionRow(t, store, db, person)
		if ended, err := store.RevokeOwnAuthSession(system, tc.prefix+sid, tc.person, "user_action"); !ended || err != nil {
			t.Fatalf("%s: ended=%v, %v", name, ended, err)
		}
		if stands(sid) {
			t.Errorf("%s: the session still stands on another node", name)
		}
	}
}

// EVERY SESSION NAMES THE PERSON IT SIGNS IN. A person's own lists, and sign
// out everywhere with them, read by the row's userId, so a session is written
// with one also when the sign-in named the person by the subject alone.
func TestASessionIsItsPersonsAlsoWhenOnlyTheSubjectNamesThem(t *testing.T) {
	store, engine, db := standingReplica(t)
	if store == nil {
		return
	}
	user := standingPerson(t, store, db, "writer")
	bare := memqlengine.BareShortId(user)
	soon := time.Now().Add(time.Hour)
	want := map[string]bool{
		selfSessionRow(t, store, db, user, "", soon): true,
		selfSessionRow(t, store, db, bare, "", soon): true,
	}

	// A caller of the mutation that leaves the argument out altogether.
	sid, _ := NewRandomId("")
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM "MemoryNodes" WHERE concept='v1:identity:authSession' AND id=?`, "v1:identity:authSession:"+sid)
	})
	if _, err := engine.Execute(auth.ContextWithInternalOrigin(ContextWithSystemActor(context.Background())),
		`mutation createAuthSession(sessionId: `+dslJSONString(sid)+`, subject: `+dslJSONString(user)+`, tokenHash: `+dslJSONString(HashSessionToken(sid))+
			`, source: "oidc_cookie", expiresAt: `+dslJSONString(soon.UTC().Format(time.RFC3339Nano))+`)`); err != nil {
		t.Fatal(err)
	}
	want[sid] = true

	got := selfSessionIDs(t, store, user)
	for sid := range want {
		if !got[sid] {
			t.Errorf("session %s is not in its person's list", sid)
		}
	}
	if len(got) != len(want) {
		t.Errorf("the person has %d sessions listed, want %d", len(got), len(want))
	}
}
