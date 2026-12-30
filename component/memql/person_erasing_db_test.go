package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// removedDaysAgo has a removal be so many days older.
func removedDaysAgo(t *testing.T, e *MemQLEngine, person string, days int) {
	t.Helper()
	at := time.Now().Add(-time.Duration(days) * 24 * time.Hour).UTC().Format(time.RFC3339Nano)
	done, err := e.database().ExecContext(context.Background(), `UPDATE "MemoryNodes" SET payload = jsonb_set(payload, '{removedAt}', to_jsonb(?::text)) WHERE id = ? AND payload->>'removedAt' <> ''`, at, userRef(person))
	require.NoError(t, err)
	changed, _ := done.RowsAffected()
	require.NotZero(t, changed)
	olderBy(t, e, fmt.Sprintf("%d days", days), `id = ? AND coalesce(payload->>'removedAt', '') = ''`, userRef(person)) // what was stored of them before it
}

// olderBy has the rows of the condition be so much older. A row does not move between the parts
// of the table, so it is stored anew.
func olderBy(t *testing.T, e *MemQLEngine, by, where string, args ...any) {
	t.Helper()
	const columns = `id, "createdBy", schema, payload, metadata, "type", concept, provenance`
	_, err := e.database().ExecContext(context.Background(), `WITH gone AS (DELETE FROM "MemoryNodes" WHERE `+where+` RETURNING *)
		INSERT INTO "MemoryNodes" ("createdAt", `+columns+`) SELECT "createdAt" - ?::interval, `+columns+` FROM gone`, append(args, by)...)
	require.NoError(t, err)
}

// tablesNaming are the tables that have this text in a row, in small letters or not.
func tablesNaming(t *testing.T, e *MemQLEngine, text string) (tables []string) {
	t.Helper()
	ctx := context.Background()
	var all []string
	require.NoError(t, e.database().NewRaw(`SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' ORDER BY 1`).Scan(ctx, &all))
	require.NotEmpty(t, all)
	for _, table := range all {
		var rows []string
		require.NoError(t, e.database().NewRaw(`SELECT x::text FROM ? x WHERE position(lower(?) IN lower(x::text)) > 0`, bun.Ident(table), text).Scan(ctx, &rows))
		for _, row := range rows {
			tables = append(tables, table+": "+row)
		}
	}
	return tables
}

func versionsLeft(t *testing.T, e *MemQLEngine, concept, id string) (versions int) {
	t.Helper()
	require.NoError(t, e.database().NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept = ? AND id = ?`, concept, concept+":"+id).Scan(context.Background(), &versions))
	return versions
}

const theirAddress = "mia.o+x@example.test"

// somebodyToErase is a member with their address in rows of every sort, whom the Owner removed
// 31 days ago.
func somebodyToErase(t *testing.T) (e, other *MemQLEngine, reads string) {
	t.Helper()
	e, other, reads, _ = teamToLeave(t)
	ctx := context.Background()
	plantClientMembership(t, e, "member", "removed", "viewer") // the fixture has them in a client's account
	changePerson(t, e, "member", `{displayName: "Mia Example", firstName: "Mia", lastName: "Example", phone: "0123 456", primaryEmail: "Mia.old@example.test"}`)
	changePerson(t, e, "member", `{primaryEmail: "Mia.O+x@example.test"}`)
	changePerson(t, e, "stranger", `{primaryEmail: "her-mia.o+x@example.test"}`) // another address, with theirs in it
	seedAccessOf(t, e, "member")
	seedInvitationBy(t, e, "sent", "member", "accepted", reads)
	seed := func(concept, id string, payload map[string]any) { seedAuthorityFixture(t, e, concept, id, payload) }
	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	seed(conceptIdentityInvitation, "to-them", map[string]any{"kind": "user", "status": "accepted", "inviterId": userRef("stranger"), "inviteeEmail": theirAddress, "inviteeName": "Mia"})
	seed("v1:identity:accessRequest", "asked", map[string]any{"email": "MIA.O+X@example.test", "name": "Mia", "status": "approved"})
	seed("v1:identity:magicLinkRequest", "letter", map[string]any{"email": theirAddress, "tokenHash": "h", "expiresAt": soon})
	seed("v1:identity:clusterSettings", "of-then", map[string]any{"brandName": "Ours", "bootstrapEmail": theirAddress, "bootstrapFirstName": "Mia", "bootstrapPhone": "0123 456", "bootstrapBirthdate": "2000-01-02",
		"accessRequestNotifyEmails": theirAddress + ",her-" + theirAddress})
	entry := map[string]any{"occurredAt": soon, "category": "identity", "action": "of_then", "actorUserId": userRef("member"), "actorEmail": theirAddress, "targetEmail": "her-" + theirAddress, "outcome": "failure",
		"failureReason": "no letter to <" + theirAddress + ">", "detail": map[string]any{"name": "Mia Example", "body": "Hello\n" + theirAddress + "\tand mia.old@example.test.",
			"link": "https://os.example.test/?email=mia.o%2Bx%40example.test&x=1", "longer": theirAddress + ".org"}}
	seed(conceptIdentityAuditEvent, "of-then", entry)
	seed("v1:identity:authActivity", "of-then", entry)
	seed("v1:platform:outboundRequest", "letter", map[string]any{"medium": "email", "target": theirAddress, "subject": "Hello Mia", "body": "Dear Mia, " + theirAddress, "status": "sent"})
	seed("v1:platform:inboundRequest", "letter", map[string]any{"medium": "email", "source": "mail", "body": `{"from":"` + theirAddress + `"}`, "status": "processed"})
	seed("v1:platform:globalVariable", "WRITE_TO", map[string]any{"name": "WRITE_TO", "value": "then: " + theirAddress})
	seed("v1:platform:globalVariable", "WRITE_TO", map[string]any{"name": "WRITE_TO", "value": theirAddress})
	seed("v1:platform:globalVariable", "WROTE_TO", map[string]any{"name": "WROTE_TO", "value": theirAddress})
	seed("v1:platform:globalVariable", "WROTE_TO", map[string]any{"name": "WROTE_TO", "value": "her-" + theirAddress})
	seed(conceptAccount, "a-client", map[string]any{"name": "A client", "ownerUserId": userRef("primary-owner"), "primaryContactName": "Mia", "primaryContactEmail": theirAddress, "status": "active"})
	seed(conceptIdentityAccount, "note", map[string]any{"ownerUserId": "member", "name": "A customer", "status": "active"})
	seed(conceptIdentityAccount, "handed-on", map[string]any{"ownerUserId": "member", "name": "Another", "status": "active"})
	seed(conceptIdentityAccount, "handed-on", map[string]any{"ownerUserId": "stranger", "name": "Another", "status": "active"})
	seed("v1:common:attachment", "picture", map[string]any{"fileName": "me.png", "uploadedBy": userRef("member"), "status": "ready", "blobUrl": "spaces/me.png"})
	seed("v1:rbac:grant", "g", map[string]any{"subjectKind": "user", "subjectId": "member", "verb": "read", "resourceType": "data", "effect": "allow", "active": false})
	for _, statement := range []string{
		`INSERT INTO session_account (session_id, user_id, set_by, set_at) VALUES ('s-erase', 'member', 'default', now())`,
		`INSERT INTO account_last_used (user_id, account_id, set_at) VALUES ('v1:identity:user:member', 'self', now()) ON CONFLICT (user_id) DO NOTHING`,
		`INSERT INTO account_notice (id, account_id, kind, recipient_user_id, facts) VALUES ('to-them', 'self', 'x', 'member', '{}'), ('about-them', 'self', 'x', 'stranger', '{"who": "` + theirAddress + `"}')`,
		`INSERT INTO identity_letter (id, kind, about, round, recipient_user_id, due_at, address) VALUES ('erase', 'taken-over', 'a-way', 'taken', 'member', now(), '` + theirAddress + `')`,
		`INSERT INTO memql_access_request_notices (recipient, claimed_at) VALUES ('` + theirAddress + `', now())`,
		`INSERT INTO identity_bootstrap_enrollment (token_hash, payload, expires_at) VALUES ('erase', '{"Settings": {"BootstrapEmail": "` + theirAddress + `"}}', now())`,
		`INSERT INTO account_row_moves (concept, row_id, to_account, moved_by, note) VALUES ('c', 'r-erase', 'self', 'member', 'for ` + theirAddress + `')`,
	} {
		_, err := e.database().ExecContext(ctx, statement)
		require.NoError(t, err, statement)
	}
	t.Cleanup(func() {
		for _, statement := range []string{`DELETE FROM session_account WHERE session_id = 's-erase'`, `DELETE FROM account_last_used WHERE user_id LIKE '%member'`, `DELETE FROM account_notice WHERE id IN ('to-them', 'about-them')`,
			`DELETE FROM memql_access_request_notices`, `DELETE FROM identity_letter WHERE id = 'erase'`, `DELETE FROM identity_bootstrap_enrollment WHERE token_hash = 'erase'`, `DELETE FROM account_row_moves WHERE row_id = 'r-erase'`} {
			_, err := e.database().ExecContext(ctx, statement)
			assert.NoError(t, err, statement)
		}
	})
	_, err := removes(e, "stranger", "member", nil)
	require.NoError(t, err)
	removedDaysAgo(t, e, "member", 31)
	answersErasing(t, func(context.Context, *sql.Tx, string, []string) error { return nil })
	return e, other, reads
}

// answersErasing has an app answer for erasing somebody, with their files.
func answersErasing(t *testing.T, how Erases) {
	t.Helper()
	UnregisterErasing("first")
	RegisterErasing("first", ErasingAnswer{Files: true, Erases: how})
	t.Cleanup(func() { UnregisterErasing("first") })
}

// NOBODY IS ERASED, NOR MARKED, while a kind in the store has no answer from any app of this
// node, or nobody deletes the files that they uploaded. That there is nothing to erase is one.
func TestNobodyIsErasedWithoutAnAnswerForEveryKind(t *testing.T) {
	e, _, _ := somebodyToErase(t)
	ctx := context.Background()
	const kind = "v1:letterbox:letter"
	seedAuthorityFixture(t, e, kind, "one", map[string]any{"to": "somebody"})
	versions := allRowVersions(t, e)
	waits := func(what string) {
		t.Helper()
		erased, err := e.EraseWhoeverIsDue(ctx)
		require.ErrorContains(t, err, what)
		require.Zero(t, erased)
		require.Equal(t, versions, allRowVersions(t, e))
	}
	seedAuthorityFixture(t, e, "v1:platform:siteAccess", "old", map[string]any{"email": theirAddress}) // the Engine had it once
	versions = allRowVersions(t, e)
	waits(kind)
	RegisterErasing("letterbox", ErasingAnswer{Kinds: []string{kind}})
	t.Cleanup(func() { UnregisterErasing("letterbox") })
	UnregisterErasing("first")
	waits("files")
	answersErasing(t, func(context.Context, *sql.Tx, string, []string) error { return nil })
	erased, err := e.EraseWhoeverIsDue(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, erased)
	require.Empty(t, storedVersionOf(t, e, "v1:platform:siteAccess", "old")["email"])
}

// NOBODY IS ERASED WHILE A TABLE HAS ROWS THAT NO APP SPEAKS FOR. The table is named, also when
// it is empty, and one in a schema that an answer names is found there too.
func TestATableWithoutAnAnswer(t *testing.T) {
	e, _, _ := somebodyToErase(t)
	ctx, db := context.Background(), e.database()
	do := func(statement string) {
		t.Helper()
		_, err := db.ExecContext(ctx, statement)
		require.NoError(t, err)
	}
	refuses := func(names ...string) {
		t.Helper()
		erased, err := e.EraseWhoeverIsDue(ctx)
		require.Zero(t, erased)
		for _, name := range names {
			require.ErrorContains(t, err, name)
		}
		require.NotEmpty(t, storedVersionOf(t, e, conceptIdentityUser, "member")["primaryEmail"])
	}
	answers := func(tables ...string) {
		t.Helper()
		UnregisterErasing("notes")
		RegisterErasing("notes", ErasingAnswer{Tables: tables})
	}
	t.Cleanup(func() {
		UnregisterErasing("notes")
		_, err := db.ExecContext(ctx, `DROP TABLE IF EXISTS "notes_Read"; DROP SCHEMA IF EXISTS notes_apart CASCADE`)
		require.NoError(t, err)
	})
	require.NoError(t, e.TablesWithoutAnswer(ctx))
	do(`CREATE TABLE "notes_Read" (person text)`)
	do(`CREATE SCHEMA notes_apart`)
	do(`CREATE TABLE notes_apart.kept (person text)`)
	do(`CREATE TABLE notes_apart.identity_letter (person text)`)
	require.ErrorContains(t, e.TablesWithoutAnswer(ctx), "notes_Read")
	do(`INSERT INTO "notes_Read" VALUES ('member')`)
	refuses("notes_Read")

	answers("notes_Read", "notes_apart.kept")
	require.ErrorContains(t, e.TablesWithoutAnswer(ctx), "notes_apart.identity_letter", "the Engine speaks for its own alone")
	do(`INSERT INTO notes_apart.identity_letter VALUES ('member')`)
	refuses("notes_apart.identity_letter")
	answers(currentSchema(t, e)+".notes_Read", "notes_apart.kept", "notes_apart.identity_letter")
	require.NoError(t, e.TablesWithoutAnswer(ctx))
	answers("notes_Read") // an empty one stops nobody
	do(`DELETE FROM "notes_Read"`)
	UnregisterErasing("notes")
	require.Error(t, e.TablesWithoutAnswer(ctx))
	erased, err := e.EraseWhoeverIsDue(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, erased)
}

func currentSchema(t *testing.T, e *MemQLEngine) (schema string) {
	t.Helper()
	require.NoError(t, e.database().NewRaw(`SELECT current_schema()`).Scan(context.Background(), &schema))
	return schema
}

// WHILE AN APP CAN'T SAY WHICH OF ITS SETTINGS HAVE THE ADDRESS nobody is taken off the team or
// erased. Else whoever removes them is told of those beside the Engine's own.
func TestTheSettingsOfAnAppWithTheAddressAreTold(t *testing.T) {
	e, _, reads := somebodyToErase(t)
	newMember(t, e, "another", "primary-owner", reads)
	changePerson(t, e, "another", `{primaryEmail: "another@example.test"}`)
	ctx := context.Background()
	var unread error
	RegisterErasing("campaigns", ErasingAnswer{Names: func(_ context.Context, _ *sql.DB, addresses []string) ([]string, error) {
		return []string{strings.ToUpper(addresses[0]), "The sender " + addresses[0], "/from?a=" + strings.ReplaceAll(addresses[0], "@", "%40"), "The team"}, unread
	}})
	t.Cleanup(func() { UnregisterErasing("campaigns") })
	is, err := e.CheckRemoval(ctx, "primary-owner", "another")
	require.NoError(t, err)
	require.Equal(t, []HoldsAddress{{"campaigns", "/from?a="}, {"campaigns", "The sender"}, {"campaigns", "The team"}, {"campaigns", "a setting"}}, is.Settings, "without the address")
	unread = errors.New("the table is locked")
	_, err = e.CheckRemoval(ctx, "primary-owner", "another")
	require.Error(t, err)
	erased, err := e.EraseWhoeverIsDue(ctx)
	require.ErrorContains(t, err, "campaigns")
	require.Zero(t, erased)
	require.NotEmpty(t, storedVersionOf(t, e, conceptIdentityUser, "member")["primaryEmail"])
	require.Empty(t, storedVersionOf(t, e, conceptIdentityUser, "member")["erasedAt"], "nobody is marked")
	unread = nil
	erased, err = e.EraseWhoeverIsDue(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, erased)
}

// A name of before that a program declares now is asked about like any other: the list is for
// what nothing declares.
func TestAKindOfBeforeThatIsDeclaredNeedsAnAnswer(t *testing.T) {
	e, _, _ := somebodyToErase(t)
	ctx := context.Background()
	const kind = "v1:platform:siteAccess"
	seedAuthorityFixture(t, e, kind, "now", map[string]any{"email": theirAddress})
	registry := memorynodes.DefaultRegistry().(*memorynodes.MemoryRegistry)
	registry.MergeAll(map[string]*memorynodes.Concept{kind: {Name: kind}})
	t.Cleanup(func() { registry.Remove(kind) })
	erased, err := e.EraseWhoeverIsDue(ctx)
	require.ErrorContains(t, err, kind)
	require.Zero(t, erased)
	RegisterErasing("sites", ErasingAnswer{Kinds: []string{kind}})
	t.Cleanup(func() { UnregisterErasing("sites") })
	erased, err = e.EraseWhoeverIsDue(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, erased)
	require.Equal(t, theirAddress, storedVersionOf(t, e, kind, "now")["email"], "what becomes of it is the app's to say")
}

// Whoever is marked and is active again by whatever way is left alone.
func TestWhoeverIsActiveIsNotErasedAfterTheMark(t *testing.T) {
	e, _, _ := somebodyToErase(t)
	row := storedVersionOf(t, e, conceptIdentityUser, "member")
	row["erasedAt"], row["active"] = row["removedAt"], true
	seedAuthorityFixture(t, e, conceptIdentityUser, "member", row)
	versions := allRowVersions(t, e)
	did, err := e.eraseMarked(context.Background(), "member", nil)
	require.NoError(t, err)
	require.False(t, did)
	require.Equal(t, versions, allRowVersions(t, e))
}

// AFTER THIRTY DAYS ONLY THE NAME IS LEFT: of the person one version with their id and name, and
// no row of any table or version that has an address of theirs.
func TestAfterThirtyDaysOnlyTheNameIsLeft(t *testing.T) {
	e, other, reads := somebodyToErase(t)
	ctx := context.Background()
	asked := 0
	answersErasing(t, func(ctx context.Context, tx *sql.Tx, person string, addresses []string) error {
		asked++
		assert.Equal(t, []any{"member", []string{"member@example.test", theirAddress, "mia.old@example.test"}}, []any{person, addresses})
		var notes int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM "MemoryNodes" WHERE concept = 'v1:identity:account' AND payload->>'ownerUserId' = 'member'`).Scan(&notes); err != nil {
			return err
		}
		assert.Equal(t, 2, notes, "their rows are there still") // one of them is a version of a row that is another's now
		return nil
	})
	RegisterErasing("campaigns", ErasingAnswer{Names: func(ctx context.Context, db *sql.DB, addresses []string) ([]string, error) {
		assert.Equal(t, []string{"member@example.test", theirAddress, "mia.old@example.test"}, addresses)
		return []string{"The team", "The sender"}, db.PingContext(ctx)
	}})
	t.Cleanup(func() { UnregisterErasing("campaigns") })
	erased, err := e.EraseWhoeverIsDue(ctx)
	require.NoError(t, err)
	require.Equal(t, []int{1, 1}, []int{erased, asked})

	require.Equal(t, 1, versionsLeft(t, e, conceptIdentityUser, "member"))
	row := storedVersionOf(t, e, conceptIdentityUser, "member")
	require.NotEmpty(t, row["erasedAt"])
	for field, value := range row {
		if !slices.Contains([]string{"displayName", "erasedAt", "active", "role", "revocationEpoch"}, field) {
			assert.Contains(t, []any{"", nil, false}, value, field)
		}
	}
	require.Equal(t, []any{"Mia Example", false, "viewer"}, []any{row["displayName"], row["active"], row["role"]})
	for _, text := range []string{"mia.old@example.test", "0123 456", "2000-01-02", "mia.o%2Bx%40example.test"} {
		assert.Empty(t, tablesNaming(t, e, text), text)
	}
	// Settings that count stay as they are, and the log names them for somebody to change.
	holds := []any{map[string]any{"kind": conceptAccount, "id": "a-client"}, map[string]any{"kind": "v1:identity:clusterSettings", "id": "of-then"}, map[string]any{"kind": "v1:platform:globalVariable", "id": "WRITE_TO"},
		map[string]any{"kind": "campaigns", "id": "The sender"}, map[string]any{"kind": "campaigns", "id": "The team"}}
	require.Equal(t, holds, logged(t, e, personErased)[0]["detail"].(map[string]any)["settings"])
	require.Equal(t, theirAddress, storedVersionOf(t, e, conceptAccount, "a-client")["primaryContactEmail"])
	require.Equal(t, theirAddress, storedVersionOf(t, e, "v1:platform:globalVariable", "WRITE_TO")["value"])
	for _, still := range tablesNaming(t, e, theirAddress) {
		if strings.Contains(still, "a-client") || strings.Contains(still, "of-then") && strings.Contains(still, "clusterSettings") || strings.Contains(still, "WRITE_TO") && !strings.Contains(still, "then: ") {
			continue
		}
		assert.True(t, strings.Contains(still, "her-"+theirAddress) || strings.Contains(still, theirAddress+".org"), still)
		assert.NotContains(t, strings.ReplaceAll(strings.ReplaceAll(still, "her-"+theirAddress, ""), theirAddress+".org", ""), theirAddress)
	}

	gone := map[string][]string{conceptIdentityInvitation: {"to-them"}, "v1:identity:accessRequest": {"asked"}, "v1:identity:magicLinkRequest": {"letter"},
		conceptIdentityAccount: {"note"}, "v1:common:attachment": {"picture"}, "v1:rbac:grant": {"g"}}
	for concept, ids := range gone {
		for _, id := range ids {
			assert.Zero(t, versionsLeft(t, e, concept, id), "%s %s", concept, id)
		}
	}
	for concept, becomes := range whatBecomes {
		for _, field := range becomes.person {
			var left int
			require.NoError(t, e.database().NewRaw(`SELECT count(*) FROM "MemoryNodes" WHERE concept = ? AND payload->>? IN ('member', ?)`, concept, field, userRef("member")).Scan(ctx, &left))
			assert.Zero(t, left, "%s, %s", concept, field)
		}
	}
	assert.Equal(t, 2, versionsLeft(t, e, conceptIdentityAccount, "handed-on"), "it is somebody else's now")
	assert.Equal(t, "member", BareShortId(stringFromAny(storedVersionOf(t, e, conceptIdentityInvitation, "sent")["inviterId"])))

	// The log goes on saying who did it.
	entry := storedVersionOf(t, e, conceptIdentityAuditEvent, "of-then")
	require.Equal(t, []any{userRef("member"), "", "her-" + theirAddress, "no letter to <>"}, []any{entry["actorUserId"], entry["actorEmail"], entry["targetEmail"], entry["failureReason"]})
	require.Equal(t, map[string]any{"name": "Mia Example", "body": "Hello\n\tand .", "link": "https://os.example.test/?email=&x=1", "longer": theirAddress + ".org"}, entry["detail"])
	require.Len(t, logged(t, e, personRemoved), 1)
	said := logged(t, e, personErased)
	require.Len(t, said, 1)
	require.Equal(t, []any{"member", ""}, []any{BareShortId(stringFromAny(said[0]["targetId"])), said[0]["targetEmail"]})
	require.Equal(t, "Dear Mia, ", storedVersionOf(t, e, "v1:platform:outboundRequest", "letter")["body"])
	require.Equal(t, theirAddress+",her-"+theirAddress, storedVersionOf(t, e, "v1:identity:clusterSettings", "of-then")["accessRequestNotifyEmails"])

	// They have no place on any node, nobody brings them back, and the address is free.
	for _, node := range []*MemQLEngine{e, other} {
		standing, err := node.StandingOf(ctx, "member")
		require.NoError(t, err)
		require.Equal(t, auth.PlaceNone, standing.Place)
	}
	people, _, err := e.PeopleOffTheTeam(ctx)
	require.NoError(t, err)
	require.False(t, slices.ContainsFunc(people, func(one RemovedPerson) bool { return one.ID == "member" }))
	_, err = e.BringBack(ctx, "primary-owner", "member", []string{reads}, "")
	refusedWith(t, "return_erased", err)
	seedAuthorityFixture(t, e, conceptIdentityInvitation, "again", map[string]any{
		"kind": "user", "status": "pending", "active": true, "inviterId": userRef("primary-owner"), "inviteeEmail": theirAddress, "inviteeRole": "viewer", "accountRole": "viewer",
		"accountId": "self", "roleIds": []string{reads}, "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	require.NoError(t, e.LetIn(ctx, Arrival{UserID: "again", DisplayName: "Mia", Email: theirAddress, Invitation: "again"}))
	erased, err = e.EraseWhoeverIsDue(ctx)
	require.NoError(t, err)
	require.Zero(t, erased)
	require.Equal(t, theirAddress, storedVersionOf(t, e, conceptIdentityUser, "again")["primaryEmail"])
}

// NOBODY ELSE IS ERASED, whatever their row says beside the day.
func TestWhoIsNotErased(t *testing.T) {
	e, _, reads, _ := teamToLeave(t)
	ctx := context.Background()
	day := func(ago time.Duration) string { return time.Now().Add(-ago).UTC().Format(time.RFC3339Nano) }
	long := day(1000 * 24 * time.Hour)
	cases := map[string]func(person string){
		"the day is not over": func(person string) {
			_, err := removes(e, "stranger", person, nil)
			require.NoError(t, err)
			removedDaysAgo(t, e, person, 29)
		},
		"they were brought back": func(person string) {
			_, err := removes(e, "stranger", person, nil)
			require.NoError(t, err)
			removedDaysAgo(t, e, person, 31)
			people, _, err := e.PeopleOffTheTeam(ctx)
			require.NoError(t, err)
			_, err = e.BringBack(ctx, "stranger", person, []string{reads}, people[slices.IndexFunc(people, func(one RemovedPerson) bool { return one.ID == person })].Revision)
			require.NoError(t, err)
		},
		"they were taken out before the day was kept": func(person string) {
			seedPlaceIn(t, e, person, "acct-self", "self", "removed")
			changePerson(t, e, person, `{active: false}`)
		},
		"they are a member":  func(person string) { changePerson(t, e, person, `{removedAt: "`+long+`"}`) },
		"they are suspended": func(person string) { changePerson(t, e, person, `{active: false, suspendedAt: "`+long+`"}`) },
		"they are a Manager": func(person string) { changePerson(t, e, person, `{place: "manager", removedAt: "`+long+`"}`) },
		"they are the Owner in a row that is not active": func(person string) {
			seedPlaceIn(t, e, person, "acct-self", "self", "removed")
			row := storedVersionOf(t, e, conceptIdentityUser, person)
			row["role"], row["active"], row["removedAt"] = "owner", false, long
			seedAuthorityFixture(t, e, conceptIdentityUser, person, row)
		},
		"they are a Manager in such a row": func(person string) {
			seedPlaceIn(t, e, person, "acct-self", "self", "removed")
			row := storedVersionOf(t, e, conceptIdentityUser, person)
			row["place"], row["active"], row["removedAt"] = "manager", false, long
			seedAuthorityFixture(t, e, conceptIdentityUser, person, row)
		},
		"the day is no day": func(person string) {
			row := storedVersionOf(t, e, conceptIdentityUser, person)
			row["active"], row["removedAt"] = false, "1999"
			seedAuthorityFixture(t, e, conceptIdentityUser, person, row)
		},
		"they are of a client's account": func(person string) {
			plantClientMembership(t, e, person, "active", "viewer")
			_, err := removes(e, "stranger", person, nil)
			require.NoError(t, err)
			removedDaysAgo(t, e, person, 31)
		},
		"an account is theirs": func(person string) {
			seedAuthorityFixture(t, e, conceptAccount, "of-"+person, map[string]any{"name": "A client", "ownerUserId": userRef(person), "status": "active"})
			_, err := removes(e, "stranger", person, nil)
			require.NoError(t, err)
			removedDaysAgo(t, e, person, 31)
		},
	}
	people := map[string]string{}
	for i, why := range slices.Sorted(maps.Keys(cases)) {
		person := fmt.Sprintf("kept-%d", i)
		newMember(t, e, person, "stranger", reads)
		cases[why](person)
		people[person] = why
	}
	owner := storedVersionOf(t, e, conceptIdentityUser, "primary-owner")
	owner["removedAt"] = long
	seedAuthorityFixture(t, e, conceptIdentityUser, "primary-owner", owner)
	people["primary-owner"] = "they are the Owner"
	versions := allRowVersions(t, e)
	erased, err := e.EraseWhoeverIsDue(ctx)
	require.NoError(t, err)
	require.Zero(t, erased)
	require.Equal(t, versions, allRowVersions(t, e))
	for person, why := range people {
		require.NotEmpty(t, storedVersionOf(t, e, conceptIdentityUser, person)["primaryEmail"], why)
	}
}

// A setting switches it off, and where roles decide nobody is erased.
func TestErasingIsSwitchedOff(t *testing.T) {
	e, _, _ := somebodyToErase(t)
	versions := allRowVersions(t, e)
	none := func(why string) {
		erased, err := e.EraseWhoeverIsDue(context.Background())
		require.NoError(t, err, why)
		require.Zero(t, erased, why)
		require.Equal(t, versions, allRowVersions(t, e), why)
	}
	t.Setenv(ErasingEnv, "off")
	none("off")
	t.Setenv(ErasingEnv, "no")
	_, err := e.EraseWhoeverIsDue(context.Background())
	require.ErrorContains(t, err, ErasingEnv)
	require.Equal(t, versions, allRowVersions(t, e))
	t.Setenv(ErasingEnv, "")
	defer auth.SetPlacesDecide(false)()
	none("roles decide")
}

// TWO NODES AT ONCE erase somebody once.
func TestTwoNodesEraseAtOnce(t *testing.T) {
	e, other, _ := somebodyToErase(t)
	type done struct {
		erased int
		err    error
	}
	ended := make(chan done, 2)
	for _, node := range []*MemQLEngine{e, other} {
		go func() {
			erased, err := node.EraseWhoeverIsDue(context.Background())
			ended <- done{erased, err}
		}()
	}
	sum := 0
	for range 2 {
		one := <-ended
		require.NoError(t, one.err)
		sum += one.erased
	}
	require.Equal(t, 1, sum)
	require.Len(t, logged(t, e, personErased), 1)
	require.Equal(t, 1, versionsLeft(t, e, conceptIdentityUser, "member"))
}

// WHAT STOPS HALFWAY is begun again: nothing is half gone, nobody brings the person back
// meanwhile, and their address stays theirs.
func TestErasingStopsHalfwayAndIsBegunAgain(t *testing.T) {
	e, other, reads := somebodyToErase(t)
	ctx := context.Background()
	people, _, err := e.PeopleOffTheTeam(ctx)
	require.NoError(t, err)
	stops := true
	answersErasing(t, func(context.Context, *sql.Tx, string, []string) error {
		if stops {
			return errors.New("the node stopped")
		}
		return nil
	})
	for range 2 {
		erased, err := e.EraseWhoeverIsDue(ctx)
		require.ErrorContains(t, err, "the node stopped")
		require.Zero(t, erased)
		require.Equal(t, 1, versionsLeft(t, e, conceptIdentityAccount, "note"))
		require.Equal(t, theirAddress, strings.ToLower(stringFromAny(storedVersionOf(t, e, conceptIdentityUser, "member")["primaryEmail"])))
	}
	marked, _, err := e.PeopleOffTheTeam(ctx)
	require.NoError(t, err)
	require.Len(t, marked, 1, "they are shown until it is through")
	require.Equal(t, []bool{false, true}, []bool{people[0].BeingErased, marked[0].BeingErased})
	_, err = e.BringBack(ctx, "stranger", "member", []string{reads}, people[0].Revision)
	refusedWith(t, "return_erased", err)
	seedAuthorityFixture(t, e, conceptIdentityInvitation, "again", map[string]any{
		"kind": "user", "status": "pending", "active": true, "inviterId": userRef("primary-owner"), "inviteeEmail": theirAddress, "inviteeRole": "viewer", "accountRole": "viewer",
		"accountId": "self", "roleIds": []string{reads}, "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	require.ErrorIs(t, e.LetIn(ctx, Arrival{UserID: "again", DisplayName: "Mia", Email: theirAddress, Invitation: "again"}), ErrPersonRemoved)
	stops = false
	erased, err := other.EraseWhoeverIsDue(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, erased)
	require.Equal(t, 1, versionsLeft(t, e, conceptIdentityUser, "member"))
	require.Len(t, logged(t, e, personErased), 1)
}

// An address that is somebody else's by now stays theirs, and goes from the entries about
// whoever had it before.
func TestAnAddressThatIsSomebodyElsesNowStays(t *testing.T) {
	e, _, _ := somebodyToErase(t)
	changePerson(t, e, "client-owner", `{primaryEmail: "mia.old@example.test"}`)
	seedAuthorityFixture(t, e, conceptIdentityAuditEvent, "old", map[string]any{"category": "identity", "action": "of_then", "actorUserId": "member", "actorEmail": "mia.old@example.test", "targetId": userRef("client-owner"), "targetEmail": "mia.old@example.test"})
	seedAuthorityFixture(t, e, "v1:identity:accessRequest", "theirs", map[string]any{"email": "mia.old@example.test", "name": "Other", "status": "pending"})
	erased, err := e.EraseWhoeverIsDue(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, erased)
	entry := storedVersionOf(t, e, conceptIdentityAuditEvent, "old")
	require.Equal(t, []any{"", "mia.old@example.test"}, []any{entry["actorEmail"], entry["targetEmail"]})
	require.NotNil(t, storedVersionOf(t, e, "v1:identity:accessRequest", "theirs"))
	require.Equal(t, "mia.old@example.test", storedVersionOf(t, e, conceptIdentityUser, "client-owner")["primaryEmail"])
}

// An address that somebody else had before them goes from the older versions of that row too.
func TestAnAddressGoesFromOlderVersionsOfAnother(t *testing.T) {
	e, _, _ := somebodyToErase(t)
	changePerson(t, e, "client-owner", `{primaryEmail: "Mia.old@example.test"}`)
	changePerson(t, e, "client-owner", `{primaryEmail: "other@example.test"}`)
	erased, err := e.EraseWhoeverIsDue(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, erased)
	require.Empty(t, tablesNaming(t, e, "mia.old@example.test"))
	require.Equal(t, "other@example.test", storedVersionOf(t, e, conceptIdentityUser, "client-owner")["primaryEmail"])
}

// Whoever had no name but their address is somebody who left.
func TestAnAddressIsNoName(t *testing.T) {
	x := &erasing{}
	for want, is := range map[string]map[string]any{
		"Mia":           {"displayName": " Mia "},
		"Mia Example":   {"displayName": "mia@example.test", "firstName": "Mia", "lastName": "Example"},
		nameOfTheErased: {"displayName": "mia@example.test"},
	} {
		require.Equal(t, want, x.nameOf(is))
	}
}

// EVERY KIND AND EVERY TABLE SAYS WHAT BECOMES OF IT when somebody is erased. Whoever adds one
// puts it on the list, with the fields that name a person or an address.
func TestEveryKindSaysWhatBecomesOfIt(t *testing.T) {
	e, _, _ := boundaryFixture(t)
	kinds := map[string]bool{}
	files, err := filepath.Glob("../../dsl/*/concepts.memql")
	require.NoError(t, err)
	for _, file := range files {
		text, err := os.ReadFile(file)
		require.NoError(t, err)
		for _, line := range strings.Split(string(text), "\n") {
			if name, is := strings.CutPrefix(line, "concept "); is {
				kinds["v1:"+filepath.Base(filepath.Dir(file))+":"+strings.Fields(name)[0]] = true
			}
		}
	}
	require.Greater(t, len(kinds), 30)
	for concept := range kinds {
		becomes, there := whatBecomes[concept]
		assert.True(t, there, "%s: say in whatBecomes what becomes of its rows when somebody is erased", concept)
		assert.NotEmpty(t, becomes.why, concept)
		c, err := memorynodes.Get(concept)
		require.NoError(t, err, concept)
		raw, err := c.DefinitionSchema()
		require.NoError(t, err, concept)
		var schema struct{ Properties map[string]any }
		require.NoError(t, json.Unmarshal(raw, &schema))
		for _, field := range slices.Concat(becomes.person, becomes.address) {
			assert.Contains(t, schema.Properties, field, "%s has no such field", concept)
		}
	}
	for concept := range whatBecomes {
		assert.True(t, kinds[concept], "%s: there is no such kind", concept)
	}
	var tables []string
	require.NoError(t, e.database().NewRaw(`SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'`).Scan(context.Background(), &tables))
	for _, table := range tables {
		assert.NotEmpty(t, whatBecomesOfTables[table].why, "%s: say in whatBecomesOfTables what becomes of its rows when somebody is erased", table)
	}
	for table := range whatBecomesOfTables {
		if strings.HasPrefix(table, "bun_") {
			continue // the store of a test has no list of its migrations
		}
		assert.Contains(t, tables, table)
	}
}

// Somebody is brought back at the moment in which their days are over: they are not erased.
func TestSomebodyIsBroughtBackWhileThePassRuns(t *testing.T) {
	e, other, reads := somebodyToErase(t)
	ctx := context.Background()
	people, _, err := e.PeopleOffTheTeam(ctx)
	require.NoError(t, err)
	release := holdsVersions(t, e.database(), conceptIdentityUser, "member")
	back, pass := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := e.BringBack(ctx, "stranger", "member", []string{reads}, people[0].Revision)
		back <- err
	}()
	waitUntilQueued(t, e.database(), 1, conceptIdentityUser+":member")
	erased := 0
	go func() {
		n, err := other.EraseWhoeverIsDue(ctx)
		erased = n
		pass <- err
	}()
	waitUntilQueued(t, e.database(), 2, conceptIdentityUser+":member")
	release()
	require.NoError(t, errors.Join(<-back, <-pass))
	require.Zero(t, erased)
	require.Equal(t, theirAddress, strings.ToLower(stringFromAny(storedVersionOf(t, e, conceptIdentityUser, "member")["primaryEmail"])))
	require.Equal(t, 1, versionsLeft(t, e, conceptIdentityAccount, "note"))
}
