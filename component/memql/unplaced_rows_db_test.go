package memql

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/database/dbtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// The rule for rows with no account (unplaced_rows.go) against a real
// database: the state it decides on, read from the assignment job's own
// progress, on one replica and then on another; one state for a whole
// request; and the two ways of naming the primary owner. unplaced_rows_test.go
// holds what needs no rows.
//
// The helpers below are the ones the read and write tests of the rule use.

// primaryOwnerDB is a schema of its own holding only "MemoryNodes", with the
// given rows. A schema per case is what lets a case state the whole set of
// owner-role people, which the second way of naming the primary owner counts.
func primaryOwnerDB(t *testing.T, rows ...memorynodes.MemoryNode) *bun.DB {
	t.Helper()
	ctx := context.Background()
	dsn := dbtest.DSN()
	admin := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn))), pgdialect.New())
	t.Cleanup(func() { _ = admin.Close() })
	if err := admin.PingContext(ctx); err != nil {
		dbtest.Unreachable(t, "the primary owner", dsn, err)
		return nil
	}
	schema := fmt.Sprintf("primary_owner_%d", time.Now().UnixNano())
	_, err := admin.ExecContext(ctx, `CREATE SCHEMA ?`, bun.Ident(schema))
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = admin.ExecContext(context.Background(), `DROP SCHEMA ? CASCADE`, bun.Ident(schema)) })
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn), pgdriver.WithConnParams(map[string]any{"search_path": schema}))), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.ExecContext(ctx, `CREATE TABLE "MemoryNodes" (LIKE public."MemoryNodes" INCLUDING ALL)`)
	require.NoError(t, err)
	for i := range rows {
		_, err := db.NewInsert().Model(&rows[i]).Exec(ctx)
		require.NoError(t, err)
	}
	return db
}

func TestBothWaysOfNamingThePrimaryOwnerAgree(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Microsecond)
	row := func(concept, id string, payload map[string]any) memorynodes.MemoryNode {
		encoded, err := json.Marshal(payload)
		require.NoError(t, err)
		return memorynodes.MemoryNode{ID: concept + ":" + id, Concept: concept, Type: memorynodes.NodeTypeObject, CreatedAt: at, CreatedBy: "test-fixture", Schema: json.RawMessage(`{}`), Payload: encoded}
	}
	person := func(id string, role auth.Role, active bool) memorynodes.MemoryNode {
		return row(conceptIdentityUser, id, map[string]any{"displayName": id, "role": string(role), "active": active})
	}
	self := func(owner, status string) memorynodes.MemoryNode {
		payload := map[string]any{"name": "Primary", "status": status}
		if owner != "" {
			payload["ownerUserId"] = owner
		}
		return row(conceptAccount, "self", payload)
	}
	deleted := person("po", auth.RoleOwner, true)
	deleted.Payload = json.RawMessage(`{"displayName":"po","role":"owner","active":true,"deleted":true}`)

	for _, tc := range []struct {
		name string
		rows []memorynodes.MemoryNode
		want string
	}{
		{"the primary account names an active owner", []memorynodes.MemoryNode{self("po", "active"), person("po", auth.RoleOwner, true), person("dev", auth.RoleDeveloper, true)}, "po"},
		{"it names him by his canonical id", []memorynodes.MemoryNode{self(conceptIdentityUser+":po", "active"), person("po", auth.RoleOwner, true)}, "po"},
		{"it names nobody and one active person holds the owner role", []memorynodes.MemoryNode{self("", "active"), person("po", auth.RoleOwner, true), person("dev", auth.RoleDeveloper, true), person("gone", auth.RoleOwner, false)}, "po"},
		{"it names nobody and two people hold the owner role", []memorynodes.MemoryNode{self("", "active"), person("po", auth.RoleOwner, true), person("po2", auth.RoleOwner, true)}, ""},
		{"it names nobody and nobody active holds the owner role", []memorynodes.MemoryNode{self("", "active"), person("gone", auth.RoleOwner, false)}, ""},
		{"it names an inactive person, beside one active owner", []memorynodes.MemoryNode{self("gone", "active"), person("gone", auth.RoleOwner, false), person("po2", auth.RoleOwner, true)}, ""},
		{"it names a deleted person, beside one active owner", []memorynodes.MemoryNode{self("po", "active"), deleted, person("po2", auth.RoleOwner, true)}, ""},
		{"it names a developer, beside one active owner", []memorynodes.MemoryNode{self("dev", "active"), person("dev", auth.RoleDeveloper, true), person("po", auth.RoleOwner, true)}, ""},
		{"it names somebody with no user row", []memorynodes.MemoryNode{self("ghost", "active"), person("po", auth.RoleOwner, true)}, ""},
		{"there is no primary account row", []memorynodes.MemoryNode{person("po", auth.RoleOwner, true)}, ""},
		{"the primary account row is not active", []memorynodes.MemoryNode{self("po", "archived"), person("po", auth.RoleOwner, true)}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := primaryOwnerDB(t, tc.rows...)
			ctx := context.Background()

			byReads, err := primaryOwnerOf(ctx, db)
			require.NoError(t, err)

			selfRow, _, err := authorityRow(ctx, db, conceptAccount, "self")
			require.NoError(t, err)
			userRows, err := authorityRows(ctx, db, conceptIdentityUser)
			require.NoError(t, err)
			users := map[string]memorynodes.MemoryNode{}
			for _, user := range userRows {
				users[BareShortId(user.ID)] = user
			}
			byRows := primaryOwnerFrom(selfRow, users)

			// The client boundary pass's own rule, as it reads it: the primary
			// account's state, its owner held to the owner role.
			byThePass := ""
			if state, err := loadAccountAccess(ctx, db, "self"); err == nil {
				if owner := state.owner(); owner != "" && state.clusterOwner(owner) {
					byThePass = owner
				}
			} else {
				require.ErrorIs(t, err, errAccountUnavailable)
			}

			require.Equal(t, tc.want, byReads, "primaryOwnerOf")
			require.Equal(t, tc.want, byRows, "primaryOwnerFrom")
			require.Equal(t, tc.want, byThePass, "the client boundary pass's rule")
		})
	}
}
