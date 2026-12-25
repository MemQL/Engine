package memql

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/MemQL/Engine/component/database/dbtest"
)

// A COMMIT THAT GAVE AN ERROR DOES NOT SAY WHETHER THE HANDOVER IS STORED.
//
// The connection can break while the database commits, and a commit can take longer than the
// driver waits. So the engine looks what is stored before it says what became of the handover.
// It waits for a commit that is still under way, and when it cannot look, it says so.
func TestAHandoverWhoseCommitGaveAnErrorSaysWhatIsStored(t *testing.T) {
	lost := errors.New("the connection broke")
	type trial struct {
		other *bun.DB            // another way to the same rows
		over  context.CancelFunc // ends the request
		looks chan struct{}      // closed when the engine asks for the lock after the commit
	}
	stores := func(t *testing.T, _ trial, commit func() error) { require.NoError(t, commit()) }
	for name, is := range map[string]struct {
		commit                  func(t *testing.T, on trial, commit func() error)
		stored, away, uncertain bool
	}{
		"it is not stored": {commit: func(*testing.T, trial, func() error) {}},
		"it is stored, and the request is over": {stored: true, commit: func(t *testing.T, on trial, commit func() error) {
			stores(t, on, commit)
			on.over()
		}},
		"it is still under way": {stored: true, commit: func(t *testing.T, on trial, commit func() error) {
			// The commit waits for this lock in the database, and its client goes away meanwhile.
			held, err := on.other.BeginTx(context.Background(), nil)
			require.NoError(t, err)
			t.Cleanup(func() { _ = held.Rollback() })
			_, err = held.Exec(`SELECT pg_advisory_xact_lock(7, 7)`)
			require.NoError(t, err)
			go func() { _ = commit() }()
			require.Eventually(t, func() (waits bool) {
				require.NoError(t, on.other.QueryRow(`SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND classid = 7 AND objid = 7 AND NOT granted)`).Scan(&waits))
				return waits
			}, 10*time.Second, 10*time.Millisecond)
			go func() {
				<-on.looks
				time.Sleep(200 * time.Millisecond) // whoever does not wait has looked by now
				_ = held.Rollback()
			}()
		}},
		"nothing can be read after it": {stored: true, away: true, uncertain: true, commit: stores},
		"another change came after it": {stored: true, uncertain: true, commit: func(t *testing.T, on trial, commit func() error) {
			stores(t, on, commit)
			_, err := on.other.Exec(`UPDATE identity_ownership SET state = state || '{"Revision": "of-another-change"}'`)
			require.NoError(t, err)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			e, other := ownerFixture(t, "")
			_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "operator", Action: "invite", Scope: "organization", Email: "recipient@example.test", Subject: "recipient", Digest: "proof"})
			require.NoError(t, err)
			_, err = e.database().Exec(`CREATE FUNCTION waits() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared(7, 7); RETURN NULL; END $$;
				CREATE CONSTRAINT TRIGGER waits AFTER UPDATE ON identity_ownership DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION waits()`)
			require.NoError(t, err)
			var schema string
			require.NoError(t, e.database().QueryRow(`SELECT current_schema()`).Scan(&schema))

			ctx, over := context.WithCancel(context.Background())
			defer over()
			on := trial{other.database(), over, make(chan struct{})}
			went := false
			pool := bun.NewDB(sql.OpenDB(&dbtest.WatchedCommits{
				Connector: pgdriver.NewConnector(pgdriver.WithDSN(dbtest.DSN()), pgdriver.WithConnParams(map[string]any{"search_path": schema}), pgdriver.WithReadTimeout(time.Minute)),
				Before: func(statement string) error {
					if !went || statement != accountAuthorityLock {
						return nil
					}
					close(on.looks)
					if is.away {
						return errors.New("the database is away")
					}
					return nil
				},
				Commit: func(last string, commit func() error) error {
					if went || !strings.HasPrefix(last, "INSERT INTO identity_ownership") {
						return commit()
					}
					went = true
					is.commit(t, on, commit)
					return lost
				},
			}), pgdialect.New())
			before := e.database()
			t.Cleanup(func() {
				e.SetDatabaseGetter(func() *bun.DB { return before })
				_ = pool.Close()
			})
			e.SetDatabaseGetter(func() *bun.DB { return pool })

			accept := OwnershipRequest{Actor: "recipient", Action: "accept", Digest: "proof"}
			v, err := e.Ownership(ctx, accept)
			require.True(t, went)
			switch {
			case is.uncertain:
				require.ErrorIs(t, err, ErrOwnershipUncertain)
				require.ErrorIs(t, err, lost)
				require.False(t, OwnershipRefused(err))
			case is.stored:
				require.NoError(t, err)
				require.True(t, v.Organization)
			default:
				require.ErrorIs(t, err, lost)
				require.NotErrorIs(t, err, ErrOwnershipUncertain)
				require.False(t, OwnershipRefused(err))
			}
			owner := storedVersionOf(t, other, conceptAccount, "self")["ownerUserId"]
			if is.stored {
				require.Equal(t, userRef("recipient"), owner)
				return
			}
			require.Nil(t, owner)
			_, err = other.Ownership(context.Background(), accept)
			require.NoError(t, err, "the invitation is still good")
		})
	}
}
