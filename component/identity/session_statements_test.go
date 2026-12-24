package identity

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
)

// TestTheStoreAsksForSessionsAndCodesAsTheServer runs every method of the store
// that writes a session or a code, or finds one by what a request presents, and
// looks at what it sends: one statement, from the server, for a construct that
// is @serverOnly, with arguments that construct declares. An undeclared
// argument is dropped without an error, and the row never holds it.
//
// Whether the statements also do what they say is tested over a real database,
// beside each method.
func TestTheStoreAsksForSessionsAndCodesAsTheServer(t *testing.T) {
	ctx, shipped := context.Background(), loadedEngine(t).Functions()
	for construct, send := range map[string]func(*Store) error{
		"createAuthCode": func(s *Store) error {
			return s.CreateAuthCode(ctx, "code", "hash", "client", "https://app.example.test/callback", "state", "challenge", "S256", "person", "passkey", "link", "2026-08-21T12:34:56Z")
		},
		"consumeAuthCode": func(s *Store) error {
			return s.ConsumeAuthCode(ctx, &AuthCodeRow{ID: "code"}, "203.0.113.7")
		},
		"authCodeByCodeHash": func(s *Store) error {
			_, err := s.LookupAuthCodeByCodeHash(ctx, "hash")
			return err
		},
		"createAuthSession": func(s *Store) error {
			return s.CreateAuthSession(ctx, "session", "person", "hash", "bff_exchange", "person", "passkey", `O'Brien's "phone"`, "2026-08-21T12:34:56Z")
		},
		"rotateAuthSession": func(s *Store) error { return s.RotateAuthSession(ctx, "session", "new", "old", "2026-08-21T12:34:56Z") },
		"revokeAuthSession": func(s *Store) error { return s.writeRevocation(ctx, "session", "user_action") },
		"authSessionByIdSystem": func(s *Store) error {
			_, err := s.LookupAuthSessionById(ctx, "session")
			return err
		},
		"authSessionByTokenHash": func(s *Store) error {
			_, err := s.LookupAuthSessionByTokenHash(ctx, "hash")
			return err
		},
		"authSessionByRefreshTokenHash": func(s *Store) error {
			_, err := s.LookupAuthSessionByRefreshTokenHash(ctx, "hash")
			return err
		},
		"authSessionByPreviousRefreshTokenHash": func(s *Store) error {
			_, err := s.LookupAuthSessionByPreviousRefreshTokenHash(ctx, "hash")
			return err
		},
	} {
		t.Run(construct, func(t *testing.T) {
			engine := &auditOriginEngine{}
			if err := send(&Store{Engine: engine}); err != nil {
				t.Fatal(err)
			}
			if len(engine.queries) != 1 || !strings.Contains(engine.queries[0], " "+construct+"(") {
				t.Fatalf("the store sent %q, want one %s", engine.queries, construct)
			}
			if engine.origins[0] != auth.OriginInternal {
				t.Error("the statement does not say that the server sends it")
			}
			fn, err := shipped.Get(construct)
			if err != nil {
				t.Fatal(err)
			}
			if !fn.ServerOnly {
				t.Error("the construct is not @serverOnly")
			}
			var declared []string
			for _, field := range fn.ArgsSchema.Fields {
				declared = append(declared, field.Name)
			}
			names := argNamesIn(engine.queries[0])
			if len(names) == 0 {
				t.Fatalf("no argument was read from %s", engine.queries[0])
			}
			for _, name := range names {
				if !slices.Contains(declared, name) {
					t.Errorf("the store sends %s, which the construct does not declare", name)
				}
			}
		})
	}
}
