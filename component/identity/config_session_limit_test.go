package identity

import (
	"strings"
	"testing"
)

// A registered client may carry the number of live sessions one person may
// hold in it. The engine keeps the number it is given and knows nothing of
// what the client is; a client that names no number has no limit.
func TestARegisteredClientCarriesItsSessionLimit(t *testing.T) {
	t.Setenv("MEMQL_IDENTITY_REGISTERED_CLIENTS",
		`[{"clientId":"board","redirectURIs":["https://board.example.test/cb"],"maxActiveSessions":2},`+
			`{"clientId":"cli","redirectURIs":["http://localhost:9999/cb"]}]`)

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadConfigFromEnv: %v", err)
	}
	if got := cfg.FindClient("board").MaxActiveSessions; got != 2 {
		t.Errorf("board's limit = %d, want 2", got)
	}
	if got := cfg.FindClient("cli").MaxActiveSessions; got != 0 {
		t.Errorf("a client that names no limit has %d, want 0, which is none", got)
	}
}

// A negative limit is a configuration error, and neither reading of it is
// safe to guess: "no limit" lets everyone in, "no sessions" locks everyone
// out.
func TestANegativeSessionLimitIsRefused(t *testing.T) {
	for _, key := range []string{"MEMQL_IDENTITY_REGISTERED_CLIENTS", "MEMQL_IDENTITY_EXTRA_REGISTERED_CLIENTS"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, `[{"clientId":"board","redirectURIs":["https://board.example.test/cb"],"maxActiveSessions":-1}]`)
			_, err := LoadConfigFromEnv()
			if err == nil {
				t.Fatal("LoadConfigFromEnv() = nil error, want a refusal of the negative limit")
			}
			if !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "board") {
				t.Errorf("the refusal %q does not name the variable and the client", err)
			}
		})
	}
}

// The extra list merges into the main one by client id, so a client present
// in both is one client with one limit. The extras may give a limit to a
// client that has none; two different limits for one client are refused,
// because which one holds would depend on which list was read last.
func TestTheExtraClientsMergeTheirSessionLimit(t *testing.T) {
	t.Setenv("MEMQL_IDENTITY_REGISTERED_CLIENTS",
		`[{"clientId":"board","redirectURIs":["https://board.example.test/cb"]}]`)
	t.Setenv("MEMQL_IDENTITY_EXTRA_REGISTERED_CLIENTS",
		`[{"clientId":"board","redirectURIs":["http://localhost:3000/cb"],"maxActiveSessions":3}]`)
	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadConfigFromEnv: %v", err)
	}
	if got := cfg.FindClient("board").MaxActiveSessions; got != 3 {
		t.Errorf("board's limit after the merge = %d, want the extra list's 3", got)
	}

	t.Setenv("MEMQL_IDENTITY_REGISTERED_CLIENTS",
		`[{"clientId":"board","redirectURIs":["https://board.example.test/cb"],"maxActiveSessions":1}]`)
	if _, err := LoadConfigFromEnv(); err == nil {
		t.Fatal("two different limits for one client loaded; want a refusal")
	}

	t.Setenv("MEMQL_IDENTITY_EXTRA_REGISTERED_CLIENTS",
		`[{"clientId":"board","redirectURIs":["http://localhost:3000/cb"],"maxActiveSessions":1}]`)
	if _, err := LoadConfigFromEnv(); err != nil {
		t.Fatalf("the same limit in both lists is one limit, refused: %v", err)
	}
}
