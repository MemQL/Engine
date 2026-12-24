package memoryNodes

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/provenance"
)

// TestValidateShortId pins the contract for node ids. Post-#56 phase 6 the
// canonical form is `concept:shortId` (no partition segment); the
// two landed bugs (seed materializer's "springItem-_system:v1:..."
// compound id, and the checkpoint writer's
// "checkpoint:<executionId>" duplicate concept name) are codified
// as failing inputs here.
func TestValidateShortId(t *testing.T) {
	item := &Concept{Name: "v1:catalog:item"}
	checkpoint := &Concept{Name: "v1:memql:checkpoint"}

	cases := []struct {
		name    string
		concept *Concept
		nodeId  string
		wantErr bool
		// errSub is a fragment of the expected error message; only
		// checked when wantErr is true. Helps catch silent
		// rule-rewording during future refactors.
		errSub string
	}{
		// Bare shortIds (shape 1) -- always allowed.
		{"bare slug", item, "springItem-user-30bf564497aabf77fa5875a65a3db455", false, ""},
		{"bare uuid", item, "474e57df-1234-5678-9abc-def012345678", false, ""},
		{"bare with dash", item, "bff-local", false, ""},
		{"empty (handled downstream)", item, "", false, ""},

		// Concept-prefixed (shape 2) -- allowed.
		{"concept-prefixed", item, "v1:catalog:item:springItem-user-30bf", false, ""},

		// Old partition-prefixed forms are gone post-#56 phase 6.
		{
			"qualified default partition is rejected",
			item,
			"default:v1:catalog:item:abc",
			true,
			"v1:catalog:item",
		},
		{
			"qualified system partition is rejected",
			item,
			"_system:v1:catalog:item:abc",
			true,
			"v1:catalog:item",
		},

		// The two landed bugs stay rejected.
		{
			"seed materializer compound id",
			item,
			"springItem-_system:v1:identity:user:user-30bf564497aabf77fa5875a65a3db455",
			true,
			"v1:catalog:item",
		},
		{
			"checkpoint concept-name-as-prefix",
			checkpoint,
			"checkpoint:exec-20260517-001536-a1z7hw",
			true,
			"v1:memql:checkpoint",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.concept.validateShortId(tc.nodeId)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("validateShortId(%q) returned nil; expected error", tc.nodeId)
				}
				if tc.errSub != "" && !strings.Contains(err.Error(), tc.errSub) {
					t.Fatalf("validateShortId(%q): error %q does not mention expected fragment %q",
						tc.nodeId, err.Error(), tc.errSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateShortId(%q) returned unexpected error: %v", tc.nodeId, err)
			}
		})
	}
}

// TestARowIsStoredUnderTheIdThatIsCompared pins what Create makes of a blank. Whoever
// compares an id leaves out the blanks around it, so a row is stored without them, and
// an id with a blank after the concept's name is no id.
func TestARowIsStoredUnderTheIdThatIsCompared(t *testing.T) {
	book := aBookOfBlocks(t)
	ctx := provenance.ContextWithProvenance(context.Background(), provenance.Direct("test"))
	for given, stored := range map[string]string{
		"self":                       "v1:library:book:self",
		" self":                      "v1:library:book:self",
		"self ":                      "v1:library:book:self",
		"\t\u00a0self\n":             "v1:library:book:self",
		" v1:library:book:self ":     "v1:library:book:self",
		"v1:library:book: self":      "",
		" v1:library:book: self ":    "",
		"v1:library:book:\tself":     "",
		"v1:library:book:\u00a0self": "",
		"v1:library:book:\u2003self": "",
	} {
		for where, params := range map[string]CreateParams{
			"beside the fields": {ID: given, Payload: map[string]any{"title": "First"}},
			"among the fields":  {Payload: map[string]any{"id": given, "title": "First"}},
		} {
			params.Actor = "ana"
			store := &capturingStore{}
			node, err := book.Create(ctx, store, params)
			if stored == "" {
				require.ErrorContains(t, err, "v1:library:book:<short>", "%q %s", given, where)
				require.Nil(t, store.written, "%q %s", given, where)
				continue
			}
			require.NoError(t, err, "%q %s", given, where)
			require.Equal(t, stored, node.ID, "%q %s", given, where)
			require.Equal(t, stored, store.written.ID, "%q %s", given, where)
		}
	}
}
