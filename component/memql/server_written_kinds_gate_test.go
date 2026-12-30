package memql

// server_written_kinds_gate_test.go -- every kind of record the server writes,
// written down a second time. It needs no database: it reads declarations.
//
// The tests that ask who writes a record go by what its kind declares, so they
// agree with whatever that is. Here each kind stands by name with its
// annotation, and so do the mutations a client may write it with. A kind that
// loses the annotation, one that gains it and one more mutation are decisions,
// and each is made in two places.

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	concept "github.com/MemQL/Engine/component/database/memory-nodes"
)

// writtenByTheServer is every such kind, with the annotation as it stands above
// its concept.
var writtenByTheServer = map[string]string{
	"v1:accounts:account":           `@serverWritten(clusterOwner, through="createClientAccount, updateClientAccount, archiveClientAccount, configureAccountDomains")`,
	"v1:cluster:cluster":            `@serverWritten`,
	"v1:cluster:license":            `@serverWritten`,
	"v1:cluster:spawnEvent":         `@serverWritten`,
	"v1:identity:accessRequest":     `@serverWritten`,
	"v1:identity:approvalLink":      `@serverWritten`,
	"v1:identity:approvalRequest":   `@serverWritten`,
	"v1:identity:auditEvent":        `@serverWritten`,
	"v1:identity:authActivity":      `@serverWritten`,
	"v1:identity:authCode":          `@serverWritten`,
	"v1:identity:authSession":       `@serverWritten`,
	"v1:identity:clusterSettings":   `@serverWritten(through="setAuthoredAutomationsEnabled")`,
	"v1:identity:connectTicket":     `@serverWritten`,
	"v1:identity:deviceCode":        `@serverWritten`,
	"v1:identity:enrolmentToken":    `@serverWritten`,
	"v1:identity:group":             `@serverWritten`,
	"v1:identity:groupMembership":   `@serverWritten`,
	"v1:identity:identity":          `@serverWritten(through="createPATIdentity, revokePATIdentity")`,
	"v1:identity:invitation":        `@serverWritten`,
	"v1:identity:magicLinkRequest":  `@serverWritten`,
	"v1:identity:oauthClient":       `@serverWritten`,
	"v1:identity:user":              `@serverWritten(through="updateMyPreferences, updateMyName, setMyAvatar, clearMyAvatar, scheduleMyAccountDeletion, cancelMyScheduledDeletion, createUser")`,
	"v1:platform:automationNode":    `@serverWritten`,
	"v1:platform:dataOrigin":        `@serverWritten`,
	"v1:platform:globalVariable":    `@serverWritten(clusterOwner)`,
	"v1:platform:partitionVariable": `@serverWritten(clusterOwner)`,
	"v1:rbac:capability":            `@serverWritten`,
	"v1:rbac:grant":                 `@serverWritten`,
	"v1:rbac:permissionSet":         `@serverWritten`,
	"v1:rbac:personSet":             `@serverWritten`,
	"v1:rbac:role":                  `@serverWritten`,
	"v1:rbac:tick":                  `@serverWritten`,
}

// serverWrittenAsDeclared is the annotation of a kind, or "" for a kind that
// has none.
func serverWrittenAsDeclared(c *concept.Concept) string {
	if !c.ServerWritten {
		return ""
	}
	var args []string
	if c.ClusterOwnerWritten {
		args = append(args, "clusterOwner")
	}
	if len(c.WrittenThrough) > 0 {
		args = append(args, `through="`+strings.Join(c.WrittenThrough, ", ")+`"`)
	}
	if len(args) == 0 {
		return "@serverWritten"
	}
	return "@serverWritten(" + strings.Join(args, ", ") + ")"
}

// kindList says a second time what the kinds declare.
type kindList struct {
	name     string            // of the variable, for whoever has to change it
	says     map[string]string // by kind, the annotation as it stands above its concept
	declared func(*concept.Concept) string
	lost     string // what follows for a kind that has lost its annotation, and what to do
	other    string // what a different one means
	silent   string // what follows for a kind with neither annotation nor place on the list, "" where that is an answer
}

// A kind that is not the server's to write is not on this list.
var writers = kindList{"writtenByTheServer", writtenByTheServer, serverWrittenAsDeclared,
	"so a client could write its rows. Put it back above the concept. If somebody else is to write the kind, say on the concept who does, and take it out of writtenByTheServer",
	"Each mutation in through= lets a client write the kind, and clusterOwner lets the cluster owner", ""}

// problems compares the kinds with the list, and says of each that differs what
// to do.
func (l kindList) problems(kinds map[string]*concept.Concept) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(kinds)) {
		switch is, listed := l.declared(kinds[name]), l.says[name]; {
		case is == "" && listed == "" && l.silent != "":
			out = append(out, fmt.Sprintf("%s is new and says nothing, %s", name, l.silent))
		case is == listed:
		case is == "":
			out = append(out, fmt.Sprintf("%s has lost %s, %s", name, listed, l.lost))
		case listed == "":
			out = append(out, fmt.Sprintf("%s says %s and is not in %s. Add it there, with the annotation as it stands", name, is, l.name))
		default:
			out = append(out, fmt.Sprintf("%s says %s, and %s has %s. %s. If the change is meant, make it in both places", name, is, l.name, listed, l.other))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(l.says)) {
		if kinds[name] == nil {
			out = append(out, fmt.Sprintf("%s is in %s, and there is no such kind. Take it out", name, l.name))
		}
	}
	return out
}

func TestEveryKindTheServerWritesIsOnTheList(t *testing.T) {
	loadedConceptRegistry(t)
	for _, problem := range writers.problems(concept.All()) {
		t.Error(problem)
	}
}

func TestTheListOfKindsTheServerWritesNoticesAChange(t *testing.T) {
	writers.notices(t, []aChange{
		{"nothing is changed", "v1:identity:user", func(*concept.Concept) {}, ""},
		{"a kind loses the annotation", "v1:identity:auditEvent",
			func(c *concept.Concept) { c.ServerWritten = false }, "has lost @serverWritten, so"},
		{"a kind that names its writers loses it", "v1:identity:user",
			func(c *concept.Concept) { c.ServerWritten, c.WrittenThrough = false, nil }, `has lost @serverWritten(through="updateMyPreferences, `},
		{"a kind gains it", "v1:cluster:node",
			func(c *concept.Concept) { c.ServerWritten = true }, "says @serverWritten and is not in writtenByTheServer"},
		{"one more mutation is named", "v1:identity:clusterSettings",
			func(c *concept.Concept) {
				c.WrittenThrough = append(slices.Clone(c.WrittenThrough), "completeClusterBootstrap")
			}, `says @serverWritten(through="setAuthoredAutomationsEnabled, completeClusterBootstrap"), and`},
		{"a first mutation is named", "v1:rbac:role",
			func(c *concept.Concept) { c.WrittenThrough = []string{"createRole"} }, `says @serverWritten(through="createRole"), and`},
		{"the cluster owner is let in", "v1:rbac:capability",
			func(c *concept.Concept) { c.ClusterOwnerWritten = true }, "says @serverWritten(clusterOwner), and"},
		{"a kind is gone", "v1:identity:deviceCode", nil, "and there is no such kind"},
	})
}

// aChange is one thing changed about the kinds as they are declared.
type aChange struct {
	what   string
	kind   string
	change func(*concept.Concept) // nil for a kind that is gone
	says   string                 // what the comparison says of it, "" for nothing
}

// notices shows that the comparison notices what it is for.
func (l kindList) notices(t *testing.T, changes []aChange) {
	t.Helper()
	loadedConceptRegistry(t)
	for _, tc := range changes {
		t.Run(tc.what, func(t *testing.T) {
			kinds := concept.All()
			require.NotNil(t, kinds[tc.kind], tc.kind)
			if tc.change == nil {
				delete(kinds, tc.kind)
			} else {
				changed := *kinds[tc.kind]
				tc.change(&changed)
				kinds[tc.kind] = &changed
			}
			problems := l.problems(kinds)
			if tc.says == "" {
				require.Empty(t, problems)
				return
			}
			require.Len(t, problems, 1)
			require.Contains(t, problems[0], tc.kind+" ")
			require.Contains(t, problems[0], tc.says)
		})
	}
}
