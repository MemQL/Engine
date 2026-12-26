package memql

// account_place_gate_test.go -- whose place in an account a function reads. The rows say what
// place somebody has, and for whoever calls that is not all: with a badge a place counts for no
// more than the terminal's own role stands for (callerAccountRoles). It needs no database: it reads
// the Go source of this package, by name and without types. So it takes somebody for the caller
// where the caller's id is what is asked with.
//
// It sees who calls one of the functions below, and nothing else: not somebody who is compared with
// an account's owner, by owner() or by the ownerUserId of its row, not what becomes of a place that
// is handed on in a variable, and no other package.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Each of placeReaders says what place the rows give somebody, and each of callersPlaceReaders
// what counts of the caller's own.
var (
	placeReaders = []string{"role", "inAccount", "rowRole", "manager", "assignedApps", "appsInPlace", "clientAccountRoles",
		"accountRolesForBoundary", "readClientAccountRoles", "readAccountRoles", "InClientAccount",
		"membershipPlace", "membershipAccountRole", "approvedPrimaryRole", "writtenPrimaryRole"}
	callersPlaceReaders = []string{"callerAccountRoles", "readCallerAccountRoles", "placeOnCall", "asker"}
)

// whosePlace is each function that asks the rows for somebody's place, and whose that is.
var whosePlace = map[string]string{
	"MemQLEngine.clientAccountRoles":                "whoever is named",
	"MemQLEngine.readClientAccountRoles":            "whoever is named",
	"MemQLEngine.accountRolesForBoundary":           "whoever is named",
	"MemQLEngine.readAccountRoles":                  "whoever is named",
	"MemQLEngine.InClientAccount":                   "whoever is named",
	"membershipPlace":                               "whoever is named",
	"approvedPrimaryRole":                           "whoever is named",
	"cameWithARole":                                 "whoever is named",
	"accountAccessState.role":                       "whoever is named",
	"accountAccessState.rowRole":                    "whoever is named",
	"accountAccessState.inAccount":                  "whoever is named",
	"accountAccessState.manager":                    "whoever is named",
	"accountAccessState.assignedApps":               "whoever is named",
	"accountAccessState.asker":                      "whoever asks, to take what counts of it by the rows of its own transaction",
	"accountAsker.role":                             "whoever asks, to take what counts of it",
	"MemQLEngine.accountAccessOperation":            "whoever asks, by accountAsker",
	"accountAccessState.roster":                     "whoever asks, by accountAsker, and each of the account's people",
	"MemQLEngine.resolveDeveloperPeers":             "each of the account's people",
	"MemQLEngine.MayManageClientPerson":             "whom the caller acts on",
	"MemQLEngine.MayManageOrganizationPerson":       "whom the caller acts on",
	"MemQLEngine.personAccounts":                    "whose session it is, to say which accounts it can be in",
	"MemQLEngine.changeAccountAccess":               "whom a change is about, which nobody makes with a badge",
	"accountAccessState.placesNewMembers":           "whoever makes such a change, and whoever is told whom they can bring in",
	"accountAccessWriter.writeMember":               "whoever makes such a change",
	"accountAccessWriter.placeInGroup":              "whose membership is written, for the log",
	"accountAccessState.ownerChangeRefusal":         "whoever is to own the account",
	"accountAccessState.planOwnerChange":            "whoever is to own the account, and whoever does",
	"MemQLEngine.writePlacement":                    "whom the primary owner places, in a session of their own",
	"issuerMayPlace":                                "whoever wrote an invitation",
	"accountAccessState.mayInvite":                  "whoever wrote an invitation, and whoever asks in a session of their own",
	"MemQLEngine.installOwnership":                  "each of the primary account's people",
	"accountAccessWriter.keepRoles":                 "each of the primary account's people",
	"accountAccessState.managesWithoutInstanceRole": "each of the primary account's people",
}

// callersRows is each function that asks the rows for the caller's own place, and why what they
// say may stand there.
var callersRows = map[string]string{
	"MemQLEngine.callerAccountRoles":       "it takes what counts of it",
	"MemQLEngine.readCallerAccountRoles":   "it takes what counts of it",
	"MemQLEngine.accountHierarchyDecision": "it asks for the apps of the place that counts",
	"MemQLEngine.resolveDeveloperPeers":    "whoever the rows make a Developer is one there at every terminal, which only ever shows them less",
	"MemQLEngine.looksOnly":                "whom the rows make a Viewer, and the role on the call says what a badge may do besides",
}

// answersByTheCallers is each function that goes by what counts of the caller's own place, and the
// question of placeQuestions that it answers with it: every badge is asked that.
var answersByTheCallers = map[string]string{
	"MemQLEngine.accountHierarchyDecision":    "what they may do in it",
	"MemQLEngine.resolveDeveloperPeers":       "which of its records they are shown",
	"MemQLEngine.accountAccessFingerprint":    "which of its records they are shown", // by the key that they are kept under
	"MemQLEngine.resolveAllowedSet":           "what role a write goes by",
	"MemQLEngine.AccountBulkAccess":           "whether all of it is",
	"MemQLEngine.operatorClientAccounts":      "whether its own row is",
	"MemQLEngine.MayManageClientAccount":      "whether they decide about its people",
	"MemQLEngine.MayManageClientPerson":       "for whom of its people they act",
	"MemQLEngine.MayManageOrganizationPerson": "for whom of the organization's people they act",
	"MemQLEngine.accountAccessOperation":      "what it tells them",
}

func TestWhoeverReadsAPlaceInAnAccountSaysWhose(t *testing.T) {
	theirs, callers, counted := map[string]bool{}, map[string]bool{}, map[string]bool{}
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, declared := range parsed.Decls {
			fn, isFunc := declared.(*ast.FuncDecl)
			if !isFunc || fn.Body == nil {
				continue
			}
			name := fn.Name.Name
			if fn.Recv != nil {
				ast.Inspect(fn.Recv.List[0].Type, func(n ast.Node) bool {
					if of, isName := n.(*ast.Ident); isName && name == fn.Name.Name {
						name = of.Name + "." + name
					}
					return true
				})
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, isCall := n.(*ast.CallExpr)
				if !isCall {
					return true
				}
				called := ""
				switch f := call.Fun.(type) {
				case *ast.SelectorExpr:
					called = f.Sel.Name
				case *ast.Ident:
					called = f.Name
				}
				switch {
				case slices.Contains(callersPlaceReaders, called):
					counted[name] = true
				case !slices.Contains(placeReaders, called):
				case slices.ContainsFunc(call.Args, namesTheCaller):
					callers[name] = true
				default:
					theirs[name] = true
				}
				return called != "placeOnCall" // which takes what counts of whatever stands in it
			})
		}
	}
	for name := range callers {
		if callersRows[name] == "" {
			t.Errorf("%s: asks the rows for the caller's own place in an account. Read it through callerAccountRoles, or put placeOnCall around it, and add %s to answersByTheCallers", name, name)
		}
	}
	for name := range theirs {
		if whosePlace[name] == "" {
			t.Errorf("%s: asks the rows for somebody's place in an account. Add it to whosePlace with whose that is. If it is the caller's, read it through callerAccountRoles", name)
		}
	}
	for name := range counted {
		question := answersByTheCallers[name]
		if _, asked := placeQuestions[question]; !asked {
			t.Errorf("%s: goes by the caller's own place in an account. Add it to answersByTheCallers with the question that it answers, and that to placeQuestions, so that it is asked with every badge", name)
		}
	}
	for name := range whosePlace {
		require.True(t, theirs[name], "%s: is in whosePlace and asks for nobody's place", name)
	}
	for name := range callersRows {
		require.True(t, callers[name], "%s: is in callersRows and does not ask for the caller's place", name)
	}
	for name := range answersByTheCallers {
		require.True(t, counted[name], "%s: is in answersByTheCallers and does not go by the caller's place", name)
	}
}

// namesTheCaller reports whether an argument has the id of whoever calls in it, as an actor or a
// subject has it.
func namesTheCaller(argument ast.Expr) bool {
	found := false
	ast.Inspect(argument, func(n ast.Node) bool {
		if of, isField := n.(*ast.SelectorExpr); isField && of.Sel.Name == "UserId" {
			found = true
		}
		return !found
	})
	return found
}
