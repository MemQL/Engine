package memql

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// roleAsStored is every function of the engine, of identity and of the integrations that takes
// the word "role" out of something by itself: how many times, and the reason. What somebody may
// do goes by auth.StoredRole of their row, or by auth.StoredRoleInAnyState, which know of places.
var roleAsStored = map[string]struct {
	times int
	why   string
}{
	"accountAccessState.asker":                                 {1, "writes the role that a badge acts with"},
	"accountAccessState.invitationLapseAudit":                  {1, "an audit entry"},
	"accountAccessState.managesWithoutInstanceRole":            {1, "the role as the row stores it, for the way back to where roles decide"},
	"accountAccessState.planOwnerChange":                       {1, "an audit entry"},
	"accountAccessWriter.bringBack":                            {1, "writes the one that everybody new has"},
	"accountAccessWriter.changeRole":                           {2, "writes the role, and records the one before it"},
	"accountAccessWriter.endRecoveryKeysOf":                    {1, "an audit entry"},
	"accountAccessWriter.endWaysInOthersMade":                  {1, "an audit entry"},
	"accountAccessWriter.record":                               {1, "an audit entry"},
	"accountAccessWriter.recordRecovery":                       {1, "an audit entry"},
	"accountAccessWriter.recordWayBack":                        {1, "an audit entry"},
	"MemQLEngine.AddressShown":                                 {1, "an audit entry"},
	"MemQLEngine.changeAccountAccess":                          {2, "an argument of the call: a place in the account"},
	"MemQLEngine.executeWrite":                                 {3, "keeps the role from before a write, and stores somebody new as a viewer"},
	"MemQLEngine.olderRoleOf":                                  {1, "the role as the row stores it, for the account that an older row is filed under"},
	"MemQLEngine.changeOwners":                                 {2, "writes the role, and an audit entry"},
	"MemQLEngine.OwnershipConcepts":                            {1, "a field of the kind, and of nobody's row"},
	"MemQLEngine.RemovePasskey":                                {1, "an audit entry"},
	"MemQLEngine.validateLastOwnerNotDeleted":                  {1, "the role that a write puts on a row"},
	"MemQLEngine.writePlacement":                               {3, "writes the role, and an audit entry"},
	"refuseRoleBeyondCaller":                                   {1, "the role that a write puts on a row"},
	"rowAuthzIsOwnerOrAdmin":                                   {1, "the role that the caller acts with"},
	"validateAccountAuthorityAppend":                           {2, "whether a write changes the role"},
	"identity/adminops: Service.IssueUserInvitation":           {1, "an audit entry"},
	"identity/adminops: Service.readUser":                      {1, "the role as the row stores it, which an edit writes back, beside auth.StoredRoleInAnyState of the row"},
	"identity/magiclink: Verifier.Finish":                      {1, "an audit entry"},
	"identity/verifier: HTTPMiddleware":                        {1, "a line of the log"},
	"identity/verifier: StreamInterceptor":                     {1, "a line of the log"},
	"identity/verifier: Verifier.verifyJWT":                    {1, "the claim of a token"},
	"identity: Store.createUser":                               {1, "writes the role of somebody new"},
	"identity: userRowFromNode":                                {1, "the role as the row stores it, beside auth.StoredRole of the row"},
	"integrations/accounts: Placement.handleAccountlessPlace":  {1, "an argument of the call"},
	"integrations/auth: AuthIntegration.handleCheckPermission": {1, "an argument of the call"},
	"integrations/identity: IdentityIntegration.invites":       {2, "arguments of the call"},
	"integrations/rbac: Integration.auditRole":                 {1, "what an audit entry is about"},
	"integrations/rbac: Integration.holdersOf":                 {1, "who has a role of the catalog on their row"},
}

// rolesTakenAsStored counts, by function, the times that a file takes the word "role" out of
// something: as an index, and as an argument of a call, which is how a row's field is read
// through a helper.
func rolesTakenAsStored(t *testing.T, name string, source any) map[string]int {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), name, source, 0)
	require.NoError(t, err)
	found := map[string]int{}
	for _, decl := range file.Decls {
		in := filepath.Base(name)
		if fn, ok := decl.(*ast.FuncDecl); ok {
			in = fn.Name.Name
			if fn.Recv != nil {
				of := fn.Recv.List[0].Type
				if star, ok := of.(*ast.StarExpr); ok {
					of = star.X
				}
				if id, ok := of.(*ast.Ident); ok {
					in = id.Name + "." + in
				}
			}
		}
		says := func(e ast.Expr) bool {
			word, ok := e.(*ast.BasicLit)
			return ok && (word.Value == `"role"` || word.Value == "`role`")
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.IndexExpr:
				if says(n.Index) {
					found[in]++
				}
			case *ast.CallExpr:
				if slices.ContainsFunc(n.Args, says) {
					found[in]++
				}
			}
			return true
		})
	}
	return found
}

// A new reader of a person's stored role goes through auth.StoredRole, or says here why it
// does not, also in a function that is on the list already. What reads it no more leaves the
// list.
func TestAStoredRoleIsReadInOnePlace(t *testing.T) {
	require.Equal(t, map[string]int{"T.reads": 2, "loose.go": 1, "helped": 2}, rolesTakenAsStored(t, "loose.go", `package p
var loose = m["role"]
func (t *T) reads() any { return func() any { return row()["role"] }() == m["role"] }
func helped() any { return g.str("role") + rowString(row, "role") }
func other() any { return m["place"] + g.str("place") }`), "what this test finds")

	found := map[string]int{}
	for _, root := range []string{".", "../identity", "../../integrations"} {
		require.NoError(t, filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			source, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			of := strings.TrimLeft(filepath.ToSlash(filepath.Dir(path)), "./")
			if of != "" {
				of += ": "
			}
			for in, times := range rolesTakenAsStored(t, path, source) {
				found[of+in] += times
			}
			return nil
		}))
	}
	for in, times := range found {
		if times != roleAsStored[in].times {
			t.Errorf("%s takes \"role\" out of something %d times, and the list says %d: ask auth.StoredRole of a person's row, or say here what it is", in, times, roleAsStored[in].times)
		}
	}
	for in := range roleAsStored {
		if found[in] == 0 {
			t.Errorf("%s takes no \"role\" out of anything any more: take it off the list", in)
		}
	}
}
