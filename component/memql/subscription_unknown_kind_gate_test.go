package memql

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// laterKind is a kind of a release this node does not run: another node of the
// instance may, and the changes of the cluster's kinds go to every node.
const laterKind = "v1:cluster:laterrecord"

// An event of a kind the node does not know is told to nobody. Nothing on the node
// says whose such a row is, and a statement over the kind is refused for everybody,
// the owner too. The kind is known and says nothing where a mounted folder has it,
// and there an event is told as a statement answers.
func TestAnEventOfAKindTheNodeDoesNotKnowIsToldToNobody(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceMember)
	before := concept.All()
	t.Cleanup(func() { concept.ReplaceAll(before) })
	who := map[string]*auth.AccessContext{"nobody yet": nil}
	for _, role := range []auth.Role{auth.RoleOwner, auth.RoleDeveloper, auth.RoleAdmin, auth.RoleWriter, auth.RoleReader} {
		who["the "+string(role)] = &auth.AccessContext{UserId: "ana", Role: role}
	}
	row := []byte(`{"ownerUserId": "ana", "text": "about it"}`)
	told := func(kind string, access *auth.AccessContext) SubscriptionAdmission {
		return AdmitSubscriptionRow(context.Background(), access, kind, laterKind+":one", row)
	}
	for name, access := range who {
		t.Run(name, func(t *testing.T) {
			concept.ReplaceAll(before)
			for _, kind := range []string{laterKind, "", "laterrecord"} {
				require.Equal(t, SubscriptionDeny, told(kind, access), "%q", kind)
			}
			for _, says := range []*langparser.RowAuthzDecl{nil, {Tier: langparser.RowAuthzPublic}} {
				concept.MergeAll(map[string]*concept.Concept{laterKind: {Name: laterKind, RowAuthz: says}})
				require.Equal(t, SubscriptionAdmit, told(laterKind, access), "a kind the node knows")
			}
		})
	}
}
