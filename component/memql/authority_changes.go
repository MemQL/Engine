package memql

// authority_changes.go -- what a badge at a shared terminal does not change, nor a
// program that runs for a person, nor work carried on without a recorded grant: who
// may do what.
//
// A role, a place in an account or a group, a grant, an owner, an invitation and a
// credential outlast the minutes that a badge is good for and the hours that a
// program's token is, and the terminal's ceiling says what may be done at the
// terminal. So whoever changes them comes as themselves (auth.MayChangeAuthority), and
// with a credential that stands at that moment (auth.CredentialStands): somebody who
// was suspended or signed out while they were connected changes none of it. It is asked
// in two places, and no handler asks it for itself:
//
//   - Where an operation is dispatched. One of authorityOperations is asked before its
//     handler runs, and so is an app's that says that what it gives goes on after its
//     caller's session (IntegrationCapability.Outlasts). The handler of any other runs on
//     a context that has the question about whoever called, as they stood then. A logic
//     runs on its caller's context, so an operation called from one is asked the same way.
//   - Where a row is stored: what a client writes itself, and whatever the handler of
//     an operation stores, in the server's name and in the system's too, by a statement
//     (executeWrite) or by the engine's own writer of account access (appendRow).
//
// An operation is asked once, and the answer holds for the rest of it: one that ends its
// caller's session on the way does all that it does. An operation that another one calls
// is asked for whoever called that, and for its own caller besides. Only what lets its maker
// in without their sign-in is asked about once more, right where it is stored
// (lasting_hold.go).
//
// Whatever runs on a context of its own is not the caller's: an automation that hears
// of a row, or work that a handler starts for the instance. Nor is a statement of SQL
// asked. What a stream's messages change has a list of its own
// (component/grpc/message_kinds.go). authority_changes_gate_test.go holds the lists
// below to the handlers' source and to the declarations.

import (
	"context"
	"fmt"
	"sync"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// authorityKinds is every kind whose rows say who may do what.
var authorityKinds = map[string]bool{
	"v1:accounts:account":          true,
	"v1:identity:accessRequest":    true,
	"v1:identity:approvalLink":     true,
	"v1:identity:approvalRequest":  true,
	"v1:identity:authCode":         true,
	"v1:identity:authSession":      true,
	"v1:identity:clusterSettings":  true,
	"v1:identity:connectTicket":    true,
	"v1:identity:deviceCode":       true,
	"v1:identity:enrolmentToken":   true,
	"v1:identity:group":            true,
	"v1:identity:groupMembership":  true,
	"v1:identity:identity":         true,
	"v1:identity:invitation":       true,
	"v1:identity:magicLinkRequest": true,
	"v1:identity:oauthClient":      true,
	"v1:identity:user":             true,
	"v1:rbac:capability":           true,
	"v1:rbac:grant":                true,
	"v1:rbac:permissionSet":        true,
	"v1:rbac:personSet":            true,
	"v1:rbac:role":                 true,
	"v1:rbac:tick":                 true,
}

// authorityOperations is every builtin that writes a row of them, or whose a row of
// another kind is, by its executor.
var authorityOperations = map[string]bool{
	"accountAccessUpdate":                              true,
	"integration.accounts.accountlessPlace":            true,
	"integration.groups.configureSelfAccount":          true,
	"integration.groups.groupArchive":                  true,
	"integration.groups.groupArchiveForAccount":        true,
	"integration.groups.groupCreate":                   true,
	"integration.groups.groupEnsureForAccount":         true,
	"integration.groups.groupEnsureOperatorMembership": true,
	"integration.groups.groupMemberAdd":                true,
	"integration.groups.groupMemberRemove":             true,
	"integration.groups.groupUpdate":                   true,
	"integration.identity.cancelUserDeletion":          true,
	"integration.identity.personInvitationCallOff":     true,
	"integration.identity.personInvite":                true,
	"integration.identity.revokeUserSession":           true,
	"integration.identity.setUserDisplayName":          true,
	"integration.identity.transferRowOwnership":        true,
	"integration.rbac.grantRevoke":                     true,
	"integration.rbac.grantSet":                        true,
	"integration.rbac.peopleKeep":                      true,
	"integration.rbac.personBringBack":                 true,
	"integration.rbac.personPermissionsSet":            true,
	"integration.rbac.personRemove":                    true,
	"integration.rbac.personRolesSet":                  true,
	"integration.rbac.roleCreate":                      true,
	"integration.rbac.roleDeactivate":                  true,
	"integration.rbac.roleDelete":                      true,
	"integration.rbac.roleReset":                       true,
	"integration.rbac.roleSave":                        true,
	"integration.rbac.roleUpdate":                      true,
}

// ownRowMutations is what a badge does change on a row of them, and a program that runs
// for somebody: the name, the photo and the preferences of their own person.
var ownRowMutations = map[string]bool{
	"identity.updateMyName":        true,
	"identity.updateMyPreferences": true,
	"identity.setMyAvatar":         true,
	"identity.clearMyAvatar":       true,
}

// callersQuestionKey is where the context of an operation has the question whether
// whoever called it may change who may do what.
type callersQuestionKey struct{}

// askOfCaller asks it. Outside of an operation there is none, nor in one whose caller has
// nothing to be asked.
func askOfCaller(ctx context.Context) (asked bool, err error) {
	question, asked := ctx.Value(callersQuestionKey{}).(func() error)
	if asked {
		err = question()
	}
	return asked, err
}

// startOperation is asked before an operation's handler runs, whatever the origin of the
// call: the server's code that runs one for a badge does so for the badge, and one for a
// program does so for the program. It answers the context that the handler runs on. An
// operation of the list it asks for at once, and refuses it with what the answer is.
func startOperation(ctx context.Context, executor string) (context.Context, error) {
	if caller := ctx; auth.MayChangeAuthority(caller) != nil || auth.CredentialHasStanding(caller) {
		// A handler may store from several goroutines: each waits for the one answer.
		ctx = context.WithValue(ctx, callersQuestionKey{}, sync.OnceValue(func() error {
			if _, err := askOfCaller(caller); err != nil {
				return err
			}
			return mayChangeAuthority(caller)
		}))
	}
	if !authorityOperations[executor] {
		return ctx, nil
	}
	_, err := askOfCaller(ctx)
	return ctx, err
}

// refuseAuthorityWrite is asked where a row is stored. What the server's own code stores
// outside of an operation was asked for by the page that called it.
func refuseAuthorityWrite(ctx context.Context, c *memorynodes.Concept, mutation MutationNode) error {
	if !authorityKinds[c.Name] || ownRowMutations[mutation.Construct] {
		return nil
	}
	asked, err := askOfCaller(ctx)
	switch {
	case err != nil || auth.OriginFromContext(ctx).IsInternal():
	case asked: // the credential has been asked about
		err = auth.MayChangeAuthority(ctx)
	default:
		err = mayChangeAuthority(ctx)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", c.Name, err)
	}
	return nil
}

// mayChangeAuthority asks who somebody came as, and then whether that still holds.
func mayChangeAuthority(ctx context.Context) error {
	if err := auth.MayChangeAuthority(ctx); err != nil {
		return err
	}
	return auth.CredentialStands(ctx)
}

// keepsWhoseItIs reports whether a write says nothing about whose the row is: a client's,
// by a call that changes nothing about who may do what. A stored row keeps its owner: the
// mutations over an owned kind stamp whoever calls them, and a cluster owner may write
// over a row of somebody else's, which hands the row to them. And the row of a bare insert
// is the caller's, where a cluster owner may otherwise name somebody else or nobody
// (stampRowAuthzOwner). Whose the new row of a mutation is, its declaration says for
// everybody who may call it, so let that take the owner from the caller and not from an
// argument. What the server's code stores names its owner itself.
func keepsWhoseItIs(ctx context.Context) bool {
	return !auth.OriginFromContext(ctx).IsInternal() && auth.MayChangeAuthority(ctx) != nil
}
