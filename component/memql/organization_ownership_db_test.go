package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/MemQL/Engine/component/auth"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

func organizationInsert(t *testing.T, e *MemQLEngine, ctx context.Context, concept, id string, payload map[string]any) error {
	t.Helper()
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.Execute(ctx, fmt.Sprintf(`insert(%s, id=%s, payload=%s)`, langparser.QuoteString(concept), langparser.QuoteString(id), encoded))
	return err
}

// TestOrganizationDecisionsForAPersonAreTheirsNotTheCallers: the per-
// organization decisions read for somebody ELSE
// (ResolveOrganizationDecisionsFor, behind the revision of their access,
// AccessRevision) are that person's, even on a request whose account scope
// was already resolved for the caller.
//
// The request memo holds ONE resolved scope. Had the person's resolution
// reused it, the operator's everyAccount would answer for them: no
// organization decisions at all, so every organization pair would fall back
// to one merged answer -- the confusion the read exists to end. And the
// caller's request must still answer for the caller afterwards.
func TestOrganizationDecisionsForAPersonAreTheirsNotTheCallers(t *testing.T) {
	engine, _, _ := sharedReadMergeEngine(t)
	previousGrants, previousMembers := auth.InstalledGrantSource(), auth.InstalledMembershipSource()
	engine.InstallGrantResolution()
	t.Cleanup(func() { auth.SetGrantSource(previousGrants); auth.SetMembershipSource(previousMembers) })
	suffix := fmt.Sprintf("decisions-for-%d", time.Now().UnixNano())
	org, person, operator := "org-"+suffix, "person-"+suffix, "operator-"+suffix
	seedPrincipal(t, engine, person, auth.RoleWriter)
	seedGroup(t, engine, "g-"+org, org, "account", org)
	seedMembership(t, engine, "g-"+org, person, "active")
	writeGrant(t, engine, auth.SubjectKindGroup, "g-"+org, auth.VerbRead, "app:first", auth.GrantDeny)

	// The control is that the caller's own scope is not the person's: had the
	// caller's scope answered for the person, the organization would have no
	// decision. An operator's scope is their own accounts, not every
	// account, and this one is not among them.
	callerCtx := contextWithAccountScopeMemo(rankActorCtx(operator, auth.RoleAdmin), engine)
	callerScope := engine.accountScopeFor(callerCtx)
	if callerScope == nil || callerScope.everyAccount || callerScope.admits(org) {
		t.Fatalf("control: the operator's own scope = %+v, want their own accounts and not the person's", callerScope)
	}

	// The app's pair reaches the organization's answer through the person's
	// answer across the instance, as an app's pairs do: some role holds them.
	known := []auth.Decision{{Verb: auth.VerbRead, Resource: "app:first"}}
	var decided *OrganizationDecision
	decisions := engine.ResolveOrganizationDecisionsFor(callerCtx, person, auth.RoleWriter, known)
	for i := range decisions {
		if decisions[i].AccountID == org && decisions[i].Verb == auth.VerbRead && decisions[i].Resource == "app:first" {
			decided = &decisions[i]
		}
	}
	if decided == nil {
		t.Fatalf("no decision in the person's organization; the caller's scope answered for them: %+v", decisions)
	}
	if decided.Held || decided.Source != auth.SourceGroup || decided.SourceId != "g-"+org {
		t.Fatalf("read app:first in the person's organization = %+v, want denied by the group g-%s", decided.Decision, org)
	}
	if scope := engine.accountScopeFor(callerCtx); scope == nil || scope.admits(org) || scope.fingerprint != callerScope.fingerprint {
		t.Fatalf("the person's resolution replaced the caller's own scope on the caller's request: %+v", scope)
	}
}
