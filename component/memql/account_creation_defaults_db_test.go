package memql

import (
	"fmt"
	"strings"
	"testing"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

func TestAccountCreationDefaultsPersistAcrossReplicas(t *testing.T) {
	authtest.RolesDecide(t)
	engine, db, _ := sharedReadMergeEngine(t)
	suffix := uniqueSuffix("domain-defaults")
	ownerID, account := "owner-"+suffix, "account-"+suffix
	seedPrincipal(t, engine, ownerID, auth.RoleOwner)
	owner := rankActorCtx(ownerID, auth.RoleOwner)
	runMutation(t, owner, engine, "createClientAccount", map[string]any{"accountId": account, "name": account, "domain": "profile.example.test"})
	runMutation(t, owner, engine, "configureAccountDomains", map[string]any{"accountId": account, "domains": []string{" EXAMPLE.TEST. ", "mail.example.test"}, "defaultDomain": "EXAMPLE.TEST"})
	receiver, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	receiver.Logger = engine.Logger
	if err := bootPrivateEngine(receiver, memorynodes.DefaultRegistry()); err != nil {
		t.Fatal(err)
	}
	// This receiver holds no session or originating request state.
	remote := rankActorCtx(ownerID, auth.RoleOwner)
	row := readOneAccount(t, remote, receiver, account)
	if row["defaultDomain"] != "example.test" || row["domain"] != "profile.example.test" || row["joinOnDomain"] == true {
		t.Fatalf("wrong defaults or access policy after hop: %#v", row)
	}
	// The field is visible through the collection shape, not just the detail query.
	result, err := receiver.Execute(remote, `query clientAccountsAll(includeArchived: true)`)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, value := range MaterializeRows(result) {
		if BareShortId(stringFromAny(value["id"])) == account {
			found = value["defaultDomain"] == "example.test"
		}
	}
	if !found {
		t.Fatal("account options omitted defaults")
	}
	statement := fmt.Sprintf(`mutation configureAccountDomains(accountId:%s, domains:["example.test"], defaultDomain:"unassigned.test")`, langparser.QuoteString(account))
	if _, err := receiver.Execute(remote, statement); err == nil {
		t.Fatalf("accepted invalid defaults: %s", statement)
	}
	member := "member-" + suffix
	seedPrincipal(t, engine, member, auth.RoleWriter)
	if _, err := receiver.Execute(rankActorCtx(member, auth.RoleWriter), fmt.Sprintf(`mutation configureAccountDomains(accountId:%s, domains:[], defaultDomain:"")`, langparser.QuoteString(account))); err == nil {
		t.Fatal("unprivileged caller changed account defaults")
	}
	if err := organizationInsert(t, receiver, remote, conceptAccountsAccount, account, map[string]any{"domains": []string{"https://bad.test"}, "defaultDomain": "https://bad.test"}); err == nil || !strings.Contains(err.Error(), "account_domain_invalid") {
		t.Fatalf("raw write escaped domain invariant: %v", err)
	}
	runMutation(t, remote, receiver, "configureAccountDomains", map[string]any{"accountId": account, "domains": []string{}, "defaultDomain": ""})
	row = readOneAccount(t, remote, receiver, account)
	if row["defaultDomain"] != "" {
		t.Fatalf("opt-out did not persist: %#v", row)
	}
}
