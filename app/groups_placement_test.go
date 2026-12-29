package app

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/integrations/groups"
)

// groupRowsEngine answers groupById from fixed rows, in the envelope the
// groups store reads, and fails every read when `err` is set.
type groupRowsEngine struct {
	rows map[string]map[string]any
	err  error
}

func (e groupRowsEngine) Execute(_ context.Context, q string) (any, error) {
	if e.err != nil {
		return nil, e.err
	}
	for id, row := range e.rows {
		if strings.HasPrefix(q, "query groupById(") && strings.Contains(q, `"`+id+`"`) {
			return map[string]any{"rows": []any{row}}, nil
		}
	}
	return map[string]any{"rows": []any{}}, nil
}

// The acceptance seam's organization question, through the placer the node
// wires in: one carried group that is an active group of the organization is
// enough, and anything unreadable is neither a yes nor a no.
func TestInvitationJoinsOrganizationThroughOneActiveGroupOfIt(t *testing.T) {
	rows := map[string]map[string]any{
		"acct-org-a": {"id": "acct-org-a", "name": "A", "kind": "account", "accountId": "org-a", "status": "active"},
		"old-org-a":  {"id": "old-org-a", "name": "Old", "kind": "custom", "accountId": "org-a", "status": "archived"},
		"acct-org-b": {"id": "acct-org-b", "name": "B", "kind": "account", "accountId": "org-b", "status": "active"},
	}
	for _, tc := range []struct {
		name   string
		groups []string
		err    error
		want   bool
	}{
		{name: "it carries the organization's active group", groups: []string{"acct-org-b", "acct-org-a"}, want: true},
		{name: "its only group of the organization is archived", groups: []string{"old-org-a"}},
		{name: "it carries another organization's group", groups: []string{"acct-org-b"}},
		{name: "it carries no group"},
		{name: "the groups cannot be read", groups: []string{"acct-org-a"}, err: errors.New("database unavailable")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &groupPlacer{groups: groups.New(groupRowsEngine{rows: rows, err: tc.err}, func(string, ...any) {})}
			got, err := p.invitationJoinsOrganization(context.Background(), tc.groups, "org-a")
			if got != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("invitationJoinsOrganization(%v, org-a) = %v, %v, want %v, %v", tc.groups, got, err, tc.want, tc.err)
			}
		})
	}
	var nilPlacer *groupPlacer
	if joins, _ := nilPlacer.invitationJoinsOrganization(context.Background(), []string{"acct-org-a"}, "org-a"); joins {
		t.Fatal("a node with no groups integration answered yes")
	}
}

// arrivalRowsEngine answers the two reads domain join makes, and records every
// read made without the fresh mark.
type arrivalRowsEngine struct {
	joinDomains map[string]string
	groups      map[string]map[string]any
	err         error
	reads       int
	unmarked    []string
}

func (e *arrivalRowsEngine) Execute(ctx context.Context, q string) (any, error) {
	e.reads++
	if !memql.FreshReadFromContext(ctx) {
		e.unmarked = append(e.unmarked, q)
	}
	if e.err != nil {
		return nil, e.err
	}
	switch {
	case strings.HasPrefix(q, "query accountForDomainJoin("):
		for domain, account := range e.joinDomains {
			if strings.Contains(q, `"`+domain+`"`) {
				return map[string]any{"rows": []any{map[string]any{"id": account}}}, nil
			}
		}
	case strings.HasPrefix(q, "query groupById("):
		for id, row := range e.groups {
			if strings.Contains(q, `"`+id+`"`) {
				return map[string]any{"rows": []any{row}}, nil
			}
		}
	}
	return map[string]any{"rows": []any{}}, nil
}

// The arrival check the sign-in node installs on both sign-in seams: a
// stranger the registration mode admits signs in only when their role is
// primary staff by rule or a domain join places them. Anything else waits, and
// a check that cannot be read is an error, never a "no" and never a "yes".
func TestAnArrivalIsPlacedByAPrimaryStaffRoleOrADomainJoin(t *testing.T) {
	rolesDecide(t)
	joining := func() *arrivalRowsEngine {
		return &arrivalRowsEngine{
			joinDomains: map[string]string{"client.test": "client"},
			groups: map[string]map[string]any{
				"acct-client": {"id": "acct-client", "name": "Client", "kind": "account", "accountId": "client", "status": "active"},
			},
		}
	}
	for _, tc := range []struct {
		name    string
		email   string
		role    string
		engine  *arrivalRowsEngine
		want    bool
		wantErr bool
		noReads bool
	}{
		{name: "an admin is in the primary account by rule", email: "ops@elsewhere.test", role: "admin", engine: joining(), want: true, noReads: true},
		{name: "so is a developer", email: "dev@elsewhere.test", role: "developer", engine: joining(), want: true, noReads: true},
		{name: "and the owner", email: "boss@elsewhere.test", role: "owner", engine: joining(), want: true, noReads: true},
		{name: "a writer on a joining domain", email: "colleague@client.test", role: "writer", engine: joining(), want: true},
		{name: "a reader on a joining domain", email: "viewer@client.test", role: "reader", engine: joining(), want: true},
		{name: "a writer on no joining domain waits", email: "stranger@elsewhere.test", role: "writer", engine: joining()},
		{name: "a joining domain whose group is archived places nobody", email: "colleague@client.test", role: "reader",
			engine: func() *arrivalRowsEngine { e := joining(); e.groups["acct-client"]["status"] = "archived"; return e }()},
		{name: "an unreadable join is an error", email: "colleague@client.test", role: "reader",
			engine: &arrivalRowsEngine{err: errors.New("database unavailable")}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &groupPlacer{groups: groups.New(tc.engine, func(string, ...any) {})}
			got, err := p.arrivalPlaced(context.Background(), tc.email, tc.role)
			if (err != nil) != tc.wantErr {
				t.Fatalf("arrivalPlaced(%s, %s) error = %v, want error %v", tc.email, tc.role, err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("arrivalPlaced(%s, %s) = %v, want %v", tc.email, tc.role, got, tc.want)
			}
			if tc.noReads && tc.engine.reads != 0 {
				t.Errorf("primary staff by rule needs no row, but %d read(s) were made", tc.engine.reads)
			}
			// The question crosses replicas: joining is switched off on an API
			// node, the arrival is checked on the sign-in node. A read this node's
			// result cache answered could admit a person the account no longer
			// takes (integrations/groups TestJoinsOnArrivalSeesAnotherReplicasChange).
			if len(tc.engine.unmarked) != 0 {
				t.Errorf("the arrival check read %v without the fresh mark", tc.engine.unmarked)
			}
		})
	}

	// A node with no groups integration places nobody by domain; the primary
	// staff arm needs no integration.
	var none *groupPlacer
	if placed, err := none.arrivalPlaced(context.Background(), "colleague@client.test", "writer"); placed || err != nil {
		t.Fatalf("a node with no groups integration answered (%v, %v), want (false, nil)", placed, err)
	}
	if placed, err := none.arrivalPlaced(context.Background(), "ops@elsewhere.test", "admin"); !placed || err != nil {
		t.Fatalf("an admin on a node with no groups integration answered (%v, %v), want (true, nil)", placed, err)
	}
	// And a scoped role places nobody: such an arrival waits.
	if placed, err := (&groupPlacer{}).arrivalPlaced(context.Background(), "lead@elsewhere.test", "client-lead"); placed || err != nil {
		t.Fatalf("a scoped role with no groups integration answered (%v, %v), want (false, nil)", placed, err)
	}
}

// membershipWritesEngine answers groupById from fixed rows, as groupRowsEngine
// does, and records the group of every membership the groups store writes.
type membershipWritesEngine struct {
	groups  map[string]map[string]any
	written []string
}

func (e *membershipWritesEngine) Execute(_ context.Context, q string) (any, error) {
	switch {
	case strings.HasPrefix(q, "mutation writeGroupMembership("):
		for id := range e.groups {
			if strings.Contains(q, `groupId: "`+id+`"`) {
				e.written = append(e.written, id)
			}
		}
	case strings.HasPrefix(q, "query groupById("):
		for id, row := range e.groups {
			if strings.Contains(q, `"`+id+`"`) {
				return map[string]any{"rows": []any{row}}, nil
			}
		}
	}
	return map[string]any{"rows": []any{}}, nil
}

// An invitation that names a role in an account is placed in that account's
// own group by the engine, at the role (AcceptDeps.PlaceInAccount, which runs
// first). The groups placer leaves that one group alone, in either spelling of
// its id, and places every other group the invitation carried as before. An
// invitation that names no account role is placed exactly as before, even
// when it carries an account as its label.
func TestTheGroupsPlacerLeavesTheAccountsOwnGroupToTheEngine(t *testing.T) {
	rolesDecide(t)
	for _, tc := range []struct {
		name string
		row  identity.InvitationRow
		want []string
	}{
		{name: "a role in the account", want: []string{"client-team"},
			row: identity.InvitationRow{GroupIds: []string{"acct-client", "client-team"}, AccountId: "client", AccountRole: "admin"}},
		{name: "an owner invitation, whose only group is the account's own", want: []string{},
			row: identity.InvitationRow{GroupIds: []string{"acct-client"}, AccountId: "client", AccountRole: "owner"}},
		{name: "the account's own group spelled canonically", want: []string{"client-team"},
			row: identity.InvitationRow{GroupIds: []string{"v1:identity:group:acct-client", "client-team"}, AccountId: "client", AccountRole: "member"}},
		{name: "another account's own group", want: []string{"acct-other"},
			row: identity.InvitationRow{GroupIds: []string{"acct-client", "acct-other"}, AccountId: "client", AccountRole: "viewer"}},
		{name: "no account role, an account as its label", want: []string{"acct-client", "client-team"},
			row: identity.InvitationRow{GroupIds: []string{"acct-client", "client-team"}, AccountId: "client"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine := &membershipWritesEngine{groups: map[string]map[string]any{
				"acct-client": {"id": "acct-client", "name": "Client", "kind": "account", "accountId": "client", "status": "active"},
				"acct-other":  {"id": "acct-other", "name": "Other", "kind": "account", "accountId": "other", "status": "active"},
				"client-team": {"id": "client-team", "name": "Team", "kind": "custom", "accountId": "client", "status": "active"},
			}}
			row := tc.row
			row.ID, row.Email, row.InviterId = "v1:identity:invitation:inv", "new@example.test", "v1:identity:user:client-owner"
			p := &groupPlacer{groups: groups.New(engine, func(string, ...any) {})}
			p.placeInvitedUser(context.Background(), "new-person", &row)
			sort.Strings(engine.written)
			require.Equal(t, tc.want, append([]string{}, engine.written...))
		})
	}
}

// Whoever opens the link of an invitation on its page has shown nobody that they read the
// invited address: the link came to them from whoever invited them. So the address places
// them nowhere. A manager of one account could else invite an address of another company's
// domain, use the link themselves, and be placed in that company's account. A letter that
// was followed does show it.
func TestTheHolderOfALinkIsPlacedNowhereByTheAddress(t *testing.T) {
	rolesDecide(t)
	for name, place := range map[string]struct {
		by     func(*groupPlacer) func(context.Context, string, *identity.InvitationRow)
		placed []string
	}{
		"the page of the link": {func(p *groupPlacer) func(context.Context, string, *identity.InvitationRow) {
			return p.placeInvitedGroups
		},
			[]string{"client-team"}},
		"a letter": {func(p *groupPlacer) func(context.Context, string, *identity.InvitationRow) { return p.placeInvitedUser },
			[]string{"acct-company", "client-team"}},
	} {
		engine := &joiningWritesEngine{domain: "company.test", account: "company", membershipWritesEngine: membershipWritesEngine{groups: map[string]map[string]any{
			"acct-client":  {"id": "acct-client", "name": "Client", "kind": "account", "accountId": "client", "status": "active"},
			"client-team":  {"id": "client-team", "name": "Team", "kind": "custom", "accountId": "client", "status": "active"},
			"acct-company": {"id": "acct-company", "name": "Company", "kind": "account", "accountId": "company", "status": "active"},
		}}}
		row := identity.InvitationRow{ID: "v1:identity:invitation:inv", Email: "somebody@company.test", InviterId: "v1:identity:user:client-owner",
			GroupIds: []string{"acct-client", "client-team"}, AccountId: "client", AccountRole: "member"}
		place.by(&groupPlacer{groups: groups.New(engine, func(string, ...any) {})})(context.Background(), "new-person", &row)
		sort.Strings(engine.written)
		require.Equal(t, place.placed, engine.written, name)
	}
}

// joiningWritesEngine is membershipWritesEngine on an instance where whoever has an address
// of the domain joins the account.
type joiningWritesEngine struct {
	membershipWritesEngine
	domain, account string
}

func (e *joiningWritesEngine) Execute(ctx context.Context, q string) (any, error) {
	if strings.HasPrefix(q, "query accountForDomainJoin(") && strings.Contains(q, `"`+e.domain+`"`) {
		return map[string]any{"rows": []any{map[string]any{"id": e.account}}}, nil
	}
	return e.membershipWritesEngine.Execute(ctx, q)
}

// recordingAccounts is the engine's half of an account-role invitation, as the
// placer asks it.
type recordingAccounts struct {
	asked, placed []string
	refusal       error
	placeErr      error
}

func (r *recordingAccounts) AccountInvitationAcceptable(_ context.Context, invitationID string) error {
	r.asked = append(r.asked, invitationID)
	return r.refusal
}

func (r *recordingAccounts) AcceptAccountInvitation(_ context.Context, invitationID, userID string) error {
	r.placed = append(r.placed, invitationID+" "+userID)
	return r.placeErr
}

// WHY A SOURCE-LEVEL GUARD, as TestTheAccountPlacementSeamsAreInstalled: no
// test accepts an invitation through a real sign-in node. The verifier spends
// the invitation a magic link was issued under with the seams it is given, and
// treats unset seams as "place nobody": a node that forgot them would complete
// a step-up's invitation with its role and leave the person in no account. So
// the verifier must be handed the one literal of placer seams.
func TestTheVerifierSpendsInvitationsThroughTheAcceptSeams(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "integrations_identity.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"AccountAcceptable": "accountInvitationAcceptable",
		"PlaceInAccount":    "placeInAccount",
		"PlaceInGroups":     "placeInvitedUser",
		"JoinsOrganization": "invitationJoinsOrganization",
	}
	seams := map[string]map[string]string{} // variable -> AcceptDeps key -> placer method
	verifierSeams := ""
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.AssignStmt:
			if len(n.Lhs) != 1 || len(n.Rhs) != 1 {
				return true
			}
			name, ok := n.Lhs[0].(*ast.Ident)
			if !ok {
				return true
			}
			switch rhs := n.Rhs[0].(type) {
			case *ast.CompositeLit:
				if typ, ok := rhs.Type.(*ast.SelectorExpr); ok && typ.Sel.Name == "AcceptDeps" {
					bound := map[string]string{}
					for _, element := range rhs.Elts {
						if field, ok := element.(*ast.KeyValueExpr); ok {
							if key, ok := field.Key.(*ast.Ident); ok {
								if value, ok := field.Value.(*ast.SelectorExpr); ok {
									if receiver, ok := value.X.(*ast.Ident); ok && receiver.Name == "placer" {
										bound[key.Name] = value.Sel.Name
									}
								}
							}
						}
					}
					seams[name.Name] = bound
				}
			}
		case *ast.CompositeLit:
			typ, ok := n.Type.(*ast.SelectorExpr)
			if !ok || typ.Sel.Name != "Verifier" {
				return true
			}
			for _, element := range n.Elts {
				if field, ok := element.(*ast.KeyValueExpr); ok {
					if key, ok := field.Key.(*ast.Ident); ok && key.Name == "Invitation" {
						if value, ok := field.Value.(*ast.Ident); ok {
							verifierSeams = value.Name
						}
					}
				}
			}
		}
		return true
	})
	if verifierSeams == "" {
		t.Fatal("the magic-link verifier is built with no Invitation seams, so a step-up's invitation would place nobody")
	}
	bound, ok := seams[verifierSeams]
	if !ok {
		t.Fatalf("the verifier's Invitation is %s, which is not an invitation.AcceptDeps literal of placer seams", verifierSeams)
	}
	for key, method := range want {
		if bound[key] != method {
			t.Errorf("the verifier's invitation seams give %s placer.%q, want placer.%s", key, bound[key], method)
		}
	}
}

// The two account seams hand the engine the invitation's id and the new
// person, and the engine's answer is the seam's. The engine is asked about
// every invitation, because it reads the row itself rather than trust the
// identity node's struct. A node with no engine to place the person refuses
// an invitation that names a role in an account, which would otherwise land
// its invitee in no account, and accepts any other as before.
func TestTheAccountSeamsAskTheEngine(t *testing.T) {
	ctx := context.Background()
	lapsed := errors.New("account_invitation_lapsed: this invitation can no longer be accepted; ask for a new one")
	engine := &recordingAccounts{refusal: lapsed}
	p := &groupPlacer{accounts: engine}
	named := &identity.InvitationRow{ID: "v1:identity:invitation:named", AccountId: "client", AccountRole: "owner"}
	plain := &identity.InvitationRow{ID: "v1:identity:invitation:plain"}

	require.ErrorIs(t, p.accountInvitationAcceptable(ctx, named), lapsed)
	engine.refusal = nil
	require.NoError(t, p.accountInvitationAcceptable(ctx, plain))
	require.Equal(t, []string{named.ID, plain.ID}, engine.asked)

	p.placeInAccount(ctx, "new-person", named)
	engine.placeErr = errors.New("database unavailable")
	p.placeInAccount(ctx, "other-person", plain)
	require.Equal(t, []string{named.ID + " new-person", plain.ID + " other-person"}, engine.placed)

	none := &groupPlacer{}
	require.Error(t, none.accountInvitationAcceptable(ctx, named))
	require.NoError(t, none.accountInvitationAcceptable(ctx, plain))
	none.placeInAccount(ctx, "new-person", named)
	var nilPlacer *groupPlacer
	require.Error(t, nilPlacer.accountInvitationAcceptable(ctx, named))
	nilPlacer.placeInAccount(ctx, "new-person", named)
}

// WHY A SOURCE-LEVEL GUARD: no test accepts an invitation through a real
// sign-in node. Both account seams treat an unset function as "as before", which is
// right for a test's accept and silently drops every account-role
// invitation's placement on a node that forgot to install it: the groups
// placer leaves the account's own group to the engine, so the person would
// land in no account, and a lapsed owner invitation would make a user row.
func TestTheAccountPlacementSeamsAreInstalled(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "integrations_identity.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"AccountAcceptable": "accountInvitationAcceptable",
		"PlaceInAccount":    "placeInAccount",
		"PlaceInGroups":     "placeInvitedUser",
	}
	installed := map[string]int{}
	placerHasAccounts := false
	ast.Inspect(file, func(node ast.Node) bool {
		// The engine is handed over as `placer.accounts = a.engine`, guarded
		// against a typed nil, or as a key of the groupPlacer literal.
		if assign, ok := node.(*ast.AssignStmt); ok && len(assign.Lhs) == 1 {
			if target, ok := assign.Lhs[0].(*ast.SelectorExpr); ok && target.Sel.Name == "accounts" {
				if receiver, ok := target.X.(*ast.Ident); ok && receiver.Name == "placer" {
					placerHasAccounts = true
				}
			}
			return true
		}
		literal, ok := node.(*ast.CompositeLit)
		if !ok {
			return true
		}
		name := ""
		switch typ := literal.Type.(type) {
		case *ast.SelectorExpr:
			if pkg, ok := typ.X.(*ast.Ident); ok {
				name = pkg.Name + "." + typ.Sel.Name
			}
		case *ast.Ident:
			name = typ.Name
		}
		for _, element := range literal.Elts {
			field, ok := element.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, ok := field.Key.(*ast.Ident)
			if !ok {
				continue
			}
			if name == "groupPlacer" && key.Name == "accounts" {
				placerHasAccounts = true
			}
			if name != "invitation.AcceptDeps" {
				continue
			}
			method, watched := want[key.Name]
			if !watched {
				continue
			}
			if value, ok := field.Value.(*ast.SelectorExpr); ok {
				if receiver, ok := value.X.(*ast.Ident); ok && receiver.Name == "placer" && value.Sel.Name == method {
					installed[key.Name]++
				}
			}
		}
		return true
	})
	for key, method := range want {
		if installed[key] != 1 {
			t.Errorf("invitation.AcceptDeps is built with %s: placer.%s %d time(s), want exactly 1", key, method, installed[key])
		}
	}
	if !placerHasAccounts {
		t.Error("the groupPlacer integrations_identity.go builds is given no engine (accounts), so it can neither ask about nor place an account-role invitation")
	}
}
