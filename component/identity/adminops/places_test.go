package adminops

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/MemQL/Engine/component/auth"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// places_test.go -- where places decide, whose account is whose to act on goes by the
// places of the two people, and not by the role that a row stores.

// storedTarget answers the read of the target with one row, and is rankGuardEngine else.
type storedTarget struct {
	rankGuardEngine
	row map[string]any
}

func (e *storedTarget) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	if strings.Contains(q, "userByIdSystem(") || strings.Contains(q, "userByIdIncludingInactive(") {
		row := map[string]any{"id": "v1:identity:user:target", "primaryEmail": "target@example.test", "active": true, "signInPolicy": "passkey_only"}
		for field, value := range e.row {
			row[field] = value
		}
		res := bundleOf(row)
		res.Bundle.Nodes[0].CreatedAt = timestamppb.Now()
		return res, nil
	}
	return e.rankGuardEngine.Execute(ctx, q)
}

// callerStands has places decide, and whoever asks at the place.
type callerStands struct{ place auth.Place }

func (c *callerStands) StandingOf(context.Context, string) (auth.Standing, error) {
	return auth.Standing{Place: c.place}, nil
}

func placesDecide(t *testing.T, place auth.Place) *callerStands {
	t.Helper()
	before, caller := auth.InstalledStandingSource(), &callerStands{place}
	auth.SetStandingSource(caller)
	t.Cleanup(func() { auth.SetStandingSource(before) })
	t.Cleanup(auth.SetPlacesDecide(true))
	return caller
}

func TestWhoActsOnWhomGoesByTheirPlaces(t *testing.T) {
	asks := placesDecide(t, auth.PlaceManager)
	operations := append([]gatedOp{{"issue_enrolment_link", func(s *Service, ctx context.Context) Result {
		return s.IssueEnrolmentLink(ctx, EnrolmentLink{UserId: "v1:identity:user:target"})
	}}}, personTargetedOperations...)
	for _, c := range []struct {
		target         string
		row            map[string]any
		byManager      bool
		standsRecorded string
	}{
		{"the Owner", map[string]any{"role": "owner"}, false, "owner"},
		{"the Owner, with a place left on the row", map[string]any{"role": "owner", "place": "member"}, false, "owner"},
		{"another Manager", map[string]any{"role": "viewer", "place": "manager"}, false, "manager"},
		{"a suspended Manager", map[string]any{"role": "viewer", "place": "manager", "active": false, "suspendedAt": "2026-01-01T00:00:00Z"}, false, "manager"},
		{"a member", map[string]any{"role": "viewer"}, true, ""},
		{"a member who was an admin", map[string]any{"role": "admin"}, true, ""},
		{"a member who was a developer", map[string]any{"role": "developer", "place": "member"}, true, ""},
		{"a member who had a title of the instance's own", map[string]any{"role": "support-lead"}, true, ""},
	} {
		for _, op := range operations {
			for _, caller := range []auth.Role{auth.RoleManager, auth.RoleOwner} {
				asks.place = auth.Place(caller)
				eng, audit := &storedTarget{row: c.row}, &capturingAudit{}
				svc, err := New(&Service{Engine: eng, Audit: audit, IdentityBaseURL: func(context.Context) string { return "https://identity.example.test" }})
				if err != nil {
					t.Fatal(err)
				}
				res := op.call(svc, ctxAs(caller))
				if refused, want := res.Code == CodePermissionDenied, caller == auth.RoleManager && !c.byManager; refused != want {
					t.Errorf("%s asks %s of %s: refused %t, %s", caller, op.name, c.target, refused, res.ErrorMessage)
				} else if refused {
					last := audit.events[len(audit.events)-1]
					if last.FailureReason != "target_outranks_caller" || last.Detail["targetRole"] != c.standsRecorded || len(eng.writes) != 0 {
						t.Errorf("%s asks %s of %s: %+v, and wrote %v", caller, op.name, c.target, last, eng.writes)
					}
				}
			}
		}
	}
}

// What an edit writes back is the role that the row stores, whatever the place gives.
func TestAnEditKeepsTheStoredRole(t *testing.T) {
	placesDecide(t, auth.PlaceManager)
	eng := &storedTarget{row: map[string]any{"role": "admin"}}
	svc, err := New(&Service{Engine: eng, Audit: &capturingAudit{}})
	if err != nil {
		t.Fatal(err)
	}
	if res := svc.SetUserSuspended(ctxAs(auth.RoleManager), "v1:identity:user:target", true, ""); !res.OK {
		t.Fatalf("%+v", res)
	}
	if len(eng.writes) != 1 || !strings.Contains(eng.writes[0], `role: "admin"`) && !strings.Contains(eng.writes[0], `"role":"admin"`) {
		t.Errorf("wrote %v", eng.writes)
	}
}

func TestARoleIsGivenByTheStandingOfWhoeverHasIt(t *testing.T) {
	placesDecide(t, auth.PlaceManager)
	for _, c := range []struct {
		target string
		row    map[string]any
		reason string
	}{
		{"a member who was a developer", map[string]any{"role": "developer"}, "under_permissions"},
		{"another Manager", map[string]any{"role": "viewer", "place": "manager"}, string(auth.AssignTargetOutranks)},
		{"the Owner", map[string]any{"role": "owner"}, string(auth.AssignTargetOutranks)},
	} {
		eng, audit := &storedTarget{row: c.row}, &capturingAudit{}
		svc, err := New(&Service{Engine: eng, Audit: audit})
		if err != nil {
			t.Fatal(err)
		}
		res := svc.SetUserRole(ctxAs(auth.RoleManager), "v1:identity:user:target", "reader")
		if res.OK != (c.reason == "") || c.reason != "" && audit.events[len(audit.events)-1].FailureReason != c.reason {
			t.Errorf("%s: %+v, %+v", c.target, res, audit.events)
		}
	}
}

func TestTheOlderWaysOfSayingWhoMayDoWhatAreOver(t *testing.T) {
	t.Cleanup(auth.SetPlacesDecide(true))
	for _, caller := range []auth.Role{auth.RoleOwner, auth.RoleManager} {
		for _, role := range []string{"writer", "reader"} {
			svc, eng, audit := newRoleService(t, "writer")
			res := svc.SetUserRole(ctxAs(caller), "v1:identity:user:target", role)
			if res.OK || res.Code != CodeFailedPrecondition || !strings.Contains(res.ErrorMessage, "under the person's permissions") || eng.wroteAUser() {
				t.Errorf("%s gives the role %s: %+v", caller, role, res)
			}
			if len(audit.events) != 1 {
				t.Errorf("%d events", len(audit.events))
			}
		}
	}
	for want, asks := range map[bool][][2]string{
		true:  {{"", ""}, {"self", ""}, {"v1:accounts:account:self", "acct-self"}, {"", "v1:identity:group:acct-self"}},
		false: {{"client", ""}, {"", "acct-client"}, {"self", "team"}},
	} {
		for _, ask := range asks {
			if got := memqlengine.InvitesToTheOrganization(ask[0], []string{ask[1]}); got != want {
				t.Errorf("account %q, group %q: %t", ask[0], ask[1], got)
			}
		}
	}
}

// An owner invitation from before is the Owner's to withdraw, though nobody can make one.
func TestTheOwnerWithdrawsAnOwnerInvitation(t *testing.T) {
	for place, may := range map[auth.Place]bool{auth.PlaceOwner: true, auth.PlaceManager: false} {
		eng := &rosterEngine{roster: acmeRoster("", false, false), invitation: map[string]any{"id": "inv-owner", "accountRole": "owner", "accountId": "v1:accounts:account:acme", "status": "pending"}}
		svc, _, _ := newAccountRoleService(t, eng)
		undo := func(before auth.StandingSource, back func()) func() {
			return func() { auth.SetStandingSource(before); back() }
		}(auth.InstalledStandingSource(), auth.SetPlacesDecide(true))
		auth.SetStandingSource(&callerStands{place})
		res := svc.RevokeUserInvitation(ctxAs(place.Role()), "inv-owner")
		undo()
		if res.OK != may || eng.ran("mutation revokeUserInvitation(") != may {
			t.Errorf("%s withdraws it: %+v", place, res)
		}
	}
}

// Whoever invites to another account, or invites an owner, is told what is done instead, whatever they are there.
func TestAnInvitationToAnotherAccountSaysWhereThatIsDone(t *testing.T) {
	eng := &rosterEngine{roster: acmeRoster("", false, false)}
	svc, _, _ := newAccountRoleService(t, eng)
	placesDecide(t, auth.PlaceManager)
	for _, in := range []UserInvitation{
		{Email: "new@example.test", AccountId: "acme", AccountRole: "viewer"},
		{Email: "new@example.test", AccountId: "acme", AccountRole: "owner"},
		{Email: "new@example.test", GroupIds: []string{"acct-acme"}, AccountRole: "viewer"},
		{Email: "new@example.test", AccountId: "self", AccountRole: "owner"},
		{Email: "new@example.test", GroupIds: []string{"acct-self"}, AccountRole: " Owner "},
	} {
		if res := svc.IssueUserInvitation(ctxAs(auth.RoleManager), in); res.OK || res.Reason != "under_permissions" {
			t.Errorf("%+v: %+v", in, res)
		}
	}
}
