package adminops

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// A WRITE THAT NAMES ANOTHER PERSON ANSWERS TO THE RANK TREE, not only to the
// role gate.
//
// `authorize` asks whether the caller manages people AT ALL. Until the guard
// this file pins, that was the whole of the authorization for seven writes:
// an admin could suspend the owner, edit the owner's profile, turn the owner's
// sign-in links back on, revoke the owner's personal access tokens and rotate
// the owner recovery key -- which returns the new key in plain text. Only
// SetUserRole and IssueEnrolmentLink compared the two people.
//
// The rule is auth.GovernPrincipal's, the one those two already use: an owner
// is reachable only by an owner, an owner reaches everyone, anybody reaches
// themselves, and otherwise the caller must STRICTLY outrank the target.

// rankGuardEngine answers the target read with a person of a chosen role, and
// the token, badge and session reads with one that person owns. Its answers about client
// accounts pass unless a case sets them (client_person_guard_test.go), so a
// case here is decided by rank and reaches the write when rank admits it.
type rankGuardEngine struct {
	targetRole string
	targetID   string
	writes     []string
	clientAnswers
}

func (e *rankGuardEngine) Execute(_ context.Context, q string) (*memqlengine.ExecuteResult, error) {
	id := e.targetID
	if id == "" {
		id = "v1:identity:user:target"
	}
	node := func(nodeID string, fields map[string]*structpb.Value) (*memqlengine.ExecuteResult, error) {
		return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{Nodes: []*memqlv1.MemoryNode{{
			Id: nodeID, Payload: &structpb.Struct{Fields: fields},
		}}}}, nil
	}
	switch {
	case strings.Contains(q, "userByIdSystem("), strings.Contains(q, "userByIdIncludingInactive("):
		return node(id, map[string]*structpb.Value{
			"primaryEmail": structpb.NewStringValue("target@example.test"),
			"role":         structpb.NewStringValue(e.targetRole),
			"active":       structpb.NewBoolValue(true),
			"signInPolicy": structpb.NewStringValue("passkey_only"),
		})
	case strings.Contains(q, "patIdentityByIdSystem("):
		return node("v1:identity:identity:pat", map[string]*structpb.Value{
			"userId": structpb.NewStringValue(id),
			"label":  structpb.NewStringValue("ci"),
			"active": structpb.NewBoolValue(true),
		})
	case strings.Contains(q, "badgeById("):
		return node("v1:identity:identity:badge", map[string]*structpb.Value{
			"userId": structpb.NewStringValue(id),
			"label":  structpb.NewStringValue("floor"),
			"active": structpb.NewBoolValue(true),
		})
	case strings.Contains(q, "authSessionByIdSystem("):
		return node("v1:identity:authSession:theirs", map[string]*structpb.Value{"userId": structpb.NewStringValue(id)})
	}
	if strings.HasPrefix(strings.TrimSpace(q), "mutation ") {
		e.writes = append(e.writes, q)
	}
	return &memqlengine.ExecuteResult{}, nil
}

// personTargetedOperations is every owner/admin write that names a person (or
// a credential belonging to one). RevokeNodeToken, UpdateClusterSettings and
// the OAuth client origins name no person, so the rank tree has nothing to say
// about them.
var personTargetedOperations = []gatedOp{
	{"set_user_display_name", func(s *Service, ctx context.Context) Result {
		return s.SetUserDisplayName(ctx, "v1:identity:user:target", "Target")
	}},
	{"update_user_profile", func(s *Service, ctx context.Context) Result {
		return s.UpdateUserProfile(ctx, UserProfile{UserId: "v1:identity:user:target", DisplayName: "Target"})
	}},
	{"suspend_user", func(s *Service, ctx context.Context) Result {
		return s.SetUserSuspended(ctx, "v1:identity:user:target", true, "policy")
	}},
	{"reinstate_user", func(s *Service, ctx context.Context) Result {
		return s.SetUserSuspended(ctx, "v1:identity:user:target", false, "")
	}},
	{"reset_sign_in_policy", func(s *Service, ctx context.Context) Result {
		return s.ResetSignInPolicy(ctx, "v1:identity:user:target")
	}},
	{"set_user_shared_mailbox", func(s *Service, ctx context.Context) Result {
		return s.SetUserSharedMailbox(ctx, "v1:identity:user:target", true)
	}},
	{"revoke_pat", func(s *Service, ctx context.Context) Result {
		return s.RevokePersonalAccessToken(ctx, "v1:identity:identity:pat")
	}},
	{"revoke_user_session", func(s *Service, ctx context.Context) Result {
		return s.RevokeUserSession(ctx, "v1:identity:authSession:theirs")
	}},
	{"cancel_user_deletion", func(s *Service, ctx context.Context) Result {
		return s.CancelUserDeletion(ctx, "v1:identity:user:target")
	}},
	{"rotate_recovery_key", func(s *Service, ctx context.Context) Result {
		return s.RotateRecoveryKey(ctx, "v1:identity:user:target")
	}},
}

func rankGuardService(t *testing.T, targetRole, targetID string) (*Service, *rankGuardEngine, *capturingAudit) {
	t.Helper()
	eng := &rankGuardEngine{targetRole: targetRole, targetID: targetID}
	audit := &capturingAudit{}
	svc, err := New(&Service{Engine: eng, Audit: audit})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc, eng, audit
}

func TestAWriteNamingAPersonRefusesATargetTheCallerDoesNotOutrank(t *testing.T) {
	for _, tc := range []struct {
		caller     auth.Role
		targetRole string
	}{
		// THE HOLE: nothing compared the two people, so an admin reached the owner.
		{auth.RoleAdmin, "owner"},
		{auth.RoleDeveloper, "owner"},
		// Peers do not outrank each other.
		{auth.RoleAdmin, "admin"},
		{auth.RoleDeveloper, "developer"},
		// Nor does a lower rung reach a higher one.
		{auth.RoleAdmin, "developer"},
	} {
		for _, op := range personTargetedOperations {
			t.Run(string(tc.caller)+" on "+tc.targetRole+"/"+op.name, func(t *testing.T) {
				svc, eng, audit := rankGuardService(t, tc.targetRole, "")

				res := op.call(svc, ctxAs(tc.caller))

				if res.Code != CodePermissionDenied {
					t.Fatalf("%s was NOT refused %s on a %s (code=%d ok=%v)",
						tc.caller, op.name, tc.targetRole, res.Code, res.OK)
				}
				if res.RecoveryKey != "" {
					t.Error("a refused call still handed back a recovery key")
				}
				if len(eng.writes) != 0 {
					t.Errorf("a refused call still wrote: %v", eng.writes)
				}
				if len(audit.events) == 0 ||
					audit.events[len(audit.events)-1].FailureReason != "target_outranks_caller" {
					t.Errorf("want a target_outranks_caller audit event, got %+v", audit.events)
				}
			})
		}
	}
}

// Positive control: the guard refuses nobody the tree admits. A developer is on
// this table because the developer role holds the principal verbs.
func TestAWriteNamingAPersonAdmitsATargetBelowTheCaller(t *testing.T) {
	for _, tc := range []struct {
		caller     auth.Role
		targetRole string
	}{
		{auth.RoleOwner, "owner"}, // an owner reaches everyone, another owner included
		{auth.RoleOwner, "developer"},
		{auth.RoleDeveloper, "admin"},
		{auth.RoleDeveloper, "writer"},
		{auth.RoleAdmin, "writer"},
		{auth.RoleAdmin, "reader"},
	} {
		for _, op := range personTargetedOperations {
			t.Run(string(tc.caller)+" on "+tc.targetRole+"/"+op.name, func(t *testing.T) {
				svc, _, audit := rankGuardService(t, tc.targetRole, "")

				res := op.call(svc, ctxAs(tc.caller))

				if res.Code == CodePermissionDenied {
					t.Fatalf("%s was refused %s on a %s: %s", tc.caller, op.name, tc.targetRole, res.ErrorMessage)
				}
				for _, ev := range audit.events {
					if ev.FailureReason == "target_outranks_caller" {
						t.Fatalf("%s on a %s was audited as outranked", tc.caller, tc.targetRole)
					}
				}
			})
		}
	}
}

// Acting on YOUR OWN account is not a question of rank: nobody outranks
// themselves, and an admin renaming themselves is the ordinary case.
func TestAWriteNamingAPersonAdmitsTheCallerThemselves(t *testing.T) {
	svc, _, _ := rankGuardService(t, "admin", "v1:identity:user:caller")

	res := svc.SetUserDisplayName(ctxAs(auth.RoleAdmin), "v1:identity:user:caller", "Me")

	if res.Code == CodePermissionDenied {
		t.Fatalf("an admin was refused a write to their own account: %s", res.ErrorMessage)
	}
}

// A person's row can name a role this node does not know: one that was made a
// moment ago, or one that nobody made. No rank says that anybody is above them,
// so every one of these is an owner's to do, a change of their role and a link
// to sign in as them among them. A person whose row names no role is at the foot
// of the tree, as ever.
func TestAWriteNamingAPersonWhoseRoleIsNotKnownIsAnOwnersToMake(t *testing.T) {
	operations := append(slices.Clone(personTargetedOperations),
		gatedOp{"set_user_role", func(s *Service, ctx context.Context) Result {
			return s.SetUserRole(ctx, "v1:identity:user:target", "writer")
		}},
		gatedOp{"issue_enrolment_link", func(s *Service, ctx context.Context) Result {
			return s.IssueEnrolmentLink(ctx, EnrolmentLink{UserId: "v1:identity:user:target"})
		}},
	)
	for _, tc := range []struct {
		caller     auth.Role
		targetRole string
		refused    bool
	}{
		{auth.RoleAdmin, "support-lead", true},
		{auth.RoleDeveloper, "support-lead", true},
		{auth.RoleOwner, "support-lead", false},
		{auth.RoleAdmin, "", false},
	} {
		for _, op := range operations {
			t.Run(string(tc.caller)+" on "+strconv.Quote(tc.targetRole)+"/"+op.name, func(t *testing.T) {
				svc, eng, audit := rankGuardService(t, tc.targetRole, "")
				svc.IdentityBaseURL = func(context.Context) string { return "https://identity.example.test" }

				res := op.call(svc, ctxAs(tc.caller))

				var outranked bool
				for _, ev := range audit.events {
					outranked = outranked || ev.FailureReason == "target_outranks_caller"
				}
				if !tc.refused {
					if res.Code == CodePermissionDenied || outranked {
						t.Fatalf("refused: %s", res.ErrorMessage)
					}
					return
				}
				if res.Code != CodePermissionDenied || !outranked {
					t.Fatalf("code %d, ok %v, audited %+v: want it refused as an act on somebody the caller does not outrank",
						res.Code, res.OK, audit.events)
				}
				if len(eng.writes) != 0 {
					t.Errorf("a refused call still wrote: %v", eng.writes)
				}
				if res.RecoveryKey != "" || res.EnrolmentURL != "" {
					t.Error("a refused call still handed something back to sign in with")
				}
			})
		}
	}
}
