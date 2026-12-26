package adminops

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
)

// THE ORGANIZATION OWNER'S ACCOUNT IS THE INSTANCE OWNER'S TO ACT ON. Once two
// people hold the two owner roles, what the Organization Owner's row says of the
// instance is a role like anybody's, a Viewer's here, and neither the rank tree nor
// the client accounts keep a Developer or an Admin from them. The engine says who the
// Organization Owner is (component/memql, IsSeparateOrganizationOwner); these tests
// hold its answer fixed. The same with an engine and a database is
// component/grpc/organization_owner_sign_in_db_test.go.

// waysIn is credentialOperations and the badge, which only an owner and an admin
// register for somebody else.
var waysIn = append(slices.Clone(credentialOperations), struct {
	name   string
	action string
	call   func(*Service, context.Context) Result
}{badgeForThem, "badge_registered", func(s *Service, ctx context.Context) Result {
	_, res := s.RegisterBadge(ctx, BadgeRegistration{BadgeId: badgeNumber, Label: "floor badge 3", OwnerUserId: badgeTarget})
	return res
}})

const (
	badgeForThem = "register_badge"
	theirBadge   = "end_badge"
)

// actsOnThem is waysIn and every other act of the people page on somebody's account.
var actsOnThem = append(slices.Clone(waysIn), []struct {
	name   string
	action string
	call   func(*Service, context.Context) Result
}{
	{"set_user_role", "user_role_changed", func(s *Service, ctx context.Context) Result {
		return s.SetUserRole(ctx, "v1:identity:user:target", "reader")
	}},
	{"set_user_display_name", "user_display_name_changed", func(s *Service, ctx context.Context) Result {
		return s.SetUserDisplayName(ctx, "v1:identity:user:target", "Target")
	}},
	{"update_user_profile", "user_profile_edited", func(s *Service, ctx context.Context) Result {
		return s.UpdateUserProfile(ctx, UserProfile{UserId: "v1:identity:user:target", DisplayName: "Target"})
	}},
	{"set_user_shared_mailbox", "shared_mailbox_changed", func(s *Service, ctx context.Context) Result {
		return s.SetUserSharedMailbox(ctx, "v1:identity:user:target", true)
	}},
	{"suspend_user", "user_suspended", func(s *Service, ctx context.Context) Result {
		return s.SetUserSuspended(ctx, "v1:identity:user:target", true, "policy")
	}},
	{"reinstate_user", "user_unsuspended", func(s *Service, ctx context.Context) Result {
		return s.SetUserSuspended(ctx, "v1:identity:user:target", false, "")
	}},
	{"cancel_user_deletion", "user_deletion_cancelled_admin", func(s *Service, ctx context.Context) Result {
		return s.CancelUserDeletion(ctx, "v1:identity:user:target")
	}},
	{"revoke_user_session", "session_revoked_admin", func(s *Service, ctx context.Context) Result {
		return s.RevokeUserSession(ctx, "v1:identity:authSession:theirs")
	}},
	{"revoke_pat", "pat_revoked_admin", func(s *Service, ctx context.Context) Result {
		return s.RevokePersonalAccessToken(ctx, "v1:identity:identity:pat")
	}},
	{theirBadge, "badge_revoked", func(s *Service, ctx context.Context) Result {
		return s.EndBadge(ctx, "v1:identity:identity:badge")
	}},
}...)

// managersOfPeople is who asks for each act and is no Instance Owner.
func managersOfPeople(act string) []auth.Role {
	if act == badgeForThem || act == theirBadge {
		return []auth.Role{auth.RoleAdmin}
	}
	return []auth.Role{auth.RoleDeveloper, auth.RoleAdmin}
}

func TestAnActOnTheOrganizationsOwnerIsRefusedToWhoeverIsNotTheInstanceOwner(t *testing.T) {
	for _, way := range actsOnThem {
		for _, caller := range managersOfPeople(way.name) {
			t.Run(string(caller)+"/"+way.name, func(t *testing.T) {
				svc, eng, audit := clientGuardService(t, clientAnswers{ownsOrganization: true})

				res := way.call(svc, ctxAs(caller))

				require.Equal(t, int32(CodePermissionDenied), res.Code, res.ErrorMessage)
				require.Equal(t, "organization_owner", res.Reason)
				require.Equal(t, "identity admin: that person owns the instance's organization, and only the Instance Owner can do this for them", res.ErrorMessage)
				requireNothingIssued(t, res, eng.writes, audit, way.action, "organization_owner", identity.AuditOutcomeBlocked)
				require.Equal(t, []string{"v1:identity:user:target"}, eng.askedOwner, "the engine was asked about the person the call names")
			})
		}
	}
}

// Somebody who does not own the organization is anybody's whom the rank tree allows.
func TestAnActOnSomebodyElseIsTheRankTreesToAllow(t *testing.T) {
	for _, way := range actsOnThem {
		for _, caller := range managersOfPeople(way.name) {
			t.Run(string(caller)+"/"+way.name, func(t *testing.T) {
				svc, eng, _ := clientGuardService(t, clientAnswers{})

				res := way.call(svc, ctxAs(caller))

				require.NotEqual(t, int32(CodePermissionDenied), res.Code, res.ErrorMessage)
				require.Equal(t, []string{"v1:identity:user:target"}, eng.askedOwner)
			})
		}
	}
}

// Who the owner is could not be read, or the engine cannot say: that is no "somebody
// else", so nothing is done.
func TestAnUnreadableOrganizationOwnerIsActedOnByNobody(t *testing.T) {
	for _, way := range actsOnThem {
		for _, caller := range managersOfPeople(way.name) {
			for name, engine := range map[string]func(*Service, *rankGuardEngine){
				"the read failed":       func(_ *Service, eng *rankGuardEngine) { eng.ownerErr = errors.New("database unavailable") },
				"the engine cannot say": func(svc *Service, eng *rankGuardEngine) { svc.Engine = clientAnswersAlone{noClientAnswers{eng}, eng} },
			} {
				t.Run(string(caller)+"/"+way.name+"/"+name, func(t *testing.T) {
					svc, eng, audit := clientGuardService(t, clientAnswers{})
					engine(svc, eng)

					res := way.call(svc, ctxAs(caller))

					require.Equal(t, int32(CodeUnavailable), res.Code, res.ErrorMessage)
					require.Equal(t, "identity admin: who owns the instance's organization could not be read just now, so nothing was changed; try again", res.ErrorMessage)
					requireNothingIssued(t, res, eng.writes, audit, way.action, "organization_owner_unreadable", identity.AuditOutcomeFailure)
				})
			}
		}
	}
}

// clientAnswersAlone is an engine that can say whose client a person is, and not who
// owns the organization.
type clientAnswersAlone struct {
	noClientAnswers
	clientPersonAuthority
}

// The Instance Owner acts on whoever it is, and the Organization Owner on their own
// account, by either form of their id. Neither waits for a read that could fail.
func TestTheInstanceOwnerAndThePersonThemselvesAreNotAskedWhoOwnsTheOrganization(t *testing.T) {
	themselves := func(id string) context.Context {
		return auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: id, PrimaryEmail: "target@example.test", Role: auth.RoleAdmin})
	}
	for name, ctx := range map[string]context.Context{
		"the Instance Owner":                 ctxAs(auth.RoleOwner),
		"the person themselves":              themselves("v1:identity:user:target"),
		"the person themselves, by the bare": themselves("target"),
	} {
		for n, way := range actsOnThem {
			t.Run(name+"/"+way.name, func(t *testing.T) {
				svc, eng, _ := clientGuardService(t, clientAnswers{ownsOrganization: true, ownerErr: errors.New("database unavailable")})

				res := way.call(svc, ctx)

				// Whoever they are, there is no suspension to lift here, for one.
				require.True(t, res.OK || n >= len(waysIn), "code=%d %s", res.Code, res.ErrorMessage)
				require.NotContains(t, res.Reason, "organization_owner")
				require.Empty(t, eng.askedOwner)
			})
		}
	}
}
