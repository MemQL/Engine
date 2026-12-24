package adminops

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/badge"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// A BADGE SIGNS IN AS THE PERSON IT NAMES, so who may register one for whom,
// and who may end whose, is decided here: a person their own, and somebody
// else's an owner or admin who may act on that person.

const (
	badgeNumber = "04:A2:24:B2:C3:61:80"
	badgeCaller = "v1:identity:user:caller"
	badgeTarget = "v1:identity:user:target"
)

// badgeEngine answers the person read with somebody of a chosen role, and the
// badge reads as the case says. It records the writes and who they ran as.
type badgeEngine struct {
	clientAnswers
	targetRole string // "" = nobody has the id
	badgeOf    string // whose badge has the id that is ended; "" = no badge has it
	taken      bool   // a badge with that number is registered already
	readErr    error

	writes []string
	roles  []string
	origin []auth.CallOrigin
}

func (e *badgeEngine) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	row := func(id string, fields map[string]*structpb.Value) (*memqlengine.ExecuteResult, error) {
		return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{Nodes: []*memqlv1.MemoryNode{{
			Id: id, Payload: &structpb.Struct{Fields: fields},
		}}}}, nil
	}
	badgeRow := func(owner string) (*memqlengine.ExecuteResult, error) {
		return row("v1:identity:identity:floor", map[string]*structpb.Value{
			"userId": structpb.NewStringValue(owner),
			"label":  structpb.NewStringValue("floor badge 3"),
			"active": structpb.NewBoolValue(true),
		})
	}
	switch {
	case strings.HasPrefix(q, "mutation "):
		caller, _ := auth.UserIdentityFromContext(ctx)
		e.writes = append(e.writes, q)
		e.roles = append(e.roles, caller.Role)
		e.origin = append(e.origin, auth.OriginFromContext(ctx))
	case e.readErr != nil:
		return nil, e.readErr
	case (strings.HasPrefix(q, "query userByIdSystem(") || strings.HasPrefix(q, "query userByIdIncludingInactive(")) && e.targetRole != "":
		return row(badgeTarget, map[string]*structpb.Value{
			"primaryEmail": structpb.NewStringValue("target@example.test"),
			"role":         structpb.NewStringValue(e.targetRole),
			"active":       structpb.NewBoolValue(true),
		})
	case strings.HasPrefix(q, "query badgeByKeyHash(") && e.taken:
		return badgeRow(badgeTarget)
	case strings.HasPrefix(q, "query badgeById(") && e.badgeOf != "":
		return badgeRow(e.badgeOf)
	}
	return &memqlengine.ExecuteResult{}, nil
}

func badgeService(t *testing.T, eng *badgeEngine) (*Service, *capturingAudit) {
	t.Helper()
	audit := &capturingAudit{}
	svc, err := New(&Service{Engine: eng, Audit: audit})
	require.NoError(t, err)
	return svc, audit
}

// badgeOperations is the two, aimed at the target's badge.
var badgeOperations = []gatedOp{
	{"badge_registered", func(s *Service, ctx context.Context) Result {
		_, res := s.RegisterBadge(ctx, BadgeRegistration{BadgeId: badgeNumber, Label: "floor badge 3", OwnerUserId: badgeTarget})
		return res
	}},
	{"badge_revoked", func(s *Service, ctx context.Context) Result {
		return s.EndBadge(ctx, "v1:identity:identity:floor")
	}},
}

func requireRefusal(t *testing.T, res Result, eng *badgeEngine, audit *capturingAudit, code int32, reason string) {
	t.Helper()
	require.False(t, res.OK)
	require.Equal(t, code, res.Code, res.ErrorMessage)
	require.Empty(t, eng.writes, "a refused call still wrote")
	require.Len(t, audit.events, 1)
	require.Equal(t, reason, audit.events[0].FailureReason)
	require.Equal(t, audit.events[0].CorrelationId, res.AuditEventId)
}

func TestAPersonRegistersAndEndsTheirOwnBadge(t *testing.T) {
	for _, role := range []auth.Role{auth.RoleOwner, auth.RoleDeveloper, auth.RoleAdmin, auth.RoleWriter, auth.RoleReader} {
		for _, owner := range []string{"", badgeCaller, "caller"} {
			t.Run(string(role)+" registers for "+owner, func(t *testing.T) {
				eng := &badgeEngine{}
				svc, audit := badgeService(t, eng)

				got, res := svc.RegisterBadge(ctxAs(role), BadgeRegistration{BadgeId: " " + badgeNumber + " ", Label: " floor badge 3 ", OwnerUserId: owner})

				require.True(t, res.OK, "code=%d %s", res.Code, res.ErrorMessage)
				require.Equal(t, badgeCaller, got.OwnerUserId)
				require.True(t, strings.HasPrefix(got.IdentityId, "v1:identity:identity:"), got.IdentityId)
				require.Len(t, eng.writes, 1)
				require.Contains(t, eng.writes[0], `userId:"`+badgeCaller+`"`)
				require.Contains(t, eng.writes[0], `label:"floor badge 3"`)
				require.Contains(t, eng.writes[0], `keyHash:"`+badge.HashBadgeId(badgeNumber)+`"`)
				require.Contains(t, eng.writes[0], `registeredBy:"`+badgeCaller+`"`)
				require.Len(t, audit.events, 1)
				require.Equal(t, "badge_registered", audit.events[0].Action)
				require.Equal(t, badgeCaller, audit.events[0].TargetId)
			})
		}
		t.Run(string(role)+" ends their own", func(t *testing.T) {
			eng := &badgeEngine{badgeOf: badgeCaller}
			svc, audit := badgeService(t, eng)

			res := svc.EndBadge(ctxAs(role), "floor")

			require.True(t, res.OK, "code=%d %s", res.Code, res.ErrorMessage)
			require.Equal(t, []string{`mutation revokeBadgeIdentity(identityId:"floor")`}, eng.writes)
			require.Len(t, audit.events, 1)
			require.Equal(t, "badge_revoked", audit.events[0].Action)
		})
	}
}

func TestABadgeOfSomebodyElseTakesAnOwnerOrAdminOverThem(t *testing.T) {
	for _, tc := range []struct {
		caller auth.Role
		target string
		reason string // "" = admitted
	}{
		{auth.RoleOwner, "owner", ""},
		{auth.RoleOwner, "admin", ""},
		{auth.RoleOwner, "reader", ""},
		{auth.RoleAdmin, "writer", ""},
		{auth.RoleAdmin, "reader", ""},
		{auth.RoleAdmin, "admin", "target_outranks_caller"},
		{auth.RoleAdmin, "developer", "target_outranks_caller"},
		{auth.RoleAdmin, "owner", "target_outranks_caller"},
		// A role that this node does not know says nothing of who is over them.
		{auth.RoleAdmin, "support-lead", "target_outranks_caller"},
		{auth.RoleOwner, "support-lead", ""},
		{auth.RoleDeveloper, "reader", "role_not_admin"},
		{auth.RoleWriter, "reader", "role_not_admin"},
		{auth.RoleReader, "reader", "role_not_admin"},
		{"", "reader", "role_not_admin"},
	} {
		for _, op := range badgeOperations {
			t.Run(string(tc.caller)+" on "+tc.target+"/"+op.name, func(t *testing.T) {
				eng := &badgeEngine{targetRole: tc.target, badgeOf: badgeTarget}
				svc, audit := badgeService(t, eng)

				res := op.call(svc, ctxAs(tc.caller))

				if tc.reason != "" {
					requireRefusal(t, res, eng, audit, CodePermissionDenied, tc.reason)
					return
				}
				require.True(t, res.OK, "code=%d %s", res.Code, res.ErrorMessage)
				require.Len(t, eng.writes, 1)
				require.Len(t, audit.events, 1)
				require.Equal(t, op.name, audit.events[0].Action)
				require.Equal(t, badgeTarget, audit.events[0].TargetId)
				require.Equal(t, badgeCaller, audit.events[0].ActorUserId)
			})
		}
	}
}

// A badge is a way in as its person, so for a client account's person it is
// that account's manager's to give, as an enrolment link is.
func TestABadgeForAClientsPersonNeedsTheirAccountsManager(t *testing.T) {
	register := badgeOperations[0].call

	eng := &badgeEngine{targetRole: "writer", clientAnswers: clientAnswers{personNotManaged: true}}
	svc, audit := badgeService(t, eng)
	requireRefusal(t, register(svc, ctxAs(auth.RoleOwner)), eng, audit, CodePermissionDenied, "client_account_not_managed")

	eng = &badgeEngine{targetRole: "writer", clientAnswers: clientAnswers{personErr: errors.New("database unavailable")}}
	svc, audit = badgeService(t, eng)
	requireRefusal(t, register(svc, ctxAs(auth.RoleOwner)), eng, audit, CodeFailedPrecondition, "client_account_unreadable")
}

func TestABadgeIsNotRegisteredOrEndedForNothing(t *testing.T) {
	registration := BadgeRegistration{BadgeId: badgeNumber, Label: "floor badge 3"}
	for name, tc := range map[string]struct {
		eng    *badgeEngine
		ctx    context.Context
		call   func(*Service, context.Context) Result
		code   int32
		reason string
	}{
		"nobody registers": {&badgeEngine{}, context.Background(), badgeOperations[0].call, CodeUnauthenticated, "no_authenticated_actor"},
		"nobody ends":      {&badgeEngine{badgeOf: badgeTarget}, context.Background(), badgeOperations[1].call, CodeUnauthenticated, "no_authenticated_actor"},
		"no number": {&badgeEngine{}, ctxAs(auth.RoleWriter), func(s *Service, ctx context.Context) Result {
			_, res := s.RegisterBadge(ctx, BadgeRegistration{BadgeId: "  ", Label: "floor badge 3"})
			return res
		}, CodeInvalidArgument, "missing_badge_id"},
		"no label": {&badgeEngine{}, ctxAs(auth.RoleWriter), func(s *Service, ctx context.Context) Result {
			_, res := s.RegisterBadge(ctx, BadgeRegistration{BadgeId: badgeNumber, Label: "  "})
			return res
		}, CodeInvalidArgument, "missing_label"},
		"for nobody": {&badgeEngine{}, ctxAs(auth.RoleOwner), badgeOperations[0].call, CodeNotFound, "user_not_found"},
		"a number that is registered": {&badgeEngine{taken: true}, ctxAs(auth.RoleWriter), func(s *Service, ctx context.Context) Result {
			_, res := s.RegisterBadge(ctx, registration)
			return res
		}, CodeAlreadyExists, "badge_already_registered"},
		"no id to end": {&badgeEngine{}, ctxAs(auth.RoleOwner), func(s *Service, ctx context.Context) Result {
			return s.EndBadge(ctx, " ")
		}, CodeInvalidArgument, "missing_identity_id"},
		// The id may be another credential's: only a badge is ended here, and a
		// caller who may end nobody else's is told no more than that.
		"no badge, asked by an owner":    {&badgeEngine{}, ctxAs(auth.RoleOwner), badgeOperations[1].call, CodeNotFound, "badge_not_found"},
		"no badge, asked by a writer":    {&badgeEngine{}, ctxAs(auth.RoleWriter), badgeOperations[1].call, CodePermissionDenied, "role_not_admin"},
		"a badge that could not be read": {&badgeEngine{readErr: errors.New("down")}, ctxAs(auth.RoleOwner), badgeOperations[1].call, CodeFailedPrecondition, "badge.Store.LookupById: down"},
		"numbers that could not be read": {&badgeEngine{readErr: errors.New("down")}, ctxAs(auth.RoleWriter), func(s *Service, ctx context.Context) Result {
			_, res := s.RegisterBadge(ctx, registration)
			return res
		}, CodeFailedPrecondition, "badge.Store.LookupByKeyHash: down"},
		"a person who is not there": {&badgeEngine{badgeOf: badgeTarget}, ctxAs(auth.RoleAdmin), badgeOperations[1].call, CodePermissionDenied, "target_rank_unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			svc, audit := badgeService(t, tc.eng)
			requireRefusal(t, tc.call(svc, tc.ctx), tc.eng, audit, tc.code, tc.reason)
		})
	}
}

// The write is the credential service's, which is who the engine takes a
// badge row from, and the trail says who asked for it. The number on the badge
// is in neither.
func TestABadgeIsWrittenByTheServerAndItsNumberByNobody(t *testing.T) {
	for _, op := range badgeOperations {
		t.Run(op.name, func(t *testing.T) {
			eng := &badgeEngine{targetRole: "writer", badgeOf: badgeTarget}
			svc, audit := badgeService(t, eng)

			res := op.call(svc, ctxAs(auth.RoleAdmin))

			require.True(t, res.OK, "code=%d %s", res.Code, res.ErrorMessage)
			require.Equal(t, []string{"system"}, eng.roles)
			require.True(t, eng.origin[0].IsInternal())
			require.NotContains(t, eng.writes[0], badgeNumber)
			require.Equal(t, badgeCaller, audit.events[0].ActorUserId)
			require.Equal(t, identity.AuditOutcomeSuccess, audit.events[0].Outcome)
			for _, value := range audit.events[0].Detail {
				require.NotContains(t, value, badgeNumber)
				require.NotContains(t, value, badge.HashBadgeId(badgeNumber))
			}
		})
	}
}
