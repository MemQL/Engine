package adminops

import (
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
)

// suspendedSince is when the person of these tests was suspended.
const suspendedSince = "2026-05-02T08:00:00Z"

// aSuspended is that person, with what a case changes.
func aSuspended(change map[string]any) map[string]any {
	person := map[string]any{"id": "v1:identity:user:them", "role": "developer", "displayName": "Them", "primaryEmail": "them@example.test",
		"active": false, "suspendedAt": suspendedSince, "suspendedReason": "left", "signInPolicy": "passkey_only"}
	maps.Copy(person, change)
	return person
}

// LIFTING A SUSPENSION LETS THE PERSON IN AGAIN AS WHO THEY WERE: the same row, active,
// without the stamp and its reason, with the role and the sign-in policy they had. Whoever
// else has the address and may not come in themselves is no obstacle.
func TestLiftingASuspensionLetsThePersonInAgainAsWhoTheyWere(t *testing.T) {
	for name, others := range map[string][]map[string]any{
		"nobody else has the address": nil,
		"others whose address only contains it": {
			{"id": "v1:identity:user:another", "primaryEmail": "not-them@example.test", "active": true},
			{"id": "v1:identity:user:further", "primaryEmail": "them@example.test.example", "active": true},
		},
		"somebody else with the address who is suspended": {
			{"id": "v1:identity:user:another", "primaryEmail": "them@example.test", "active": false, "suspendedAt": suspendedSince},
		},
	} {
		t.Run(name, func(t *testing.T) {
			engine, audit := &personEngine{person: aSuspended(nil), others: others}, &capturingAudit{}
			service, err := New(&Service{Engine: engine, Audit: audit})
			require.NoError(t, err)

			result := service.SetUserSuspended(ctxAs(auth.RoleOwner), " them ", false, "")
			require.True(t, result.OK, result.ErrorMessage)
			require.Len(t, engine.writes, 1)
			written := engine.writes[0]
			require.True(t, strings.HasPrefix(written, `mutation updateUser(userId: "v1:identity:user:them", payload: `), written)
			for _, holds := range []string{`"active":true`, `"suspendedAt":""`, `"suspendedReason":""`, `"role":"developer"`, `"signInPolicy":"passkey_only"`, `"primaryEmail":"them@example.test"`} {
				require.Contains(t, written, holds)
			}
			require.Equal(t, []auth.CallOrigin{auth.OriginInternal}, engine.origins)
			require.Len(t, audit.events, 1)
			event := audit.events[0]
			require.Equal(t, []any{"user_unsuspended", identity.AuditOutcomeSuccess, "v1:identity:user:them", "them@example.test"},
				[]any{event.Action, event.Outcome, event.TargetId, event.TargetEmail})
			require.Equal(t, "Suspension lifted. What this person had works again: sessions that have not run out, passkeys, badges, personal access tokens, groups and permissions.",
				result.Message)
		})
	}
}

// NOBODY LIFTS THEIR OWN SUSPENSION, WHATEVER THEIR ROLE. The rank rule lets everybody
// manage themselves, and a suspension is what somebody else decided about them. Either form
// of an id is the same person's.
func TestNobodyLiftsTheirOwnSuspension(t *testing.T) {
	for _, role := range []auth.Role{auth.RoleOwner, auth.RoleDeveloper, auth.RoleAdmin} {
		for _, self := range []string{"them", "v1:identity:user:them"} {
			t.Run(string(role)+" "+self, func(t *testing.T) {
				engine, audit := &personEngine{person: aSuspended(map[string]any{"role": string(role)})}, &capturingAudit{}
				service, err := New(&Service{Engine: engine, Audit: audit})
				require.NoError(t, err)
				ctx := auth.ContextWithAccess(t.Context(), &auth.AccessContext{UserId: self, Role: role, PrimaryEmail: "them@example.test"})

				result := service.SetUserSuspended(ctx, "them", false, "")
				require.False(t, result.OK)
				require.Equal(t, []any{int32(CodePermissionDenied), "own_suspension"}, []any{result.Code, result.Reason}, result.ErrorMessage)
				require.Contains(t, result.ErrorMessage, "nobody lifts their own suspension")
				require.Empty(t, engine.writes)
				require.Len(t, audit.events, 1)
				event := audit.events[0]
				require.Equal(t, []any{"user_unsuspended", identity.AuditOutcomeBlocked, "own_suspension", "v1:identity:user:them", self},
					[]any{event.Action, event.Outcome, event.FailureReason, event.TargetId, event.ActorUserId})
			})
		}
	}
}

// A DELETION THAT IS PENDING IS CALLED OFF FIRST. The sweep passes over somebody who is
// suspended, so it would delete the account as soon as they are back.
func TestASuspensionStaysWhileADeletionIsPending(t *testing.T) {
	engine, audit := &personEngine{person: aSuspended(map[string]any{"deletionScheduledAt": askedFor})}, &capturingAudit{}
	service, err := New(&Service{Engine: engine, Audit: audit})
	require.NoError(t, err)

	result := service.SetUserSuspended(ctxAs(auth.RoleOwner), "them", false, "")
	require.False(t, result.OK)
	require.Equal(t, []any{int32(CodeFailedPrecondition), "deletion_pending"}, []any{result.Code, result.Reason}, result.ErrorMessage)
	require.Contains(t, result.ErrorMessage, "call it off first")
	require.Empty(t, engine.writes)
	require.Len(t, audit.events, 1)
	require.Equal(t, []any{"user_unsuspended", identity.AuditOutcomeFailure, "deletion_pending", askedFor},
		[]any{audit.events[0].Action, audit.events[0].Outcome, audit.events[0].FailureReason, audit.events[0].Detail["deletionScheduledAt"]})

	result = service.CancelUserDeletion(ctxAs(auth.RoleOwner), "them")
	require.True(t, result.OK, result.ErrorMessage)
	engine.person["deletionScheduledAt"] = "" // as the mutation leaves it
	result = service.SetUserSuspended(ctxAs(auth.RoleOwner), "them", false, "")
	require.True(t, result.OK, result.ErrorMessage)
}

// Where there is no suspension to lift, or lifting it would put two active people behind one
// address, nothing is written, and the caller is told why in the word the event records.
func TestLiftingASuspensionWritesNothingWhereThereIsNoneToLift(t *testing.T) {
	theirs := func(address string) []map[string]any {
		return []map[string]any{{"id": "v1:identity:user:another", "primaryEmail": address, "active": true}}
	}
	for _, tc := range []struct {
		name   string
		engine personEngine
		as     auth.Role
		code   int32
		reason string
	}{
		{"nobody there", personEngine{}, auth.RoleOwner, CodeNotFound, "user_not_found"},
		{"a person who is not suspended", personEngine{person: aSuspended(map[string]any{"active": true, "suspendedAt": ""})}, auth.RoleOwner, CodeFailedPrecondition, "not_suspended"},
		{"a person who is inactive and was never suspended", personEngine{person: aSuspended(map[string]any{"suspendedAt": ""})}, auth.RoleOwner, CodeFailedPrecondition, "not_suspended"},
		{"a person who is deleted", personEngine{person: aSuspended(map[string]any{"primaryEmail": "", "displayName": ""})}, auth.RoleOwner, CodeFailedPrecondition, "not_suspended"},
		{"somebody active has the address", personEngine{person: aSuspended(nil), others: theirs("them@example.test")}, auth.RoleOwner, CodeFailedPrecondition, "address_in_use"},
		{"somebody active has the address in capitals", personEngine{person: aSuspended(nil), others: theirs("Them@Example.Test")}, auth.RoleOwner, CodeFailedPrecondition, "address_in_use"},
		{"who has the address cannot be read", personEngine{person: aSuspended(nil), othersErr: errTestEngine}, auth.RoleOwner, CodeInternal, errTestEngine.Error()},
		{"the person changes while it is decided", personEngine{person: aSuspended(nil), changed: true}, auth.RoleOwner, CodeFailedPrecondition, "user_version_changed"},
		{"a person who outranks the caller", personEngine{person: aSuspended(nil)}, auth.RoleAdmin, CodePermissionDenied, "target_outranks_caller"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit := &capturingAudit{}
			service, err := New(&Service{Engine: &tc.engine, Audit: audit})
			require.NoError(t, err)
			result := service.SetUserSuspended(ctxAs(tc.as), "them", false, "")
			require.False(t, result.OK)
			require.Equal(t, tc.code, result.Code, result.ErrorMessage)
			require.Empty(t, tc.engine.writes)
			require.Len(t, audit.events, 1)
			require.Equal(t, "user_unsuspended", audit.events[0].Action)
			require.Contains(t, audit.events[0].FailureReason, tc.reason)
			if tc.code == CodeFailedPrecondition {
				require.Equal(t, tc.reason, result.Reason)
			}
		})
	}
}

// Suspending finds active people only, and it writes over the row it read as well.
func TestSuspendingFindsActivePeopleOnly(t *testing.T) {
	active := aSuspended(map[string]any{"active": true, "suspendedAt": "", "suspendedReason": ""})
	engine := &personEngine{person: active}
	service, err := New(&Service{Engine: engine, Audit: &capturingAudit{}})
	require.NoError(t, err)
	result := service.SetUserSuspended(ctxAs(auth.RoleOwner), "them", true, "left")
	require.True(t, result.OK, result.ErrorMessage)
	require.Len(t, engine.writes, 1)
	require.Contains(t, engine.writes[0], `"active":false`)
	require.Contains(t, engine.writes[0], `"suspendedReason":"left"`)

	for name, tc := range map[string]struct {
		engine personEngine
		code   int32
		reason string
	}{
		"somebody who is suspended":              {personEngine{person: aSuspended(nil)}, CodeNotFound, "user_not_found"},
		"somebody who changes while it is asked": {personEngine{person: active, changed: true}, CodeFailedPrecondition, "user_version_changed"},
	} {
		t.Run(name, func(t *testing.T) {
			audit := &capturingAudit{}
			service, err := New(&Service{Engine: &tc.engine, Audit: audit})
			require.NoError(t, err)
			result := service.SetUserSuspended(ctxAs(auth.RoleOwner), "them", true, "left")
			require.False(t, result.OK)
			require.Equal(t, tc.code, result.Code, result.ErrorMessage)
			require.Empty(t, tc.engine.writes)
			require.Len(t, audit.events, 1)
			require.Equal(t, tc.reason, audit.events[0].FailureReason)
		})
	}
}
