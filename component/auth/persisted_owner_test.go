package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestDurableOwnerResolvesCurrentRoleAndRetainsIntakeCeiling(t *testing.T) {
	owner := "v1:identity:user:alice"
	parent := ContextWithInternalOrigin(ContextWithAccess(context.Background(), &AccessContext{UserId: "system:maintenance", Role: RoleOwner, Synthetic: true}))
	for _, test := range []struct{ current, ceiling, want Role }{{RoleOwner, RoleOwner, RoleOwner}, {RoleOwner, RoleReader, RoleReader}, {RoleReader, RoleOwner, RoleReader}, {RoleWriter, RoleWriter, RoleWriter}} {
		resolver := NewIdentityResolver(QueryRunnerFunc(func(ctx context.Context, q string) (any, error) {
			if OriginFromContext(ctx) != OriginInternal {
				t.Fatal("identity lookup lost internal origin")
			}
			return map[string]any{"role": string(test.current)}, nil
		}), nil)
		grant := map[string]any{"roleCeiling": string(test.ceiling), "credentialClass": ForwardedClassUser}
		ctx, err := ContextWithPersistedOwner(parent, owner, grant, resolver)
		if err != nil {
			t.Fatal(err)
		}
		assertion, ok := ForwardedAuthorityFromContext(ctx)
		if !ok {
			t.Fatal("no assertion")
		}
		received, err := VerifyForwardedAuthority(assertion, time.Now())
		if err != nil || received.Role != test.want || received.UserId != owner || received.Synthetic || received.Unranked || OriginFromContext(ctx) != OriginClient {
			t.Fatalf("bad receive: %+v %v", received, err)
		}
	}
}
func TestDurableOwnerRefusesExpiredBadgeAndForgedCeiling(t *testing.T) {
	for _, grant := range []map[string]any{
		{"roleCeiling": "owner", "credentialClass": "invented"},
		{"roleCeiling": "root", "credentialClass": ForwardedClassUser},
		{"roleCeiling": "reader", "credentialClass": ForwardedClassBadge, "expiresAt": time.Now().Add(-time.Second).Format(time.RFC3339Nano)},
	} {
		if _, err := ContextWithPersistedOwner(context.Background(), "v1:identity:user:alice", grant, nil); err == nil {
			t.Fatalf("accepted %+v", grant)
		}
	}
}

// A badge's recorded ceiling is one that stands below the owner, or the work is not carried
// on, and nobody's role is read for it. A grant that has run out says that it has, also when
// its ceiling is the owner's. One whose ceiling this node does not know is invalid, whether it
// has run out or not. A person's own session may have the owner's role for its ceiling.
func TestDurableOwnerTakesNoOwnersCeilingForABadge(t *testing.T) {
	const owner = "v1:identity:user:alice"
	reads := 0
	resolver := NewIdentityResolver(QueryRunnerFunc(func(context.Context, string) (any, error) {
		reads++
		return map[string]any{"role": string(RoleOwner)}, nil
	}), nil)
	restored := func(class string, ceiling Role, expires time.Time) (*AccessContext, error) {
		reads = 0
		ctx, err := ContextWithPersistedOwner(context.Background(), owner, map[string]any{
			"roleCeiling": string(ceiling), "credentialClass": class, "expiresAt": expires.UTC().Format(time.RFC3339Nano)}, resolver)
		ac, _ := AccessFromContext(ctx)
		return ac, err
	}
	soon := time.Now().Add(time.Minute)
	eachOwnersCeiling(t, func(t *testing.T, ceiling Role) {
		if ac, err := restored(ForwardedClassBadge, ceiling, soon); err == nil || err.Error() != "auth: invalid persisted work authority" || ac != nil || reads != 0 {
			t.Errorf("a badge with the ceiling %q: %+v, %v, after %d reads", ceiling, ac, err, reads)
		}
		if _, err := restored(ForwardedClassBadge, ceiling, time.Now().Add(-time.Second)); !errors.Is(err, ErrPersistedWorkAuthorityExpired) {
			t.Errorf("a badge with the ceiling %q that has run out: %v", ceiling, err)
		}
	})
	for _, expires := range []time.Time{soon, time.Now().Add(-time.Second)} {
		if ac, err := restored(ForwardedClassBadge, unreadRole, expires); err == nil || err.Error() != "auth: invalid persisted work authority" || ac != nil || reads != 0 {
			t.Errorf("a badge with the ceiling %q, until %s: %+v, %v, after %d reads", unreadRole, expires, ac, err, reads)
		}
	}
	if ac, err := restored(ForwardedClassBadge, RoleDeveloper, soon); err != nil || ac == nil || ac.Role != RoleDeveloper {
		t.Errorf("an owner's badge with the ceiling developer: %+v, %v", ac, err)
	}
	if ac, err := restored(ForwardedClassUser, RoleOwner, soon); err != nil || ac == nil || ac.Role != RoleOwner {
		t.Errorf("an owner's own session: %+v, %v", ac, err)
	}
}

func TestCaptureDurableAuthorityKeepsBadgeCeilingAndExpiry(t *testing.T) {
	access := &AccessContext{UserId: "v1:identity:user:alice", Role: RoleReader}
	expires := time.Now().Add(time.Minute)
	assertion, _ := ForwardedAuthorityForUser(access, ForwardedClassBadge, RoleReader, expires, time.Now())
	verified, _ := VerifyForwardedAuthority(assertion, time.Now())
	ctx := BindForwardedContext(context.Background(), assertion.Principal().Claims, verified, assertion)
	grant, err := CaptureExecutionAuthority(ctx)
	if err != nil || grant["roleCeiling"] != "reader" || grant["credentialClass"] != ForwardedClassBadge || grant["expiresAt"] != expires.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("grant=%+v err=%v", grant, err)
	}
}

// TestAStandInRoleSaysSo: the two actors whose Role is a stand-in for the
// person -- borrowed authority, and work restored without a captured grant --
// mark it, and a grant-backed restoration does not (memql#5438). A gate that
// asks how senior the person is reads the mark to judge the person rather than
// "writer".
func TestAStandInRoleSaysSo(t *testing.T) {
	owner := "v1:identity:user:alice"
	borrowed, _ := AccessFromContext(ContextWithUserActor(context.Background(), owner))
	if borrowed == nil || !borrowed.RoleStandIn || borrowed.Role != RoleWriter {
		t.Fatalf("borrowed authority = %+v; want a writer stand-in", borrowed)
	}

	ungranted, err := ContextWithPersistedOwner(context.Background(), owner, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ac, _ := AccessFromContext(ungranted); ac == nil || !ac.RoleStandIn || ac.Role != RoleWriter {
		t.Fatalf("work with no captured grant = %+v; want a writer stand-in", ac)
	}

	resolver := NewIdentityResolver(QueryRunnerFunc(func(context.Context, string) (any, error) {
		return map[string]any{"role": string(RoleAdmin)}, nil
	}), nil)
	granted, err := ContextWithPersistedOwner(context.Background(), owner,
		map[string]any{"roleCeiling": string(RoleAdmin), "credentialClass": ForwardedClassUser}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if ac, _ := AccessFromContext(granted); ac == nil || ac.RoleStandIn || ac.Role != RoleAdmin {
		t.Fatalf("work with a captured grant = %+v; want the resolved admin role, not a stand-in", ac)
	}
}
