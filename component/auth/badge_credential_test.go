package auth

import (
	"context"
	"testing"
	"time"
)

// badge_credential_test.go -- the mark that says the acting person signed in
// with a shared-terminal badge (AccessContext.badgeCredential, BadgeCredential).
//
// A badge's role is its terminal's ceiling, not the person's own, so the client
// boundary must read the person's stored role to know whether they are primary
// staff. It can only do that if every way a badge reaches an AccessContext sets
// the mark: the two resolvers on the node the stream opened on, and the
// forwarded assertion on a node behind a mesh hop.

func TestABadgeCredentialIsMarkedByTheResolverAndTheForwardedAssertion(t *testing.T) {
	carrying := func(ac *AccessContext) context.Context {
		return ContextWithAccess(context.Background(), ac)
	}

	// The fallback: a stream had no user row to go by.
	badge := badgeClaims("reader")
	badge["role"] = "admin"
	if !BadgeCredential(carrying(FallbackFromClaims(badge))) {
		t.Error("FallbackFromClaims did not mark a class=badge token: the boundary would take the " +
			"terminal's ceiling for the person's own role")
	}
	if BadgeCredential(carrying(FallbackFromClaims(map[string]any{"sub": "v1:identity:user:op-1", "class": "user", "role": "admin"}))) {
		t.Error("FallbackFromClaims marked a class=user token as a badge")
	}
	if BadgeCredential(carrying(FallbackFromClaims(map[string]any{"sub": "v1:identity:user:op-1", "role": "admin"}))) {
		t.Error("FallbackFromClaims marked a token with no class as a badge")
	}

	// The ordinary resolver: the user row is there.
	resolver := NewIdentityResolver(&stubRunner{role: "admin"}, nil)
	loaded, err := resolver.LoadFromClaims(context.Background(), badgeClaims("reader"))
	if err != nil {
		t.Fatalf("LoadFromClaims: %v", err)
	}
	if !BadgeCredential(carrying(loaded)) {
		t.Error("LoadFromClaims did not mark a class=badge token")
	}
	plain, err := resolver.LoadFromClaims(context.Background(), map[string]any{"sub": "v1:identity:user:op-1"})
	if err != nil {
		t.Fatalf("LoadFromClaims: %v", err)
	}
	if BadgeCredential(carrying(plain)) {
		t.Error("LoadFromClaims marked an ordinary session as a badge")
	}

	// The forwarded assertion: a node that never saw the token.
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	forwarded, err := VerifyForwardedAuthority(liveBadge(now), now)
	if err != nil {
		t.Fatalf("VerifyForwardedAuthority: %v", err)
	}
	if !BadgeCredential(carrying(forwarded)) {
		t.Error("a forwarded badge assertion was bound without the mark: behind a mesh hop the " +
			"boundary would not know the role is a ceiling")
	}
	user := liveBadge(now)
	user.CredentialClass, user.RoleCeiling, user.ExpiresAt = ForwardedClassUser, "", time.Time{}
	bound, err := VerifyForwardedAuthority(user, now)
	if err != nil {
		t.Fatalf("VerifyForwardedAuthority: %v", err)
	}
	if BadgeCredential(carrying(bound)) {
		t.Error("a forwarded user assertion was bound as a badge")
	}

	// Nothing outside this package can set it: an actor built by hand, or one
	// borrowed for somebody, is no badge.
	if BadgeCredential(carrying(&AccessContext{UserId: "v1:identity:user:op-1", Role: RoleAdmin})) {
		t.Error("a hand-built AccessContext read as a badge")
	}
	if BadgeCredential(ContextWithUserActor(carrying(FallbackFromClaims(badge)), "somebody-else")) {
		t.Error("borrowing another person under a badge session kept the badge mark on the borrowed actor")
	}
	if BadgeCredential(context.Background()) {
		t.Error("a context with no actor read as a badge")
	}
}

// THE TERMINAL'S OWN ROLE COMES WITH A BADGE (BadgeTerminalRole). The role on the call is the lower
// of that and the wearer's, and does not say which of the two it is. Whoever wears the badge, the
// terminal's is the same by their row, by their token and on a node behind a mesh hop, and it is
// written as the instance knows it. A grant that names a role which no terminal lends counts as one
// of a reader's terminal, and is not passed on.
func TestABadgeCarriesTheRoleOfItsTerminal(t *testing.T) {
	installFake(t, &fakeCatalog{ranks: map[string]int{
		"owner": 400, "developer": 300, "admin": 200, "user": 100, "writer": 100, "clerk": 75, "viewer": 50, "reader": 50}})
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	of := func(ac *AccessContext) (Role, bool) {
		return BadgeTerminalRole(ContextWithAccess(context.Background(), ac))
	}
	for limit, lends := range map[string]Role{
		"developer": RoleDeveloper, "Admin": RoleAdmin, "writer": RoleWriter, "user": "user", "CLERK": "clerk", "viewer": "viewer", "reader": RoleReader,
		"owner": RoleReader, "grand-vizier": RoleReader, "": RoleReader,
	} {
		for _, wearer := range []string{"owner", "developer", "admin", "writer", "reader"} {
			claims := badgeClaims(limit)
			claims["role"] = wearer
			byRow, err := NewIdentityResolver(&stubRunner{role: wearer}, nil).LoadFromClaims(context.Background(), claims)
			if err != nil {
				t.Fatalf("LoadFromClaims: %v", err)
			}
			ways := map[string]*AccessContext{"by their row": byRow, "by the token": FallbackFromClaims(claims)}
			passedOn, err := ForwardedAuthorityForUser(byRow, ForwardedClassBadge, Role(limit), now.Add(time.Minute), now)
			if err != nil {
				t.Fatalf("ForwardedAuthorityForUser: %v", err)
			}
			verified, err := VerifyForwardedAuthority(passedOn, now)
			if UsableBadgeCeiling(Role(limit)) != (err == nil) {
				t.Errorf("the badge of somebody whose role is %s, with the limit %q, on another node: %v", wearer, limit, err)
			}
			if err == nil {
				ways["on another node"] = verified
			}
			for way, ac := range ways {
				if role, badge := of(ac); role != lends || !badge {
					t.Errorf("the badge of somebody whose role is %s, with the limit %q, %s: the terminal's role is %q, %v; want %q", wearer, limit, way, role, badge, lends)
				}
				// It is no other when somebody's role on the call is.
				lowered := *ac
				lowered.Role = RoleReader
				if role, _ := of(&lowered); role != lends {
					t.Errorf("with the limit %q, %s: once their role on the call is a reader's, the terminal's is %q", limit, way, role)
				}
			}
		}
	}

	// What goes on after a durable hop knows of the role on the call alone, and has that for its
	// terminal's.
	resolver := NewIdentityResolver(&stubRunner{role: "reader"}, nil)
	atADevelopers, err := resolver.LoadFromClaims(context.Background(), badgeClaims("developer"))
	if err != nil {
		t.Fatalf("LoadFromClaims: %v", err)
	}
	goesOn, err := ContextWithPersistedOwner(context.Background(), atADevelopers.UserId, map[string]any{
		"roleCeiling": string(atADevelopers.Role), "credentialClass": ForwardedClassBadge, "expiresAt": time.Now().Add(time.Minute).Format(time.RFC3339Nano)}, resolver)
	if err != nil {
		t.Fatalf("ContextWithPersistedOwner: %v", err)
	}
	if role, badge := BadgeTerminalRole(goesOn); role != RoleReader || !badge {
		t.Errorf("work that goes on as a reader began it at a developer's terminal: the terminal's role is %q, %v", role, badge)
	}

	// An actor that has a badge's mark and names no terminal counts as at a reader's. Whoever came
	// without a badge is at none, whatever their token says beside its class.
	if role, badge := of(&AccessContext{badgeCredential: true, Role: RoleAdmin}); role != RoleReader || !badge {
		t.Errorf("a badge that names no terminal: %q, %v", role, badge)
	}
	own := badgeClaims("admin")
	own["class"], own["role"] = "user", "admin"
	for name, ctx := range map[string]context.Context{
		"their own session":  ContextWithAccess(context.Background(), FallbackFromClaims(own)),
		"work in their name": ContextWithUserActor(goesOn, "somebody"),
		"nobody":             context.Background(),
	} {
		if role, badge := BadgeTerminalRole(ctx); role != "" || badge {
			t.Errorf("%s is at a terminal of the role %q, %v", name, role, badge)
		}
	}
}
