package auth

// Role-ceiling clamp tests for class="badge" grants (memql#2513): the
// operator's effective role is min(row role, terminal ceiling), and a
// malformed grant fails closed to reader. Non-badge classes pass
// through untouched.

import (
	"context"
	"testing"
)

// stubRunner returns a fixed user row for every query.
type stubRunner struct {
	role string
}

func (s *stubRunner) ExecuteShaped(_ context.Context, _ string) (any, error) {
	return []any{map[string]any{
		"id":           "v1:identity:user:op-1",
		"primaryEmail": "op@example.test",
		"role":         s.role,
	}}, nil
}

func badgeClaims(ceiling string) map[string]any {
	claims := map[string]any{
		"sub":   "v1:identity:user:op-1",
		"class": "badge",
	}
	if ceiling != "" {
		claims["role_ceiling"] = ceiling
	}
	return claims
}

func TestLoadFromClaims_BadgeCeilingClamps(t *testing.T) {
	cases := []struct {
		name    string
		rowRole string
		ceiling string
		want    Role
	}{
		{"admin operator on writer kiosk clamps to writer", "admin", "writer", RoleWriter},
		{"owner operator on reader kiosk clamps to reader", "owner", "reader", RoleReader},
		{"reader operator on writer kiosk stays reader", "reader", "writer", RoleReader},
		{"writer operator on writer kiosk stays writer", "writer", "writer", RoleWriter},
		{"missing ceiling fails closed to reader", "admin", "", RoleReader},
		{"garbage ceiling fails closed to reader", "admin", "grand-vizier", RoleReader},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			r := NewIdentityResolver(&stubRunner{role: tc.rowRole}, nil)
			ac, err := r.LoadFromClaims(context.Background(), badgeClaims(tc.ceiling))
			if err != nil {
				t.Fatalf("LoadFromClaims: %v", err)
			}
			if ac.Role != tc.want {
				t.Errorf("Role = %q, want %q", ac.Role, tc.want)
			}
			if ac.UserId != "v1:identity:user:op-1" {
				t.Errorf("UserId = %q -- attribution must be the operator", ac.UserId)
			}
		})
	}
}

func TestLoadFromClaims_NonBadgeClassUnclamped(t *testing.T) {
	r := NewIdentityResolver(&stubRunner{role: "admin"}, nil)
	ac, err := r.LoadFromClaims(context.Background(), map[string]any{
		"sub": "v1:identity:user:op-1",
		// user-class token that HAPPENS to carry a stray ceiling claim:
		// the clamp is keyed on class, so it must not apply.
		"role_ceiling": "reader",
	})
	if err != nil {
		t.Fatalf("LoadFromClaims: %v", err)
	}
	if ac.Role != RoleAdmin {
		t.Errorf("Role = %q, want admin (clamp must only apply to class=badge)", ac.Role)
	}
}

func TestFallbackFromClaims_BadgeCeilingClamps(t *testing.T) {
	// Not-provisioned fallback path: role comes from the token claim,
	// then the ceiling clamps it the same way.
	claims := badgeClaims("reader")
	claims["role"] = "admin"
	ac := FallbackFromClaims(claims)
	if ac.Role != RoleReader {
		t.Errorf("Role = %q, want reader", ac.Role)
	}
}

// The owner's role is no limit. A badge whose token names it is held to a reader's, as one
// whose token names none, and so is one that names a role which stands as high. That is so
// whoever wears it, and whether their role comes from their row or from the token.
func TestABadgeThatNamesTheOwnersRoleActsAsAReader(t *testing.T) {
	eachOwnersCeiling(t, func(t *testing.T, ceiling Role) {
		for _, role := range []Role{RoleOwner, RoleDeveloper, RoleAdmin} {
			for how, got := range badgeActsAs(t, role, ceiling) {
				if got != RoleReader {
					t.Errorf("the badge of somebody whose role is %s, %s, with the ceiling %q: %q, want %q", role, how, ceiling, got, RoleReader)
				}
			}
		}
	})
}

// At a terminal that stands below them an owner acts with that terminal's role.
func TestAnOwnersBadgeActsWithTheTerminalsRole(t *testing.T) {
	whateverAnswers(t, func(t *testing.T) {
		for _, terminal := range []Role{RoleDeveloper, RoleAdmin, RoleWriter, RoleReader} {
			for how, got := range badgeActsAs(t, RoleOwner, terminal) {
				if got != terminal {
					t.Errorf("an owner's badge, %s, with the ceiling %q: %q", how, terminal, got)
				}
			}
		}
	})
}

// badgeActsAs is the role a badge's person acts with, by each way their own is found: their
// row, and the token where they have no row yet.
func badgeActsAs(t *testing.T, role, ceiling Role) map[string]Role {
	t.Helper()
	claims := badgeClaims(string(ceiling))
	ac, err := NewIdentityResolver(&stubRunner{role: string(role)}, nil).LoadFromClaims(context.Background(), claims)
	if err != nil {
		t.Fatalf("LoadFromClaims: %v", err)
	}
	claims["role"] = string(role)
	return map[string]Role{"by their row": ac.Role, "by the token": FallbackFromClaims(claims).Role}
}
