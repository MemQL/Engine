package identity

// IssueBadgeGrantToken claim-shape tests (memql#2513): the grant must
// verify through the standard path with sub = the operator's user id,
// class = badge, the role ceiling stamped, and the short TTL applied.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
)

func newBadgeTestIssuer(t *testing.T) *JWTIssuer {
	t.Helper()
	dir := t.TempDir()
	km, err := NewKeyManager(dir, "")
	require.NoError(t, err)
	require.NoError(t, km.Load())
	iss, err := NewJWTIssuer(km, Config{
		Enabled:     true,
		BaseURL:     "https://identity.test",
		JWTAudience: "memql",
		KeyDir:      dir,
	})
	require.NoError(t, err)
	return iss
}

func TestIssueBadgeGrantToken_Claims(t *testing.T) {
	iss := newBadgeTestIssuer(t)
	now := time.Now().UTC()

	token, expiresAt, err := iss.IssueBadgeGrantToken(BadgeGrantIssueInput{
		UserId:          "v1:identity:user:op-1",
		RoleCeiling:     "writer",
		BadgeIdentityId: "v1:identity:identity:bdg-1",
	}, now)
	require.NoError(t, err)
	require.NotEmpty(t, token)

	// Default TTL applies (DefaultBadgeGrantTTLSeconds).
	require.WithinDuration(t, now.Add(time.Duration(DefaultBadgeGrantTTLSeconds)*time.Second), expiresAt, time.Second)

	claims, err := iss.VerifyAccessToken(token, now.Add(time.Second))
	require.NoError(t, err)
	require.Equal(t, "v1:identity:user:op-1", claims.Subject)
	require.Equal(t, ClassBadge, claims.Class)
	require.Equal(t, "writer", claims.RoleCeiling)
	require.Equal(t, "v1:identity:identity:bdg-1", claims.NodeId,
		"badge identity id rides the NodeId audit slot (the service-account convention)")

	// Expired grant fails verification.
	_, err = iss.VerifyAccessToken(token, expiresAt.Add(2*time.Minute))
	require.Error(t, err)
}

func TestIssueBadgeGrantToken_TTLOverride(t *testing.T) {
	iss := newBadgeTestIssuer(t)
	now := time.Now().UTC()
	_, expiresAt, err := iss.IssueBadgeGrantToken(BadgeGrantIssueInput{
		UserId:      "v1:identity:user:op-1",
		RoleCeiling: "reader",
		TTLOverride: 42 * time.Second,
	}, now)
	require.NoError(t, err)
	require.WithinDuration(t, now.Add(42*time.Second), expiresAt, time.Second)
}

func TestIssueBadgeGrantToken_RequiredFields(t *testing.T) {
	iss := newBadgeTestIssuer(t)
	now := time.Now().UTC()

	_, _, err := iss.IssueBadgeGrantToken(BadgeGrantIssueInput{RoleCeiling: "writer"}, now)
	require.Error(t, err, "UserId required")

	_, _, err = iss.IssueBadgeGrantToken(BadgeGrantIssueInput{UserId: "v1:identity:user:op-1"}, now)
	require.Error(t, err, "RoleCeiling required -- an unclamped grant must never mint")
}

// A GRANT NEVER HAS THE OWNER'S ROLE FOR ITS LIMIT, which limits nobody, however the role is
// written, nor a role that stands as high as the owner's. A role that this node does not know
// is not taken for one: that grant is minted, and a node that does not know it either holds
// the badge to a reader's role.
func TestIssueBadgeGrantToken_NoOwnersCeiling(t *testing.T) {
	authtest.RolesDecide(t) // it is about roles by their rank
	iss := newBadgeTestIssuer(t)
	now := time.Now().UTC()
	for name, node := range authtest.Nodes {
		t.Run(name, func(t *testing.T) {
			auth.SetCapabilityCatalog(node.Catalog)
			t.Cleanup(func() { auth.SetCapabilityCatalog(nil) })
			mint := func(ceiling string) (string, time.Time, error) {
				return iss.IssueBadgeGrantToken(BadgeGrantIssueInput{UserId: "v1:identity:user:op-1", RoleCeiling: ceiling}, now)
			}
			for _, ceiling := range node.NotLent {
				token, expiresAt, err := mint(ceiling)
				require.EqualError(t, err, "identity: BadgeGrantIssueInput.RoleCeiling must stand below the owner", ceiling)
				require.Empty(t, token, ceiling)
				require.Zero(t, expiresAt, ceiling)
			}
			for _, ceiling := range node.Lent {
				token, _, err := mint(ceiling)
				require.NoError(t, err, ceiling)
				claims, err := iss.VerifyAccessToken(token, now.Add(time.Second))
				require.NoError(t, err, ceiling)
				require.Equal(t, ceiling, claims.RoleCeiling)
			}
		})
	}
}
