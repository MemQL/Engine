package auth

import (
	"context"
	"errors"
	"testing"
)

// WHOSE ROW COULD NOT BE READ IS NOT WHOEVER HAS NONE. Nobody knows the role of the first, who
// is asked about again. What the token says stands for the second, and for a token that names no
// person.
func TestLoadFromClaims_ARowThatCouldNotBeReadIsNotOneThatIsMissing(t *testing.T) {
	broken := errors.New("statement timeout")
	load := func(subject string, read error) error {
		_, err := NewIdentityResolver(QueryRunnerFunc(func(context.Context, string) (any, error) {
			return nil, read
		}), nil).LoadFromClaims(context.Background(), map[string]any{"sub": subject})
		return err
	}

	if err := load("v1:identity:user:op-1", broken); !errors.Is(err, ErrUserUnread) || !errors.Is(err, broken) || errors.Is(err, ErrUserNotProvisioned) {
		t.Errorf("a read that failed is answered with %v, want ErrUserUnread and why", err)
	}
	if err := load("v1:identity:user:op-1", nil); !errors.Is(err, ErrUserNotProvisioned) || errors.Is(err, ErrUserUnread) {
		t.Errorf("a person with no row is answered with %v, want ErrUserNotProvisioned alone", err)
	}
	for _, subject := range []string{"op-1", "v1:identity:serviceAccount:op-1", ""} {
		if err := load(subject, broken); err == nil || errors.Is(err, ErrUserUnread) {
			t.Errorf("the subject %q names no person, and is answered with %v", subject, err)
		}
	}
}
