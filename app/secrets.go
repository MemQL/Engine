package app

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/MemQL/Engine/component/memql"
)

// ErrSecretOutOfScope is what Secrets.Resolve returns for a name outside the
// patterns its app declared.
var ErrSecretOutOfScope = errors.New("the secret is not one of the names its app declared")

// Hostnames is the instance's register of hostnames (memql.Hostnames): which
// row of an app answers on each name. A claim is instance-wide and atomic,
// whatever each writer can see of the other's row. An app's write guard
// claims through GuardedWrite.ClaimHostname; a part or a handler, here.
func (w *Wiring) Hostnames() memql.Hostnames { return w.app.engine.Hostnames() }

// Secrets opens the instance's secrets (v1:platform:globalSecret) whose names
// match one of the patterns, as path.Match spells them, such as
// "BOARD_*_PUBLIC_TOKEN". A pattern names something: one made only of
// wildcards and character classes is refused, as is a malformed one.
//
// A handler that answers the internet holds Secrets, not the plug-in
// context's resolvers, so a name it reads off a row reaches only the secrets
// its app declared: the app's rule picks the name, and the scope bounds it.
func (w *Wiring) Secrets(patterns ...string) (*Secrets, error) {
	if len(patterns) == 0 {
		return nil, fmt.Errorf("app %s: Secrets names the secrets it reads", w.name)
	}
	for _, pattern := range patterns {
		if _, err := path.Match(pattern, ""); err != nil || !namesSomething(pattern) {
			return nil, fmt.Errorf("app %s: %q does not name secrets: a pattern needs a letter that is not a wildcard", w.name, pattern)
		}
	}
	a := w.app
	return &Secrets{
		app:      w.name,
		patterns: append([]string(nil), patterns...),
		resolve: func(ctx context.Context, name string) (string, error) {
			return a.engine.ResolveSystemSecret(ctx, name)
		},
	}, nil
}

// namesSomething reports whether a pattern holds a character outside its
// wildcards and character classes.
func namesSomething(pattern string) bool {
	inClass := false
	for i := 0; i < len(pattern); i++ {
		switch c := pattern[i]; {
		case inClass:
			inClass = c != ']'
		case c == '[':
			inClass = true
		case c == '*' || c == '?':
		case c == '\\':
			return i+1 < len(pattern)
		default:
			return true
		}
	}
	return false
}

// Secrets resolves the instance's secrets whose names its app declared, and
// no other. Open one with Wiring.Secrets.
type Secrets struct {
	app      string
	patterns []string
	resolve  func(ctx context.Context, name string) (string, error)
}

// Resolve returns the plaintext of the secret of this name. It reads as the
// instance, whatever the context's caller, so a visitor's request with no
// caller resolves it too; memql.IsVariableNotFound tells a secret nobody
// stored. A name outside the declared patterns is refused before anything is
// read. The plaintext is the caller's to keep out of logs and rows.
func (s *Secrets) Resolve(ctx context.Context, name string) (string, error) {
	for _, pattern := range s.patterns {
		if ok, _ := path.Match(pattern, name); ok && strings.TrimSpace(name) == name && name != "" {
			return s.resolve(ctx, name)
		}
	}
	return "", fmt.Errorf("app %s: secret %q: %w", s.app, name, ErrSecretOutOfScope)
}
