package memql

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/MemQL/Engine/component/auth"
)

// access_revision.go -- the revision of a named person's effective access,
// which the sign-in node's standing read answers for a sign-in that stands
// (component/identity/http, standing_read.go).

// AccessRevision is the revision of what the person userId, holding role and
// at revocation counter revocationEpoch, may do: across the instance and in
// each organization they are in, resolved for them by the resolver every gate
// asks (auth.EffectiveCapabilities, ResolveOrganizationDecisionsFor), and
// digested by auth.AccessRevision. The caller reads the role and the counter
// off the person's row.
//
// The person is resolved on a context of their own (ContextForPerson): their
// id and role, and memos nothing else has filled, so their memberships and
// grants are read now, for them.
//
// A READ THAT FAILED IS AN ERROR, never a revision. For a gate a right that
// could not be read is not held (auth.CapableFor), which says nothing about the
// person; a revision computed that way would be a wrong one, and the next good
// read would move it back. So the reads run under a holder
// (auth.ContextWithReadFailures), and anything the holder heard is returned
// instead.
//
// NO GRANT RESOLUTION IS AN ERROR TOO. Without a grant source the resolver
// answers from roles alone, and a revision blind to grants would not move when
// one changes. A node's engine puts it in place when it starts.
func (e *MemQLEngine) AccessRevision(ctx context.Context, userId string, role auth.Role, revocationEpoch int64) (string, error) {
	userId = strings.TrimSpace(userId)
	if e == nil || userId == "" {
		return "", errors.New("access revision: no engine or no person")
	}
	if auth.InstalledGrantSource() == nil {
		return "", errors.New("access revision: grant resolution is not in place")
	}
	role = auth.Role(strings.ToLower(strings.TrimSpace(string(role))))

	ctx, failures := auth.ContextWithReadFailures(e.ContextForPerson(ctx, userId, role))
	subject, ok := e.subjectFor(ctx)
	if !ok {
		return "", errors.New("access revision: the person could not be put on the context")
	}
	decisions := auth.EffectiveCapabilities(ctx, subject)
	organizations := e.ResolveOrganizationDecisionsFor(ctx, userId, role, decisions)
	if err := failures.Err(); err != nil {
		return "", fmt.Errorf("access revision: a read failed: %w", err)
	}

	facts := auth.AccessFacts{
		Role:            role,
		RevocationEpoch: revocationEpoch,
		Decisions:       decisions,
		InAccounts:      map[string][]auth.Decision{},
	}
	for _, d := range organizations {
		facts.InAccounts[d.AccountID] = append(facts.InAccounts[d.AccountID], d.Decision)
	}
	return auth.AccessRevision(facts), nil
}
