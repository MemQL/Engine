package memql

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/verifier"
	"github.com/MemQL/Engine/component/provenance"
)

// statedOrigins is an origin of every kind, as a message may state one: in words of the
// sender's own, and as many of them as they like.
func statedOrigins() (stated []provenance.Provenance) {
	for _, kind := range []provenance.Kind{
		provenance.KindSeed, provenance.KindMutation, provenance.KindAutomation,
		provenance.KindDirect, provenance.KindSystem, provenance.KindMigration,
	} {
		stated = append(stated, provenance.Provenance{
			Kind: kind, Name: strings.Repeat("in words of their own ", 500), Trigger: "a trigger", Via: "another mutation",
		})
	}
	return stated
}

// originStored makes a call that changes the caller's own row, in a message that states an
// origin, and gives the origin that the new version of the row has.
func (p *placedPeople) originStored(t *testing.T, s *streamSession, sent *captureStream, call string, states provenance.Provenance) (is provenance.Provenance) {
	t.Helper()
	versions := func() (rows []concept.MemoryNode) {
		require.NoError(t, p.db.NewSelect().Model(&rows).Where("id = ?", s.access.UserId).OrderExpr(`"createdAt" DESC`).Scan(context.Background()))
		return rows
	}
	before := len(versions())
	request := fmt.Sprintf("version-%d", before)
	msg := &memqlv1.MemqlClientMessage{MessageId: request, Payload: &memqlv1.MemqlClientMessage_ExecuteQuery{
		ExecuteQuery: &memqlv1.ExecuteQueryMsg{RequestId: request, Query: "mutation " + call + "()"}}}
	if !states.IsZero() {
		msg.Provenance = &memqlv1.Provenance{Kind: string(states.Kind), Name: states.Name, Trigger: states.Trigger, Via: states.Via}
	}
	require.NoError(t, s.handleExecuteQuery(msg, msg.GetExecuteQuery()))
	waitForQueryResult(t, sent, request, 8*time.Second)
	rows := versions()
	require.Len(t, rows, before+1, "%s stored no version of the row", call)
	require.NoError(t, json.Unmarshal(rows[0].Provenance, &is))
	return is
}

// THE ORIGIN OF A ROW IS WHAT THE ENGINE KNOWS, whoever calls and whatever their message
// states. The call runs as if nothing were stated, and the row says which mutation wrote it.
// A call that one node passes on to another comes with the origin that it had there, so a
// stream that a node opened says what it is.
//
// The credential alone decides. So the same call for the same person is made here with one of
// each kind, beside the two that whoever only reads makes with their own session.
func TestTheOriginOfARowIsWhatTheEngineKnows(t *testing.T) {
	authtest.EverybodyIs(t, auth.PlaceOwner)
	const reader, writer = "v1:identity:user:a-viewer", "v1:identity:user:a-user"
	p, f, now := newPlacedPeople(t), newStreamStandingFixture(t), time.Now().UTC()
	f.rows.set(func(r *streamRows) { r.epochs[reader], r.epochs[writer] = 0, 0 })

	// with is the context of a stream that is opened with a token, as a node admits it.
	with := func(token string, _ time.Time, err error) context.Context {
		t.Helper()
		require.NoError(t, err)
		admitted := &captureHandler{}
		require.NoError(t, NewServiceAccountStreamInterceptor(verifier.StreamInterceptor(f.v, nil), f.v, nil)(
			nil, streamWithAuthHeader("Bearer "+token), theStream, admitted.handle))
		return admitted.gotCtx
	}
	themselves := func(user, role string) context.Context {
		return with(f.iss.IssueAccessToken(identity.IssueInput{UserId: user, SessionId: streamStandingSession, Role: role}, now))
	}
	opened := func(ctx context.Context, user, role string) (*streamSession, *captureStream) {
		s, sent := newSessionForRotate(&service{engine: p.engine, verifier: f.v, logger: testLogger()})
		sent.ctx, s.access, s.accessLoaded = ctx, &auth.AccessContext{UserId: user, Role: auth.Role(role)}, true
		return s, sent
	}
	claims := map[string]any{"sub": writer, "role": "user"}
	for name, by := range map[string]struct {
		stream     context.Context
		user, role string
		calls      []string
	}{
		"whoever only reads": {themselves(reader, "viewer"), reader, "viewer", []string{"scheduleMyAccountDeletion", "cancelMyScheduledDeletion"}},
		"whoever may write":  {themselves(writer, "user"), writer, "user", []string{"clearMyAvatar", "scheduleMyAccountDeletion"}},
		"their badge": {with(f.iss.IssueBadgeGrantToken(identity.BadgeGrantIssueInput{UserId: writer, RoleCeiling: "user"}, now)),
			writer, "user", []string{"clearMyAvatar"}},
		"an app that runs for them": {with(f.iss.IssueAppSessionAccessToken(identity.ServiceAccountIssueInput{Subject: writer, Label: "app-session:run-1"}, now)),
			writer, "user", []string{"clearMyAvatar"}},
		"their access token": {verifier.AttachToContext(context.Background(), &verifier.VerifiedClaims{UserId: writer, Role: "user", Source: verifier.SourcePAT, PATID: "a-token", ClaimsMap: claims}),
			writer, "user", []string{"clearMyAvatar"}},
		"a service account": {with(f.iss.IssueServiceAccountAccessToken(identity.ServiceAccountIssueInput{Subject: "system:deploy-gate", Label: "gate"}, now)),
			writer, "user", []string{"clearMyAvatar"}},
		"whom no verifier let in": {auth.ContextWithClaims(auth.ContextWithToken(context.Background(), auth.BuildTokenInfo(claims)), claims),
			writer, "user", []string{"clearMyAvatar"}},
	} {
		t.Run(name, func(t *testing.T) {
			s, sent := opened(by.stream, by.user, by.role)
			for _, call := range by.calls {
				for _, states := range append(statedOrigins(), provenance.Provenance{}) {
					is := p.originStored(t, s, sent, call, states)
					assert.True(t, is == provenance.Mutation(call), "%s, stated as %.40s: the row says %.60s", call, states, is)
				}
			}
		})
	}

	t.Run("a node", func(t *testing.T) {
		const call = "clearMyAvatar"
		s, sent := opened(with(f.iss.IssueNodeAccessToken(identity.NodeIssueInput{
			IdentityId: "v1:identity:identity:n1", NodeId: "v1:cluster:node:n1", NodeType: "bff"}, now)), writer, "user")
		for _, states := range statedOrigins() {
			is := p.originStored(t, s, sent, call, states)
			assert.True(t, is == states, "stated as %.40s: the row says %.60s", states, is)
		}
		for _, states := range []provenance.Provenance{{}, {Kind: "of no kind", Name: "a name"}, {Kind: provenance.KindSeed, Name: " "}} {
			assert.Equal(t, provenance.Mutation(call), p.originStored(t, s, sent, call, states), "stated as %v", states)
		}

		// Once somebody's session goes on over the stream, it is their credential that counts.
		token, _, err := f.iss.IssueAccessToken(identity.IssueInput{UserId: writer, SessionId: streamStandingSession, Role: "user"}, now)
		require.NoError(t, err)
		require.True(t, rotate(t, s, sent, token).GetOk())
		for _, states := range statedOrigins() {
			is := p.originStored(t, s, sent, call, states)
			assert.True(t, is == provenance.Mutation(call), "as a person, stated as %.40s: the row says %.60s", states, is)
		}
	})
}
