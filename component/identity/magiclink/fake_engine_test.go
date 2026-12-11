package magiclink

import (
	"context"
	"strings"
	"sync"
	"time"

	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"google.golang.org/protobuf/types/known/structpb"
)

// fake_engine_test.go -- a fake engine and audit log that drive Finish end to
// end: identity.Store's Engine is an interface, which is seam enough, and
// DirectDB being nil makes the advisory-lock gate a pass-through.

// mlFakeEngine answers the handful of calls Finish makes.
type mlFakeEngine struct {
	mu sync.Mutex

	email    string
	role     string
	oauthCtx string
	// consumed flips after the consume mutation so a second read reports it.
	consumed bool

	authCodeCalls int
	consumeCalls  int
	calls         []string
}

func (f *mlFakeEngine) Execute(_ context.Context, q string) (*memqlengine.ExecuteResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, q)

	empty := &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{}}
	switch {
	case strings.Contains(q, "magicLinkRequestById("):
		fields := map[string]*structpb.Value{
			"id":           structpb.NewStringValue("v1:identity:magiclink:ml-1"),
			"email":        structpb.NewStringValue(f.email),
			"expiresAt":    structpb.NewStringValue(time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339Nano)),
			"approvedAt":   structpb.NewStringValue(time.Now().UTC().Format(time.RFC3339Nano)),
			"createdAt":    structpb.NewStringValue(time.Now().UTC().Format(time.RFC3339Nano)),
			"oauthCtxJSON": structpb.NewStringValue(f.oauthCtx),
		}
		if f.consumed {
			fields["consumedAt"] = structpb.NewStringValue(time.Now().UTC().Format(time.RFC3339Nano))
		}
		return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{
			Nodes: []*memqlv1.MemoryNode{{Id: "v1:identity:magiclink:ml-1", Payload: &structpb.Struct{Fields: fields}}},
		}}, nil

	case strings.Contains(q, "consumeMagicLinkRequest("):
		f.consumeCalls++
		f.consumed = true
		return empty, nil

	case strings.Contains(q, "userByEmail("):
		return &memqlengine.ExecuteResult{Bundle: &memqlv1.GraphBundle{
			Nodes: []*memqlv1.MemoryNode{{
				Id: "v1:identity:user:u-1",
				Payload: &structpb.Struct{Fields: map[string]*structpb.Value{
					"id":           structpb.NewStringValue("v1:identity:user:u-1"),
					"primaryEmail": structpb.NewStringValue(f.email),
					"role":         structpb.NewStringValue(f.role),
					"active":       structpb.NewBoolValue(true),
				}},
			}},
		}}, nil

	case strings.Contains(q, "createAuthCode("):
		f.authCodeCalls++
		return empty, nil
	}
	return empty, nil
}

// mlClientOAuthCtx is what /authorize stamps onto the row for a client with a
// loopback redirect on an ephemeral port, PKCE required.
const mlClientOAuthCtx = `{"clientId":"a-client","redirectURI":"http://127.0.0.1:54321/callback","state":"st-42","codeChallenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM","codeChallengeMethod":"S256"}`

type mlCapturingAudit struct {
	mu     sync.Mutex
	events []identity.AuditEvent
}

func (a *mlCapturingAudit) Log(_ context.Context, ev identity.AuditEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, ev)
}

func newFakeVerifier(role string) (*Verifier, *mlFakeEngine, *mlCapturingAudit) {
	eng := &mlFakeEngine{email: "someone@example.com", role: role, oauthCtx: mlClientOAuthCtx}
	audit := &mlCapturingAudit{}
	return &Verifier{
		Cfg:   identity.Config{BaseURL: "https://identity.example.test"},
		Store: &identity.Store{Engine: eng},
		Audit: audit,
	}, eng, audit
}

func finishOnce(v *Verifier) (*VerifyResult, error) {
	return v.Finish(context.Background(), FinishInput{
		RequestId: "v1:identity:magiclink:ml-1",
		SourceIP:  "203.0.113.7",
		UserAgent: "Mozilla/5.0",
	})
}
