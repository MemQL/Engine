package badge

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/identity"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"google.golang.org/protobuf/types/known/structpb"
)

// Store wraps the MemQL engine with typed badge operations: create, revoke,
// look up, touch.
//
// THE ROWS IT WRITES ARE THE SERVER'S (@serverWritten on
// v1:identity:identity), so each write stamps internal origin, for that one
// call. Whose badge is registered or ended is decided before it is called, by
// component/identity/adminops (badges.go), and the touch follows a grant the
// exchange has already made.
type Store struct {
	Engine identity.EngineExecutor
	Logger *slog.Logger
}

// Row is the Go projection of a badge identity row.
type Row struct {
	ID           string
	UserId       string
	Label        string
	KeyHash      string
	RegisteredBy string
	Active       bool
	LastUsedAt   time.Time
	CreatedAt    time.Time
}

// Create persists a new badge identity row.
//
// Caller flow:
//
//	hash := badge.HashBadgeId(badgeId)   // plaintext never persisted
//	id, err := badge.NewId()
//	err = store.Create(ctx, id, userId, label, hash, registeredBy)
func (s *Store) Create(ctx context.Context, identityId, userId, label, keyHash, registeredBy string) error {
	if s == nil || s.Engine == nil {
		return errors.New("badge.Store: engine not wired")
	}
	if identityId == "" || userId == "" || keyHash == "" || label == "" {
		return errors.New("badge.Store.Create: identityId, userId, label, keyHash all required")
	}
	q := fmt.Sprintf(
		`mutation createBadgeIdentity(identityId:%s,userId:%s,label:%s,keyHash:%s,registeredBy:%s)`,
		langparser.QuoteString(identityId), langparser.QuoteString(userId), langparser.QuoteString(label), langparser.QuoteString(keyHash), langparser.QuoteString(registeredBy),
	)
	if _, err := s.Engine.Execute(auth.ContextWithInternalOrigin(ctx), q); err != nil {
		return fmt.Errorf("badge.Store.Create: %w", err)
	}
	return nil
}

// Revoke flips active=false on the row. Future grant exchanges are
// blocked immediately; outstanding short-TTL grant tokens expire on
// their own.
func (s *Store) Revoke(ctx context.Context, identityId string) error {
	if s == nil || s.Engine == nil {
		return errors.New("badge.Store: engine not wired")
	}
	q := fmt.Sprintf(`mutation revokeBadgeIdentity(identityId:%s)`, langparser.QuoteString(bareSlug(identityId)))
	if _, err := s.Engine.Execute(auth.ContextWithInternalOrigin(ctx), q); err != nil {
		return fmt.Errorf("badge.Store.Revoke: %w", err)
	}
	return nil
}

// LookupByKeyHash is the grant-exchange hot path. Returns the row
// (active OR inactive -- the handler decides what to do with revoked
// badges, so the audit reason is precise) or nil when no badge
// matches.
func (s *Store) LookupByKeyHash(ctx context.Context, keyHash string) (*Row, error) {
	if s == nil || s.Engine == nil {
		return nil, errors.New("badge.Store: engine not wired")
	}
	if keyHash == "" {
		return nil, nil
	}
	q := fmt.Sprintf(`query badgeByKeyHash(keyHash:%s)`, langparser.QuoteString(keyHash))
	rows, err := s.executeAndExtract(auth.ContextWithInternalOrigin(ctx), q)
	if err != nil {
		return nil, fmt.Errorf("badge.Store.LookupByKeyHash: %w", err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return rowFromNode(rows[0]), nil
}

// LookupById returns the badge with an id, whoever's it is, or nil when no
// badge has it -- another credential's id included. The caller decides whose
// badge may be acted on (component/identity/adminops, badges.go).
func (s *Store) LookupById(ctx context.Context, identityId string) (*Row, error) {
	if s == nil || s.Engine == nil {
		return nil, errors.New("badge.Store: engine not wired")
	}
	q := fmt.Sprintf(`query badgeById(identityId:%s)`, langparser.QuoteString(identityId))
	rows, err := s.executeAndExtract(auth.ContextWithInternalOrigin(ctx), q)
	if err != nil {
		return nil, fmt.Errorf("badge.Store.LookupById: %w", err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return rowFromNode(rows[0]), nil
}

// TouchLastUsed stamps credentials.lastUsedAt after a successful grant
// exchange. Best-effort: callers log failures and move on -- the grant
// must not fail on a bookkeeping write.
func (s *Store) TouchLastUsed(ctx context.Context, row *Row, at time.Time) error {
	if s == nil || s.Engine == nil {
		return errors.New("badge.Store: engine not wired")
	}
	if row == nil || row.ID == "" {
		return errors.New("badge.Store.TouchLastUsed: row required")
	}
	// Partial nested updates are not supported: merge the full
	// credentials object with only lastUsedAt changed.
	creds := fmt.Sprintf(`{keyHash:%q,registeredBy:%q,lastUsedAt:%q}`,
		row.KeyHash, row.RegisteredBy, at.UTC().Format(time.RFC3339Nano))
	q := fmt.Sprintf(`mutation touchBadgeLastUsed(identityId:%s,credentials:%s)`, langparser.QuoteString(bareSlug(row.ID)), creds)
	_, err := s.Engine.Execute(auth.ContextWithInternalOrigin(ctx), q)
	if err != nil && !memqlengine.IsRowVersionChanged(err) { // another use was written first, or its end
		return fmt.Errorf("badge.Store.TouchLastUsed: %w", err)
	}
	return nil
}

// executeAndExtract reads the nodes of an answer: raw queries return Bundle
// nodes; shape-wrapped queries (identityFull) return Data structs that get
// synthesized into MemoryNodes so one rowFromNode covers both paths.
func (s *Store) executeAndExtract(ctx context.Context, query string) ([]*memqlv1.MemoryNode, error) {
	res, err := s.Engine.Execute(ctx, query)
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, nil
	}
	if res.Bundle != nil && len(res.Bundle.Nodes) > 0 {
		return res.Bundle.Nodes, nil
	}
	_, data, err := res.ToAPIResult()
	if err != nil {
		return nil, fmt.Errorf("badge.Store: extract shape result: %w", err)
	}
	out := make([]*memqlv1.MemoryNode, 0, len(data))
	for _, v := range data {
		if v == nil {
			continue
		}
		sv := v.GetStructValue()
		if sv == nil {
			continue
		}
		node := &memqlv1.MemoryNode{
			Payload: &structpb.Struct{Fields: sv.Fields},
		}
		if id, ok := sv.Fields["id"]; ok {
			node.Id = id.GetStringValue()
		}
		out = append(out, node)
	}
	return out, nil
}

func rowFromNode(n *memqlv1.MemoryNode) *Row {
	if n == nil || n.Payload == nil {
		return nil
	}
	fields := n.Payload.GetFields()
	if fields == nil {
		return nil
	}
	str := func(k string) string {
		if v, ok := fields[k]; ok && v != nil {
			return strings.TrimSpace(v.GetStringValue())
		}
		return ""
	}
	boolean := func(k string, def bool) bool {
		v, ok := fields[k]
		if !ok || v == nil {
			return def
		}
		if _, isBool := v.GetKind().(*structpb.Value_BoolValue); isBool {
			return v.GetBoolValue()
		}
		return strings.EqualFold(strings.TrimSpace(v.GetStringValue()), "true")
	}
	parsedTime := func(s string) time.Time {
		if s == "" {
			return time.Time{}
		}
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t, err = time.Parse(time.RFC3339, s)
			if err != nil {
				return time.Time{}
			}
		}
		return t
	}
	row := &Row{
		ID:        firstNonEmpty(str("id"), n.GetId()),
		UserId:    str("userId"),
		Label:     str("label"),
		Active:    boolean("active", true),
		CreatedAt: parsedTime(str("createdAt")),
	}
	if creds, ok := fields["credentials"]; ok && creds != nil {
		if structVal, isStruct := creds.GetKind().(*structpb.Value_StructValue); isStruct {
			cf := structVal.StructValue.GetFields()
			get := func(k string) string {
				if v, ok := cf[k]; ok && v != nil {
					return strings.TrimSpace(v.GetStringValue())
				}
				return ""
			}
			row.KeyHash = get("keyHash")
			row.RegisteredBy = get("registeredBy")
			row.LastUsedAt = parsedTime(get("lastUsedAt"))
		}
	}
	return row
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
