package identity

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// assistant_store.go -- the rows of a connection: the one-time code a person's
// approval issues, the session the code is exchanged for, and the ticket that
// keeps a page's place between two requests.
//
// A person approves an assistant with their passkey on a page that starts no
// session, and the exchange of the code has no caller either. So nothing here
// is scoped to an actor: every construct behind this file is @serverOnly, and
// every call of one stamps internal origin.
//
// The rows hold SHA-256 digests. A code, a ticket or a token in clear is
// refused before it is written.

// DefaultAssistantSessions is how many live connections of one assistant's
// client a person keeps when the client's settings name no limit.
const DefaultAssistantSessions = 5

// ConnectTicketTTL is how long after a touch of their passkey a person can still do
// what they touched it for. A ticket that also shows something may live longer.
const ConnectTicketTTL = 5 * time.Minute

const connectTicketConcept = "v1:identity:connectTicket"

// The refusals of ConsumeConnectTicket, for callers to branch on.
var (
	// ErrConnectTicketNotFound means no ticket has the id.
	ErrConnectTicketNotFound = errors.New("identity.store: connect ticket not found")
	// ErrConnectTicketExpired means the ticket's time is over.
	ErrConnectTicketExpired = errors.New("identity.store: connect ticket expired")
	// ErrConnectTicketAlreadyConsumed means the ticket was used before, or by
	// another request at the same moment.
	ErrConnectTicketAlreadyConsumed = errors.New("identity.store: connect ticket already consumed")
)

// NewAssistantAuthCode is the one-time code an approval issues.
type NewAssistantAuthCode struct {
	CodeId, CodeHash, ClientId, RedirectURI, State, CodeChallenge, CodeChallengeMethod string
	// Account is the one account the person approved, and Resource the address
	// the assistant's tokens will be good for.
	UserId, IdentityId, Account, Resource string
	ExpiresAt                             time.Time
}

// CreateAssistantAuthCode writes the code of an approval. Every field but
// State is required: the exchange has nothing else to go by.
func (s *Store) CreateAssistantAuthCode(ctx context.Context, in NewAssistantAuthCode) error {
	if s == nil || s.Engine == nil {
		return errNoEngine
	}
	if err := checkAssistantRow("assistant auth code", in.CodeHash, in.ExpiresAt,
		rowPart{"CodeId", in.CodeId}, rowPart{"ClientId", in.ClientId}, rowPart{"RedirectURI", in.RedirectURI},
		rowPart{"CodeChallenge", in.CodeChallenge}, rowPart{"CodeChallengeMethod", in.CodeChallengeMethod},
		rowPart{"UserId", in.UserId}, rowPart{"IdentityId", in.IdentityId},
		rowPart{"Account", in.Account}, rowPart{"Resource", in.Resource}); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString(`mutation createAssistantAuthCode(`)
	writeKVString(&b, "codeId", in.CodeId, true)
	writeKVString(&b, "codeHash", in.CodeHash, false)
	writeKVString(&b, "clientId", in.ClientId, false)
	writeKVString(&b, "redirectURI", in.RedirectURI, false)
	writeKVString(&b, "state", in.State, false)
	writeKVString(&b, "codeChallenge", in.CodeChallenge, false)
	writeKVString(&b, "codeChallengeMethod", in.CodeChallengeMethod, false)
	writeKVString(&b, "userId", in.UserId, false)
	writeKVString(&b, "identityId", in.IdentityId, false)
	writeKVString(&b, "account", in.Account, false)
	writeKVString(&b, "resource", in.Resource, false)
	writeKVString(&b, "expiresAt", in.ExpiresAt.UTC().Format(time.RFC3339Nano), false)
	b.WriteString(`)`)
	if _, err := s.Engine.Execute(auth.ContextWithInternalOrigin(ctx), b.String()); err != nil {
		return fmt.Errorf("identity.store: create assistant auth code: %w", err)
	}
	return nil
}

// CreateAssistantSession writes the session of a connection, and keeps the
// person's live sessions of that client within limit by ending the oldest,
// with the reason "replaced". It returns the ids of the sessions it ended,
// also when it then fails. One that somebody else ended at that moment made room
// as well, and is not among them.
//
// THE OLDEST ENDS, where a sign-in past its limit is refused
// (CreateClientAuthSession). An assistant that lost its tokens connects again
// and leaves its old session behind, so a refusal would lock the person out of
// connecting until they had found and ended it.
//
// The count, the ending and the write are one step, under the gate that a
// client's sign-ins take. Two connections made at once cannot both find room,
// and a gate that cannot be taken refuses the connection and ends nothing.
//
// A limit of zero or less is DefaultAssistantSessions: a connection always has
// a limit. in.Source is not read: the row's source is "assistant", which stays a
// value of its own, for connections alone.
func (s *Store) CreateAssistantSession(ctx context.Context, limit int, in NewAuthSession) (replaced []string, err error) {
	if s == nil || s.Engine == nil {
		return nil, errNoEngine
	}
	expiresAt, _ := time.Parse(time.RFC3339Nano, in.ExpiresAt) // zero when it is no time, which is refused
	if err := checkAssistantRow("assistant session", in.TokenHash, expiresAt,
		rowPart{"SessionId", in.SessionId}, rowPart{"Subject", in.Subject}, rowPart{"UserId", in.UserId},
		rowPart{"ClientId", in.ClientId}, rowPart{"Assistant", in.Assistant},
		rowPart{"Account", in.Account}, rowPart{"Resource", in.Resource}); err != nil {
		return nil, err
	}
	// Nobody could go on with a connection that has no refresh token, and it
	// would still count towards the limit.
	if !digestPattern.MatchString(in.RefreshTokenHash) {
		return nil, errors.New("identity.store: assistant session: the hash of its refresh token is not a SHA-256 hex digest")
	}
	// What ends a person's sessions finds some by the subject and some by the
	// user, so a row that named two people would outlive one of the endings.
	if memqlengine.BareShortId(in.Subject) != memqlengine.BareShortId(in.UserId) {
		return nil, errors.New("identity.store: assistant session: Subject and UserId name different people")
	}
	if limit <= 0 {
		limit = DefaultAssistantSessions
	}
	err = s.withSessionLimitGate(ctx, in.ClientId, in.Subject, func(ctx context.Context) error {
		live, err := s.ListAssistantSessions(ctx, in.UserId)
		if err != nil {
			return err
		}
		held := slices.DeleteFunc(live, func(row AuthSessionRow) bool { return row.ClientId != in.ClientId })
		for ; len(held) >= limit; held = held[:len(held)-1] {
			oldest := held[len(held)-1].ID
			ended, err := s.RevokeAuthSession(ctx, oldest, "replaced")
			if err != nil {
				return err
			}
			if ended {
				replaced = append(replaced, memqlengine.BareShortId(oldest))
			}
		}
		return s.createAssistantSessionRow(ctx, in)
	})
	return replaced, err
}

func (s *Store) createAssistantSessionRow(ctx context.Context, in NewAuthSession) error {
	var b strings.Builder
	b.WriteString(`mutation createAssistantAuthSession(`)
	writeKVString(&b, "sessionId", in.SessionId, true)
	writeKVString(&b, "subject", in.Subject, false)
	writeKVString(&b, "tokenHash", in.TokenHash, false)
	writeKVString(&b, "refreshTokenHash", in.RefreshTokenHash, false)
	writeKVString(&b, "userId", in.UserId, false)
	writeKVString(&b, "identityId", in.IdentityId, false)
	writeKVString(&b, "clientLabel", in.ClientLabel, false)
	writeKVString(&b, "expiresAt", in.ExpiresAt, false)
	writeKVString(&b, "clientId", in.ClientId, false)
	writeKVString(&b, "assistant", in.Assistant, false)
	writeKVString(&b, "account", in.Account, false)
	writeKVString(&b, "resource", in.Resource, false)
	b.WriteString(`)`)
	if _, err := s.Engine.Execute(auth.ContextWithInternalOrigin(ctx), b.String()); err != nil {
		return fmt.Errorf("identity.store: create assistant session: %w", err)
	}
	return nil
}

// ListAssistantSessions returns the person's live connections, of every
// client, the latest connected first. The person's own sign-ins are not among
// them.
//
// Read fresh, for liveClientSessions's reason: a connection another process
// just made or ended must count.
func (s *Store) ListAssistantSessions(ctx context.Context, userId string) ([]AuthSessionRow, error) {
	if strings.TrimSpace(userId) == "" {
		return nil, nil
	}
	query := fmt.Sprintf(`query assistantSessionsForUser(userId: %s)`, dslJSONString(userId))
	nodes, err := s.executeAndExtractEveryPage(auth.ContextWithInternalOrigin(memqlengine.ContextWithFreshRead(ctx)), query)
	if err != nil {
		return nil, fmt.Errorf("identity.store: list assistant sessions: %w", err)
	}
	rows := make([]AuthSessionRow, 0, len(nodes))
	for _, node := range nodes {
		if row := authSessionRowFromNode(node); row != nil {
			rows = append(rows, *row)
		}
	}
	return rows, nil
}

// ConnectTicketRow projects a v1:identity:connectTicket row. A ticket carries
// the passkey's answer from one request of a page to the next.
type ConnectTicketRow struct {
	// Purpose is "connect" for a ticket that finishes one authorization
	// request, "connections" for one that lets the person end their
	// connections, and "master-key" for one that lets an owner replace the
	// instance's master key. Only the first names a client and the parts of a
	// request.
	ID, TicketHash, Purpose                                                    string
	ClientId, RedirectURI, State, CodeChallenge, CodeChallengeMethod, Resource string
	UserId, IdentityId                                                         string
	ExpiresAt, ConsumedAt                                                      time.Time // ConsumedAt is zero until the ticket is used
}

// CreateConnectTicket writes a new ticket. Its ConsumedAt is not read: a new
// ticket is unused.
//
// A "connect" ticket holds the whole request it finishes, all but the state,
// which a request need not carry. One with a part missing would let the person
// approve what no code can then be made from.
func (s *Store) CreateConnectTicket(ctx context.Context, row ConnectTicketRow) error {
	if s == nil || s.Engine == nil {
		return errNoEngine
	}
	required := []rowPart{{"ID", row.ID}, {"Purpose", row.Purpose}, {"UserId", row.UserId}, {"IdentityId", row.IdentityId}}
	if row.Purpose == "connect" {
		required = append(required, rowPart{"ClientId", row.ClientId}, rowPart{"RedirectURI", row.RedirectURI},
			rowPart{"CodeChallenge", row.CodeChallenge}, rowPart{"CodeChallengeMethod", row.CodeChallengeMethod},
			rowPart{"Resource", row.Resource})
	}
	if err := checkAssistantRow("connect ticket", row.TicketHash, row.ExpiresAt, required...); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString(`mutation createConnectTicket(`)
	writeKVString(&b, "ticketId", row.ID, true)
	writeKVString(&b, "ticketHash", row.TicketHash, false)
	writeKVString(&b, "purpose", row.Purpose, false)
	writeKVString(&b, "clientId", row.ClientId, false)
	writeKVString(&b, "redirectURI", row.RedirectURI, false)
	writeKVString(&b, "state", row.State, false)
	writeKVString(&b, "codeChallenge", row.CodeChallenge, false)
	writeKVString(&b, "codeChallengeMethod", row.CodeChallengeMethod, false)
	writeKVString(&b, "resource", row.Resource, false)
	writeKVString(&b, "userId", row.UserId, false)
	writeKVString(&b, "identityId", row.IdentityId, false)
	writeKVString(&b, "expiresAt", row.ExpiresAt.UTC().Format(time.RFC3339Nano), false)
	b.WriteString(`)`)
	if _, err := s.Engine.Execute(auth.ContextWithInternalOrigin(ctx), b.String()); err != nil {
		return fmt.Errorf("identity.store: create connect ticket: %w", err)
	}
	return nil
}

// LookupConnectTicket returns the ticket with the given hash, or nil if none
// has it. It returns a used or expired ticket too, so the caller checks its
// purpose, its expiry and its use before going by what it says.
func (s *Store) LookupConnectTicket(ctx context.Context, ticketHash string) (*ConnectTicketRow, error) {
	node, err := s.readConnectTicket(ctx, `query connectTicketByHash(ticketHash: `+dslJSONString(ticketHash)+`)`)
	if err != nil {
		return nil, fmt.Errorf("identity.store: lookup connect ticket: %w", err)
	}
	return connectTicketRowFromNode(node), nil
}

// ConsumeConnectTicket marks a ticket used, EXACTLY ONCE. Of any number of
// callers one gets nil; the others get ErrConnectTicketAlreadyConsumed. An
// expired ticket is refused with ErrConnectTicketExpired.
//
// The fence is what makes it once. The engine writes only if the row is still
// the version read here, checked in the write's own transaction, and using a
// ticket is the only change a ticket ever sees. So a row that moved was used.
func (s *Store) ConsumeConnectTicket(ctx context.Context, id string) error {
	node, err := s.readConnectTicket(ctx, `query connectTicketById(ticketId: `+dslJSONString(id)+`)`)
	if err != nil {
		return fmt.Errorf("identity.store: consume connect ticket: read: %w", err)
	}
	row, version := connectTicketRowFromNode(node), rowVersion(node)
	switch {
	case row == nil:
		return ErrConnectTicketNotFound
	case !row.ConsumedAt.IsZero():
		return ErrConnectTicketAlreadyConsumed
	case !time.Now().Before(row.ExpiresAt):
		return ErrConnectTicketExpired
	case version.IsZero():
		return errors.New("identity.store: consume connect ticket: the row carries no version to fence on")
	}
	_, err = s.Engine.Execute(
		auth.ContextWithInternalOrigin(memqlengine.ContextWithRowVersionFence(ctx, connectTicketConcept, row.ID, version)),
		`mutation consumeConnectTicket(ticketId: `+dslJSONString(row.ID)+`)`)
	if memqlengine.IsRowVersionChanged(err) {
		return ErrConnectTicketAlreadyConsumed
	}
	if err != nil {
		return fmt.Errorf("identity.store: consume connect ticket: %w", err)
	}
	return nil
}

// readConnectTicket reads one ticket, fresh, or nil when there is none. The
// concept leaves its rows to its two queries, which are @serverOnly, so the read
// says that the server makes it and needs nobody to make it for.
func (s *Store) readConnectTicket(ctx context.Context, query string) (*memqlv1.MemoryNode, error) {
	nodes, err := s.executeAndExtractInternal(memqlengine.ContextWithFreshRead(ctx), query)
	if err != nil || len(nodes) == 0 {
		return nil, err
	}
	return nodes[0], nil
}

func connectTicketRowFromNode(node *memqlv1.MemoryNode) *ConnectTicketRow {
	if node == nil {
		return nil
	}
	g := newFieldGetter(node)
	return &ConnectTicketRow{
		ID:          firstNonEmpty(g.str("id"), node.GetId()),
		TicketHash:  g.str("ticketHash"),
		Purpose:     g.str("purpose"),
		ClientId:    g.str("clientId"),
		RedirectURI: g.str("redirectURI"),
		// The assistant compares the state it gets back with the one it sent, so
		// it is read as it is, and not trimmed like the rest.
		State:               node.GetPayload().GetFields()["state"].GetStringValue(),
		CodeChallenge:       g.str("codeChallenge"),
		CodeChallengeMethod: g.str("codeChallengeMethod"),
		Resource:            g.str("resource"),
		UserId:              g.str("userId"),
		IdentityId:          g.str("identityId"),
		ExpiresAt:           g.time("expiresAt"),
		ConsumedAt:          g.time("consumedAt"),
	}
}

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// rowPart is one named field of a row about to be written.
type rowPart struct{ name, value string }

// checkAssistantRow refuses a row with a required part empty, a row that would
// never expire, and one whose hash is not a digest as HashSessionToken returns
// it, which a secret passed in clear is not. The refusal does not repeat the
// value. The mutations check none of this: a required argument there has to be
// passed, and may be empty.
func checkAssistantRow(row, hash string, expiresAt time.Time, required ...rowPart) error {
	for _, p := range required {
		if strings.TrimSpace(p.value) == "" {
			return fmt.Errorf("identity.store: %s: %s required", row, p.name)
		}
	}
	if !digestPattern.MatchString(hash) {
		return fmt.Errorf("identity.store: %s: its hash is not a SHA-256 hex digest", row)
	}
	if expiresAt.IsZero() {
		return fmt.Errorf("identity.store: %s: ExpiresAt names no time", row)
	}
	return nil
}
