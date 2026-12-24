package identity

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"hash/fnv"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// session_limit.go -- a registered client's limit on the live sessions one
// person holds in it.
//
// The number is the client's (RegisteredClient.MaxActiveSessions); the engine
// keeps the number it is given and knows nothing of what the client is. The
// issuer counts the person's live sessions in the client and writes the new
// one only while there are fewer, and the count and the write are one step
// across identity processes: both run under a database lock keyed by the
// client and the person, so two sign-ins racing for the last slot on two
// servers cannot both get a session.
//
// A refresh continues a session and never comes here (RotateAuthSession
// writes no row), so it keeps its id and takes no slot; a new tab presents the
// session it already has.

// ErrSessionLimitReached refuses a new session: the client already holds as
// many live sessions for the person as it allows. Only the new sign-in is
// refused; the sessions that hold the slots go on.
var ErrSessionLimitReached = errors.New("identity: the client's session limit is reached")

// errNoSessionLimitGate refuses a sign-in whose limit cannot be held.
var errNoSessionLimitGate = errors.New("identity.store: the client has a session limit, and this identity service has no direct database handle to hold it with")

// NewAuthSession is one session row as a sign-in writes it.
type NewAuthSession struct {
	SessionId   string
	Subject     string
	TokenHash   string
	Source      string
	UserId      string
	IdentityId  string
	ClientLabel string
	ExpiresAt   string
	// RefreshTokenHash is the digest of the session's first refresh token. It
	// is written with the session, so a session is never there without the
	// token that goes on with it.
	RefreshTokenHash string
	// ClientId is the registered client a token grant issued the session
	// to. Empty for the first-party cookie, which no client holds.
	ClientId string
	// Assistant, Account and Resource make the session a connection: the
	// assistant's label, the one account it works in and the address its
	// tokens are good for. Only CreateAssistantSession writes them.
	Assistant string
	Account   string
	Resource  string
}

// sessionLimitLockClass is the first key of the gate's two-key advisory lock,
// distinct from every other lock class of the engine. 0x534C4D54 spells SLMT.
const sessionLimitLockClass int32 = 0x534C4D54

// sessionLimitGateTimeout bounds the wait for the gate. A sign-in that cannot
// take it in time fails; it is not admitted unchecked.
const sessionLimitGateTimeout = 5 * time.Second

// sessionLimitWriteTimeout bounds the count and the write under the gate.
const sessionLimitWriteTimeout = 10 * time.Second

// CreateClientAuthSession writes the row of a session a sign-in issued,
// unless the client already holds limit live sessions for the person, in
// which case it answers ErrSessionLimitReached and writes nothing.
//
// A limit of zero or less is no limit: the row is written as it always was,
// and no gate is taken. A limit is held or the sign-in fails: without the gate
// the count and the write would not be one step, so a gate that cannot be
// taken refuses the sign-in rather than skipping the count.
func (s *Store) CreateClientAuthSession(ctx context.Context, limit int, in NewAuthSession) error {
	if limit <= 0 {
		return s.createAuthSessionRow(ctx, in)
	}
	if strings.TrimSpace(in.ClientId) == "" || strings.TrimSpace(in.Subject) == "" {
		return errors.New("identity.store: a session limit counts one client's sessions of one person, and this session names no client or no person")
	}
	return s.withSessionLimitGate(ctx, in.ClientId, in.Subject, func(ctx context.Context) error {
		live, err := s.liveClientSessions(ctx, in.ClientId, in.Subject)
		if err != nil {
			return err
		}
		if live >= limit {
			return ErrSessionLimitReached
		}
		return s.createAuthSessionRow(ctx, in)
	})
}

// withSessionLimitGate runs fn holding the advisory lock of one client and one
// person, on a dedicated connection of the direct handle: a transaction-mode
// pooler would drop a session-scoped lock between statements (Store.DirectDB).
//
// fn runs on a context its caller's cancellation does not reach, so a sign-in
// abandoned mid-way cannot free the lock while its write is still in
// flight. A connection whose lock or unlock failed is discarded, never pooled,
// so the lock cannot outlive the call on a pooled connection.
func (s *Store) withSessionLimitGate(ctx context.Context, clientId, subject string, fn func(context.Context) error) error {
	if s == nil || s.DirectDB == nil {
		return errNoSessionLimitGate
	}
	db := s.DirectDB()
	if db == nil {
		return errNoSessionLimitGate
	}
	lockCtx, cancel := context.WithTimeout(ctx, sessionLimitGateTimeout)
	defer cancel()
	conn, err := db.Conn(lockCtx)
	if err != nil {
		return fmt.Errorf("identity.store: session limit gate: %w", err)
	}
	defer func() { _ = conn.Close() }()

	key := sessionLimitKey(clientId, subject)
	if _, err := conn.ExecContext(lockCtx, "SELECT pg_advisory_lock($1, $2)", sessionLimitLockClass, key); err != nil {
		discardConn(conn)
		return fmt.Errorf("identity.store: session limit gate: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), sessionLimitGateTimeout)
		defer cancel()
		if _, err := conn.ExecContext(unlockCtx, "SELECT pg_advisory_unlock($1, $2)", sessionLimitLockClass, key); err != nil {
			s.warn("identity.store: session limit gate unlock failed; its connection is dropped", "error", err.Error())
			discardConn(conn)
		}
	}()

	work, cancelWork := context.WithTimeout(context.WithoutCancel(ctx), sessionLimitWriteTimeout)
	defer cancelWork()
	return fn(work)
}

// discardConn closes conn's connection instead of returning it to the pool;
// driver.ErrBadConn from Raw is how database/sql is told to. The server ends
// the connection's session, and every lock the session held with it.
func discardConn(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
}

// sessionLimitKey is the gate's second key: one client and one person, the
// person in either spelling. Two pairs that hash alike share a gate, which
// serialises them and changes nothing else.
func sessionLimitKey(clientId, subject string) int32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(clientId))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(memqlengine.BareShortId(subject)))
	return int32(h.Sum32())
}

// liveClientSessions counts the live sessions the client holds for the
// person, read fresh: a cached read could miss the session another process
// wrote a moment ago, which is the race the gate closes.
func (s *Store) liveClientSessions(ctx context.Context, clientId, subject string) (int, error) {
	query := fmt.Sprintf(`query liveAuthSessionsForClientSystem(clientId: %s, subject: %s)`,
		dslJSONString(clientId), dslJSONString(subject))
	// INTERNAL ORIGIN, STAMPED HERE: the read is @serverOnly, and the check
	// that a @serverOnly caller stamps it reads the stamp per file.
	nodes, err := s.executeAndExtractEveryPage(auth.ContextWithInternalOrigin(memqlengine.ContextWithFreshRead(ctx)), query)
	if err != nil {
		return 0, fmt.Errorf("identity.store: count a client's live sessions: %w", err)
	}
	return len(nodes), nil
}

// createAuthSessionRow writes one session row. Optional fields are always
// passed, empty by default, for CreateAuthSession's reason.
func (s *Store) createAuthSessionRow(ctx context.Context, in NewAuthSession) error {
	var b strings.Builder
	b.WriteString(`mutation createAuthSession(`)
	writeKVString(&b, "sessionId", in.SessionId, true)
	writeKVString(&b, "subject", in.Subject, false)
	writeKVString(&b, "tokenHash", in.TokenHash, false)
	writeKVString(&b, "refreshTokenHash", in.RefreshTokenHash, false)
	writeKVString(&b, "source", in.Source, false)
	writeKVString(&b, "userId", in.UserId, false)
	writeKVString(&b, "identityId", in.IdentityId, false)
	writeKVString(&b, "clientLabel", in.ClientLabel, false)
	writeKVString(&b, "expiresAt", in.ExpiresAt, false)
	writeKVString(&b, "clientId", in.ClientId, false)
	b.WriteString(`)`)
	if _, err := s.Engine.Execute(auth.ContextWithInternalOrigin(ctx), b.String()); err != nil {
		return fmt.Errorf("identity.store: create auth session: %w", err)
	}
	return nil
}
