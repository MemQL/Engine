package magiclink

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/identity"
	memqlengine "github.com/MemQL/Engine/component/memql"
)

// Only the first-party browser can spend this purpose. It never provisions
// a user, accepts an invitation or issues a code for an OAuth client.
func browserContext(u *identity.UserRow, origin string) string {
	return letterContext(u, origin, "")
}

// letterContext is what a letter is for: the page that it was asked for on, its person as
// they were then, and on the connect page the request that it goes on with (connect.go).
func letterContext(u *identity.UserRow, origin, asked string) string {
	b, _ := json.Marshal(struct {
		Browser, User string
		Epoch         int64
		Asked         string `json:",omitempty"`
	}{origin, u.ID, u.RevocationEpoch, asked})
	return string(b)
}
func currentUser(u *identity.UserRow, email string) bool {
	return u != nil && u.ID != "" && u.Active && !u.PasskeyOnly() && strings.EqualFold(u.PrimaryEmail, email)
}
func browserAllowed(r *identity.MagicLinkRow, u *identity.UserRow, origin, nonce string) bool {
	return letterAllowed(r, u, origin, "", nonce)
}
func letterAllowed(r *identity.MagicLinkRow, u *identity.UserRow, origin, asked, nonce string) bool {
	return r != nil && r.HasBinding() && nonce != "" && r.InvitationId == "" && r.ConsumedAt.IsZero() && time.Now().Before(r.ExpiresAt) &&
		currentUser(u, r.Email) && r.OAuthCtxJSON == letterContext(u, origin, asked) &&
		subtle.ConstantTimeCompare([]byte(HashBindingNonce(nonce)), []byte(r.BindingHash)) == 1
}

// Only the root or one simple app name can follow the configured origin.
var browserPath = regexp.MustCompile(`^/([a-z][a-z0-9-]{0,40})?$`)

func BrowserPathAllowed(path string) bool { return browserPath.MatchString(path) }

func (i *Issuer) requestBrowser(ctx context.Context, origin, path, email, ip, agent, nonce, id string) (IssueResult, error) {
	if !BrowserPathAllowed(path) {
		return IssueResult{}, ErrInvalidToken
	}
	return i.requestLetter(ctx, origin, path, "", email, ip, agent, nonce, id)
}

// requestLetter sends the letter of a sign-in in the browser, if the address may have one.
func (i *Issuer) requestLetter(ctx context.Context, origin, path, asked, email, ip, agent, nonce, id string) (IssueResult, error) {
	var out IssueResult
	if i.Cfg.LocalPasskeyOnly() || i.Sender == nil || i.IsBootstrapped == nil || !i.IsBootstrapped(ctx) || !mailbox(email) {
		return out, ErrInvalidToken
	}
	user, err := i.Store.LookupUserByEmail(ctx, email)
	if err != nil || !currentUser(user, email) {
		return out, ErrInvalidToken
	}
	plain, digest, err := newMagicLinkToken()
	if err != nil {
		return out, err
	}
	binding := HashBindingNonce(nonce)
	ttl := i.Cfg.MagicLinkTTL
	if ttl <= 0 || ttl > 10*time.Minute {
		ttl = 10 * time.Minute
	}
	expires := time.Now().UTC().Add(ttl)
	if err := i.Store.CreateMagicLinkRequest(ctx, id, email, digest, expires.Format(time.RFC3339Nano), ip, agent, letterContext(user, origin, asked), "", binding); err != nil {
		return out, err
	}
	err = i.Sender.SendMagicLink(ctx, letterOf(email, origin+path, plain, asked, ttl))
	ev := identity.AuditEvent{Category: identity.AuditCategoryAuth, Action: "magic_link_issued", TargetId: id, TargetType: "magicLinkRequest", Outcome: identity.AuditOutcomeSuccess}
	if err != nil {
		ev.Outcome = identity.AuditOutcomeFailure
		ev.FailureReason = "delivery_failed"
	}
	i.audit(ctx, ev)
	if err != nil {
		return out, errors.New("email delivery unavailable")
	}
	return IssueResult{BindingNonce: nonce, RequestId: id, ExpiresAt: expires}, nil
}

func (v *Verifier) FinishBrowser(ctx context.Context, origin, token, nonce, ip, agent string) (*identity.UserRow, error) {
	user, _, err := v.finishLetter(ctx, origin, token, nonce, ip, agent, false)
	return user, err
}

// finishLetter takes the letter that somebody follows in the browser that asked for it. asks
// is whether it has to be one of the connect page, and asked the request that it goes on with.
func (v *Verifier) finishLetter(ctx context.Context, origin, token, nonce, ip, agent string, asks bool) (_ *identity.UserRow, asked string, _ error) {
	if v.Cfg.LocalPasskeyOnly() || len(token) != 43 || !browserBinding.MatchString(nonce) {
		return nil, "", ErrInvalidToken
	}
	row, err := v.Inspect(ctx, token, ip, agent)
	if err != nil || row == nil || row.ID == "" {
		return nil, "", ErrInvalidToken
	}
	if asked = askedIn(row); (asked != "") != asks {
		return nil, "", ErrInvalidToken
	}
	user, err := v.Store.LookupUserByEmail(ctx, row.Email)
	if err != nil || !letterAllowed(row, user, origin, asked, nonce) {
		return nil, "", ErrInvalidToken
	}
	user, err = v.finishBrowserRequest(ctx, row, origin, asked, nonce, ip)
	return user, asked, err
}

func (v *Verifier) finishBrowserRequest(ctx context.Context, row *identity.MagicLinkRow, origin, asked, nonce, ip string) (*identity.UserRow, error) {
	if !time.Now().Before(row.ExpiresAt) {
		return nil, ErrInvalidToken
	}
	if err := v.Store.ConsumeMagicLinkRequest(ctx, row.ID, ip); err != nil {
		return nil, ErrInvalidToken
	}
	// The letter is used up from here on. A failure is not ErrInvalidToken: the caller has to
	// tell it from a letter or code that is wrong, which may be tried again.
	user, err := v.Store.LookupUserByEmail(ctx, row.Email)
	if err != nil {
		return nil, err
	}
	if !letterAllowed(row, user, origin, asked, nonce) {
		return nil, ErrInvalidToken
	}
	if err := v.callOffRecovery(ctx, user, ip, ""); err != nil {
		return nil, err
	}
	// Whoever followed the letter has shown the address. Before there is a session, all
	// that was before it ends for somebody whom only a link had let in.
	return v.Store.AddressShown(ctx, user, memqlengine.AddressShownBy{Address: row.Email, How: "letter", SourceIP: ip})
}

// callOffRecovery stops what waits for a recovery key of somebody who comes in by a letter
// (identity.Store.CallOffRecovery).
func (v *Verifier) callOffRecovery(ctx context.Context, user *identity.UserRow, ip, agent string) error {
	return v.Store.CallOffRecovery(ctx, memqlengine.RecoverySignIn{Person: user.ID, How: "letter", Now: time.Now(), SourceIP: ip, UserAgent: agent})
}

// The entire cookie is bound to the request. Knowing the public request
// identifier alone cannot cancel it or complete it.
var browserBinding = regexp.MustCompile(`^[a-zA-Z0-9_-]{43}\.[a-f0-9-]{36}$`)

// CancelBrowser spends a delivered link under the same lock as completion.
// The caller also drops the cookie if no request exists yet.
func (v *Verifier) CancelBrowser(ctx context.Context, origin, binding, ip string) {
	if !browserBinding.MatchString(binding) {
		return
	}
	row, err := v.Store.LookupMagicLinkById(ctx, binding[44:])
	if err != nil || row == nil || row.ID == "" {
		return
	}
	var purpose struct{ Browser string }
	if json.Unmarshal([]byte(row.OAuthCtxJSON), &purpose) != nil || purpose.Browser != origin ||
		subtle.ConstantTimeCompare([]byte(HashBindingNonce(binding)), []byte(row.BindingHash)) != 1 {
		return
	}
	_ = v.Store.ConsumeMagicLinkRequest(ctx, row.ID, ip)
}

// Separate the response time from lookup and delivery. Even a request
// that cannot receive mail replaces the browser binding with a fresh one.
var sending = make(chan struct{}, 16)

func (i *Issuer) QueueBrowser(ctx context.Context, origin, path, email, ip, agent string) (string, error) {
	return i.queue(ctx, func(work context.Context, nonce, id string) {
		_, _ = i.requestBrowser(work, origin, path, email, ip, agent, nonce, id)
	})
}

// queue answers with the browser binding of a letter, and has send write it afterwards.
func (i *Issuer) queue(ctx context.Context, send func(work context.Context, nonce, id string)) (string, error) {
	nonce, _, err := newBindingNonce()
	if err != nil {
		return "", err
	}
	id := identity.NewRequestId()
	nonce += "." + id
	select {
	case sending <- struct{}{}:
	default:
		return "", errors.New("delivery queue busy")
	}
	go func() {
		defer func() { <-sending }()
		work, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		send(work, nonce, id)
	}()
	return nonce, nil
}
