package magiclink

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"math/big"
	"time"

	"github.com/MemQL/Engine/component/identity"
)

// BrowserPending only describes a cookie on the requesting browser. It must
// not disclose whether the submitted address received email or has an account.
func BrowserPending(nonce string) bool { return browserBinding.MatchString(nonce) }

// BrowserLetterID is the public id of the letter that a cookie is for, and "" when it is for
// none. It is made with the cookie, before anybody looks the address up.
func BrowserLetterID(nonce string) string {
	if !BrowserPending(nonce) {
		return ""
	}
	return nonce[44:]
}

func (v *Verifier) TransferEnabled() bool {
	return v != nil && v.Store != nil && v.Store.DirectDB != nil && v.Store.DirectDB() != nil && !v.Cfg.LocalPasskeyOnly()
}

// A code has no authority outside this request. The browser must independently
// prove possession of its high-entropy binding before an attempt is made.
func codeHash(row *identity.MagicLinkRow, code string) string {
	return HashMagicLinkToken("browser-transfer-v1\x00" + row.ID + "\x00" + row.BindingHash + "\x00" + code)
}

// GenerateBrowserCode is an explicit mailbox action. It never approves a
// login or returns a cookie. Each replacement invalidates the previous code
// without buying new guesses or extending the link's lifetime.
func (v *Verifier) GenerateBrowserCode(ctx context.Context, origin, token, nonce, ip, agent string) (string, int, error) {
	return v.generateCode(ctx, origin, token, nonce, ip, agent, false)
}

// letterElsewhere is the row of a link that is good and was asked for in another browser.
func (v *Verifier) letterElsewhere(ctx context.Context, origin, token, nonce, ip, agent string, asks bool) (*identity.MagicLinkRow, error) {
	if len(token) != 43 {
		return nil, ErrInvalidToken
	}
	row, err := v.Inspect(ctx, token, ip, agent)
	if err != nil || row == nil || row.ID == "" || !row.HasBinding() || row.InvitationId != "" || !row.ExpiresAt.After(time.Now()) ||
		subtle.ConstantTimeCompare([]byte(row.BindingHash), []byte(HashBindingNonce(nonce))) == 1 {
		return nil, ErrInvalidToken
	}
	asked := askedIn(row)
	user, err := v.Store.LookupUserByEmail(ctx, row.Email)
	if err != nil || !currentUser(user, row.Email) || (asked != "") != asks || row.OAuthCtxJSON != letterContext(user, origin, asked) {
		return nil, ErrInvalidToken
	}
	return row, nil
}

func (v *Verifier) generateCode(ctx context.Context, origin, token, nonce, ip, agent string, asks bool) (string, int, error) {
	if !v.TransferEnabled() {
		return "", 0, ErrInvalidToken
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	row, err := v.letterElsewhere(ctx, origin, token, nonce, ip, agent, asks)
	if err != nil {
		return "", 0, err
	}
	n, err := rand.Int(rand.Reader, big.NewInt(100000000))
	if err != nil {
		return "", 0, err
	}
	code := fmt.Sprintf("%08d", n.Int64())
	var seconds int
	db := v.Store.DirectDB()
	if db == nil {
		return "", 0, ErrInvalidToken
	}
	err = db.QueryRowContext(ctx, `WITH stale AS (
   SELECT request_id FROM identity_email_transfers WHERE expires_at<now()-interval '10 minutes' AND request_id<>$1
   ORDER BY expires_at LIMIT 128 FOR UPDATE SKIP LOCKED
 ), cleaned AS (
   DELETE FROM identity_email_transfers WHERE request_id IN(SELECT request_id FROM stale)
 )
 INSERT INTO identity_email_transfers AS t(request_id,code_hash,remaining,expires_at)
 VALUES($1,$2,5,least($3::timestamptz,now()+interval '5 minutes'))
 ON CONFLICT(request_id) DO UPDATE SET code_hash=excluded.code_hash,expires_at=excluded.expires_at
 WHERE t.remaining>0
 RETURNING floor(extract(epoch FROM (expires_at-now())))::integer`, row.ID, codeHash(row, code), row.ExpiresAt).Scan(&seconds)
	if err != nil || seconds <= 0 {
		return "", 0, ErrInvalidToken
	}
	return code, seconds, nil
}

// RedeemBrowserCode uses a shared database row for the attempt budget. The
// successful guess closes the code atomically. The link and the code then
// compete for the same single-use request before a browser session can start.
func (v *Verifier) RedeemBrowserCode(ctx context.Context, origin, code, nonce, ip string) (*identity.UserRow, error) {
	user, _, err := v.redeemCode(ctx, origin, code, nonce, ip, false)
	return user, err
}

func (v *Verifier) redeemCode(ctx context.Context, origin, code, nonce, ip string, asks bool) (_ *identity.UserRow, asked string, _ error) {
	if !v.TransferEnabled() || !BrowserPending(nonce) || len(code) != 8 {
		return nil, "", ErrInvalidToken
	}
	for _, ch := range code {
		if ch < '0' || ch > '9' {
			return nil, "", ErrInvalidToken
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Whatever is wrong, the database is asked the same three things. Otherwise the time that a
	// wrong code takes would say whether a letter had gone out, and so whose address it was.
	row, err := v.Store.LookupMagicLinkById(ctx, nonce[44:])
	if err != nil || row == nil {
		row = &identity.MagicLinkRow{}
	}
	asked = askedIn(row)
	user, err := v.Store.LookupUserByEmail(ctx, cmp.Or(row.Email, "nobody"))
	request := row.ID
	if err != nil || (asked != "") != asks || !letterAllowed(row, user, origin, asked, nonce) {
		request = "" // no request has this id
	}
	db := v.Store.DirectDB()
	if db == nil {
		return nil, "", ErrInvalidToken
	}
	var accepted bool
	err = db.QueryRowContext(ctx, `UPDATE identity_email_transfers SET remaining=CASE WHEN code_hash=$2 THEN 0 ELSE remaining-1 END
   WHERE request_id=$1 AND remaining>0 AND expires_at>clock_timestamp() RETURNING code_hash=$2`, request, codeHash(row, code)).Scan(&accepted)
	if err != nil || !accepted {
		return nil, "", ErrInvalidToken
	}
	user, err = v.finishBrowserRequest(ctx, row, origin, asked, nonce, ip)
	return user, asked, err
}
