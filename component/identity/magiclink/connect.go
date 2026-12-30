package magiclink

import (
	"context"
	"encoding/json"

	"github.com/MemQL/Engine/component/identity"
)

// connect.go -- the letter of the connect page (component/identity/http, connect_letter.go).
//
// It is the letter of the shell but for two things: its link leads to ConnectLetterPath on the
// sign-in node, and its row holds the request that was begun when it was asked for. Neither
// letter is taken in the place of the other.

// ConnectLetterPath is the page of the sign-in node that such a letter opens.
const ConnectLetterPath = "/authorize/letter"

// askedIn is the request that a letter goes on with, and "" for a letter of the shell.
func askedIn(row *identity.MagicLinkRow) string {
	var holds struct{ Asked string }
	if json.Unmarshal([]byte(row.OAuthCtxJSON), &holds) != nil {
		return ""
	}
	return holds.Asked
}

// QueueConnect is QueueBrowser for the connect page of the sign-in node at origin. asked is
// the request that the page was drawn for, as it was checked. It is not empty.
func (i *Issuer) QueueConnect(ctx context.Context, origin, asked, email, ip, agent string) (string, error) {
	if asked == "" {
		return "", ErrInvalidToken
	}
	return i.queue(ctx, func(work context.Context, nonce, id string) {
		_, _ = i.requestLetter(work, origin, ConnectLetterPath, asked, email, ip, agent, nonce, id)
	})
}

// FinishConnect is FinishBrowser for such a letter. It answers the request too.
func (v *Verifier) FinishConnect(ctx context.Context, origin, token, nonce, ip, agent string) (*identity.UserRow, string, error) {
	return v.finishLetter(ctx, origin, token, nonce, ip, agent, true)
}

// ConnectElsewhere says whether the link of such a letter is good and was asked for in
// another browser than the one with this nonce.
func (v *Verifier) ConnectElsewhere(ctx context.Context, origin, token, nonce, ip, agent string) bool {
	_, err := v.letterElsewhere(ctx, origin, token, nonce, ip, agent, true)
	return err == nil
}

// ConnectCode is GenerateBrowserCode for such a letter, and RedeemConnectCode takes the code
// in the browser that asked for the letter.
func (v *Verifier) ConnectCode(ctx context.Context, origin, token, nonce, ip, agent string) (string, int, error) {
	return v.generateCode(ctx, origin, token, nonce, ip, agent, true)
}

func (v *Verifier) RedeemConnectCode(ctx context.Context, origin, code, nonce, ip string) (*identity.UserRow, string, error) {
	return v.redeemCode(ctx, origin, code, nonce, ip, true)
}
