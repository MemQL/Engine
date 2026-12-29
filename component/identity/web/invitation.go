package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
	"github.com/MemQL/Engine/component/identity/abuse"
	"github.com/MemQL/Engine/component/identity/invitation"
	"github.com/MemQL/Engine/component/identity/webauthn"
)

// Invitations reads what the link of an invitation offers (invitation.Page).
type Invitations interface {
	Read(ctx context.Context, code string) (*invitation.Offer, error)
}

// invitationPage is what the page of an invitation shows, and Code is what it hands to its
// script. Without an offer the link lets nobody in.
type invitationPage struct {
	Instance  string
	Code      string
	InvitedBy string
	Account   string
	As        string
	Roles     []string
	Email     string
	Until     time.Time
	SignIn    string // where its person signs in afterwards, "" when nothing says where
	ByEmail   bool   // whether a letter signs somebody in there who has no passkey
}

// SignInHost is the host that SignIn names, for the person to read.
func (p invitationPage) SignInHost() string { return strings.TrimPrefix(p.SignIn, "https://") }

// invitedAs is what the page calls a role in an account. Nobody becomes an owner by a link.
var invitedAs = map[auth.AccountRole]string{
	auth.AccountDeveloper: "a developer",
	auth.AccountAdmin:     "an admin",
	auth.AccountMember:    "a member",
	auth.AccountViewer:    "a viewer",
}

// longestAccount is how much of an account's name the page shows. It is one line on a phone,
// or two.
const longestAccount = 60

// accountInvited is an account's name as the page shows it.
func accountInvited(name string) string {
	shown := []rune(identity.NameInQuotes(name))
	if len(shown) <= longestAccount {
		return string(shown)
	}
	return strings.TrimSpace(string(shown[:longestAccount])) + "…"
}

// signInAt is where people of the instance sign in with a browser: at its shell, or else
// where its letters lead, as far as the settings let that page call this node. byEmail is
// whether the letters lead there.
func (s *Server) signInAt() (origin string, byEmail bool) {
	for _, origin := range []string{s.Cfg.ShellOrigin(), s.EmailSignInAt} {
		if origin != "" && slices.Contains(s.Cfg.CORSAllowedOrigins, origin) {
			return origin, origin == s.EmailSignInAt
		}
	}
	return "", false
}

// invitationsPerHour is how many links one network address may open.
const invitationsPerHour = 300

// invitationHandler answers GET /invitation?code=<code> with who invites whom, into which
// account and as what, before anything is accepted. "Accept" is answered in
// component/identity/http, invitation.go.
//
// OPENING IT CHANGES NOTHING, so a mail program that opens links ahead uses nothing up.
// Whoever has the link reads the page. Every link that lets nobody in gets the same answer,
// and the reason is in no log line either: the address would be beside it.
func (s *Server) invitationHandler() http.HandlerFunc {
	limiter := abuse.NewIPRateLimiter(invitationsPerHour, s.Logger)
	return func(w http.ResponseWriter, r *http.Request) {
		// As on the page of a request: nobody else holds this tab.
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		// Its link names the issuer's host, and the passkey that is made here belongs to it.
		if !webauthn.OnHost(webauthn.SignInOrigin(s.Cfg.BaseURL, ""), r.Host) {
			http.NotFound(w, r)
			return
		}
		if allowed, retryAfter := limiter.AllowRequest(r); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			s.render(w, r, http.StatusTooManyRequests, "ended", endedPage{Instance: s.instanceName(), Says: "There were too many attempts.", Then: "Please try again later."})
			return
		}
		page := invitationPage{Instance: s.instanceName()}
		page.SignIn, page.ByEmail = s.signInAt()
		code := r.URL.Query().Get("code")
		offer, err := s.Invitations.Read(r.Context(), code)
		if errors.Is(err, invitation.ErrNotRedeemable) {
			s.render(w, r, http.StatusNotFound, "invitation-over", page)
			return
		}
		if err == nil && invitedAs[offer.Role] == "" {
			err = errors.New("the page has no words for the role " + string(offer.Role))
		}
		if err != nil {
			s.failOnReading(w, r, "the invitation cannot be read", err)
			return
		}
		// Others chose these names. The page has them in quotation marks, and an address whole:
		// its end says whose it is.
		page.Code, page.InvitedBy, page.Account = code, identity.NameInQuotes(offer.InvitedBy), accountInvited(offer.Account)
		page.As, page.Email, page.Until = invitedAs[offer.Role], identity.NameInQuotes(offer.Email), offer.Until.UTC()
		for _, role := range offer.Roles {
			page.Roles = append(page.Roles, identity.NameInQuotes(role))
		}
		s.render(w, r, http.StatusOK, "invitation", page)
	}
}
