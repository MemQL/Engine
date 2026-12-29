package magiclink

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/identity"
)

// invitedAs are the roles that an invitation by email gives, as its letter says them.
var invitedAs = map[string]string{"developer": "a developer", "admin": "an admin", "member": "a member", "viewer": "a viewer"}

// InvitationLetters sends somebody the invitation that is for them the way that the
// invitations to the owner roles go: from the mailbox of the sign-in emails, or by the
// adapter behind it when that writes invitations. The claim mailbox is for owners alone. It
// returns nil where nothing sends any.
func InvitationLetters(cfg identity.Config, signIn Sender, adapter OwnerInvitationDelivery) func(context.Context, identity.InvitationLetter) error {
	browser, _ := signIn.(*browserMailer)
	if browser == nil || browser.delivery != nil && adapter == nil {
		return nil
	}
	origin := strings.TrimRight(cfg.BaseURL, "/")
	return func(ctx context.Context, letter identity.InvitationLetter) error {
		role, left := invitedAs[letter.Role], time.Until(letter.Until)
		if role == "" || left <= 0 || !mailbox(letter.For) || !strings.HasPrefix(letter.URL, origin+"/") || strings.ContainsAny(letter.URL, " \r\n") {
			return errInvitationMail
		}
		if len(letter.Roles) > 0 {
			role += " with " + rolesInWords(letter.Roles)
		}
		in := OwnerInvitation{From: browser.from, To: letter.For, Role: role, Link: letter.URL, Lifetime: time.Duration(math.Ceil(left.Hours())) * time.Hour}
		send := adapter
		if browser.delivery == nil {
			send = func(ctx context.Context, in OwnerInvitation) error {
				return browser.send(ctx, in.To, "You are invited to become "+invitedAs[letter.Role], fmt.Sprintf("You are invited to become %s on %s. Open this link within %d hours to accept with a passkey. It works once.\r\n\r\n%s\r\n\r\nIf this was unexpected, ignore this message. Never forward this link.\r\n",
					in.Role, origin, int(in.Lifetime.Hours()), in.Link))
			}
		}
		if send(ctx, in) != nil {
			return errInvitationMail
		}
		return nil
	}
}

// rolesInWords says the names of roles in one line. People chose them, so each is in quotation
// marks.
func rolesInWords(names []string) string {
	quoted := make([]string, len(names))
	for i, name := range names {
		quoted[i] = "“" + identity.NameInQuotes(name) + "”"
	}
	if last := len(quoted) - 1; last > 0 {
		return "the roles " + strings.Join(quoted[:last], ", ") + " and " + quoted[last]
	}
	return "the role " + quoted[0]
}

// errInvitationMail is all that is said of a letter that did not go. What a provider answers
// may have the link in it.
var errInvitationMail = errors.New("the invitation could not be emailed")
