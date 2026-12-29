package magiclink

import (
	"context"
	"fmt"
	"time"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/identity"
)

// OwnerInvitation is an invitation to own the instance, or where roles decide to one of the two
// owner roles.
type OwnerInvitation struct {
	From, To string
	// Role is "the Owner", or where roles decide "Instance Owner" or "Organization Owner".
	// It completes "You are invited to become".
	Role     string
	Link     string
	Lifetime time.Duration
}

// OwnerInvitationDelivery writes an owner's invitation and sends it. A mail
// adapter offers one beside its sign-in Delivery, and one that does not is
// never handed an invitation.
type OwnerInvitationDelivery func(context.Context, OwnerInvitation) error

// ownerRoles are the two owner roles, by what they own.
var ownerRoles = map[string]string{"organization": "Organization Owner", "instance": "Instance Owner"}

// nameOfOwner is what a letter calls whoever owns the instance or its organization, "" for
// nobody. Where places decide there is one Owner.
func nameOfOwner(owns string) string {
	if !auth.PlacesDecide() {
		return ownerRoles[owns]
	}
	if owns == "instance" {
		return "Owner"
	}
	return ""
}

// OwnershipDelivery delivers a single role handoff to the installer's own
// origin. The invitation grants no session and requires a passkey ceremony.
//
// It goes out through signIn, the sender of the sign-in emails: its own
// mailbox, or the adapter behind it when that writes invitations. Otherwise it
// goes out through the claim mailbox.
func OwnershipDelivery(cfg identity.Config, signIn Sender, adapter OwnerInvitationDelivery) (func(context.Context, string, string, string) error, error) {
	origin := cfg.ShellOrigin()
	if origin == "" {
		return nil, errOwnerMail
	}
	text := func(in OwnerInvitation) string {
		return fmt.Sprintf("You are invited to become %s on %s. Review and accept using a passkey within %d hours.\r\n\r\n%s\r\n\r\nIf this was unexpected, ignore this message. Never forward this link.\r\n", in.Role, origin, int(in.Lifetime.Hours()), in.Link)
	}
	var send OwnerInvitationDelivery
	switch browser, _ := signIn.(*browserMailer); {
	case browser != nil && browser.delivery == nil:
		send = func(ctx context.Context, in OwnerInvitation) error {
			return browser.send(ctx, in.To, "You are invited to become "+in.Role, text(in))
		}
	case browser != nil && adapter != nil:
		send = func(ctx context.Context, in OwnerInvitation) error {
			in.From = browser.from
			return adapter(ctx, in)
		}
	default:
		claims, err := firstOwnerMailbox(cfg)
		if err != nil {
			return nil, err
		}
		send = func(ctx context.Context, in OwnerInvitation) error { return claims.deliver(ctx, in.To, text(in)) }
	}
	return func(ctx context.Context, address, scope, key string) error {
		role := nameOfOwner(scope)
		if !mailbox(address) || !linkPart.MatchString(key) || role == "" {
			return errOwnerMail
		}
		if auth.PlacesDecide() {
			role = "the " + role // there is only one
		}
		in := OwnerInvitation{To: address, Role: role, Link: origin + "/identity/setup#handoff=" + key, Lifetime: 24 * time.Hour}
		if send(ctx, in) != nil {
			return errOwnerMail
		}
		return nil
	}, nil
}
