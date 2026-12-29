package magiclink

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/MemQL/Engine/component/identity"
)

// RecoveryLetter tells somebody that a recovery key was used and opens nothing before OpensAt.
type RecoveryLetter struct {
	To string
	// Own says that the key is the reader's. Otherwise the reader is an owner, and Owns is what
	// the key's person owns: the "instance", its "organization", or "".
	Own     bool
	Owns    string
	OpensAt time.Time
	Opened  bool // it does by now: this letter is late
	// About is another letter than one about a key: "way-back" tells the Owner that the Manager
	// started a way back for them, and "way-back-link" has the Link, which is good until OpensAt.
	// "take-over" says that the Manager asked for the instance, and how many days are left, or
	// with none that they can take it until OpensAt. "taken-over" says that it is theirs.
	// "manager" invites the reader to be the Manager, by the Link, until OpensAt, and
	// "manager-named" tells the Owner the Name of whoever accepted.
	About, Link string
	Name        string
	DaysLeft    int
}

// OwnerLetterDelivery sends an owner words, in one letter a link for a passkey among them. So it
// stores, tracks and logs none of them. The context has the id of the letter
// (memql.IdentityLetterID): an adapter that hears later that it came back says so by that
// (IdentityLetterBounced), and keeps no more of it than that. A mail adapter offers
// one beside its sign-in Delivery, and one that does not is never handed such a letter.
type OwnerLetterDelivery = func(ctx context.Context, from, to, subject, text string) error

// RecoveryLetters sends letters about a recovery key the way that the invitations to the owner
// roles go: from the mailbox of the sign-in emails, or by the adapter behind it when that takes
// them, and otherwise from the claim mailbox. It returns nil where nothing sends any.
func RecoveryLetters(cfg identity.Config, signIn Sender, adapter OwnerLetterDelivery) (func(context.Context, RecoveryLetter) error, error) {
	from := func(m *mailer) OwnerLetterDelivery {
		return func(ctx context.Context, _, to, subject, text string) error {
			return m.send(ctx, to, subject, strings.ReplaceAll(text, "\n", "\r\n"))
		}
	}
	var sender string
	var send OwnerLetterDelivery
	switch browser, _ := signIn.(*browserMailer); {
	case browser != nil && browser.delivery == nil:
		send = from(&browser.mailer)
	case browser != nil && adapter != nil:
		sender, send = browser.from, adapter
	default:
		claims, err := firstOwnerMailbox(cfg)
		if errors.Is(err, ErrNoOwnerMailbox) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		send = from(&claims.mailer)
	}
	return func(ctx context.Context, in RecoveryLetter) error {
		if !mailbox(in.To) {
			return errOwnerMail
		}
		subject, text := in.words(strings.TrimRight(cfg.BaseURL, "/"))
		if send(ctx, sender, in.To, subject, text) != nil {
			return errOwnerMail
		}
		return nil
	}, nil
}

// words are what the letter says. at is where people sign in. It names nobody: an owner is told
// which role the key's person has.
func (in RecoveryLetter) words(at string) (subject, text string) {
	opens := in.OpensAt.UTC().Format("2 January 2006, 15:04 MST")
	switch in.About {
	case "way-back":
		return "You are being helped back in", fmt.Sprintf(`The Manager of %[1]s says that you cannot sign in there. A day after this letter another one comes to this address, with a link that adds a passkey for you. Nobody else gets that link.

If you can sign in, do so before that, at %[1]s/passkeys or where you always do. That stops it.
`, at)
	case "take-over":
		when := fmt.Sprintf("It can go to them now, whenever they confirm it, until %s. After that they would have to ask anew.", opens)
		if in.DaysLeft > 0 {
			when = fmt.Sprintf("It can go to them in %s. You get this letter each week until then.", days(in.DaysLeft))
		}
		return "The Manager asked to become the Owner", fmt.Sprintf(`The Manager of %[1]s says that you are gone, and asked to become its Owner in your place. %[2]s

If you are still there, sign in once, even if MemQL is open in a window, at %[1]s/passkeys or where you always do. That stops it.

If you cannot sign in, use your recovery key at %[1]s/recover. If you don't have it, ask the Manager for a way back.
`, at, when)
	case "taken-over":
		return "Somebody else owns the instance now", fmt.Sprintf(`The Manager of %[1]s asked to become its Owner in your place. You were written to each week, and nobody signed in as you. The instance is theirs now, and what belongs to it.

You are its Manager from now on, without the permissions for money, until the new Owner decides otherwise. Sign in as before, at %[1]s/passkeys or where you always do. What you kept to yourself stays closed to everybody else. Your recovery key has ended.

If this is a mistake, ask the new Owner to hand the instance back to you, or talk to whoever installed it.
`, at)
	case "manager-named":
		return "Your invitation was accepted", fmt.Sprintf(`%[2]s accepted your invitation and is the Manager of %[1]s now.

If you did not expect this, have them stop on the page where you invited them, and look which passkeys you have at %[1]s/passkeys.
`, at, in.Name)
	case "manager":
		return "You are invited to be the Manager", fmt.Sprintf(`The Owner of %[1]s invites you to be its Manager. The Manager looks after the people and the apps, and can help the Owner back in if they can't sign in.

Look at it here, and accept with a passkey, until %[2]s. It works once. Never forward this link.

%[3]s

If you did not expect this, do nothing.
`, at, opens, in.Link)
	case "way-back-link":
		return "Your link for a new passkey", fmt.Sprintf(`This link adds a passkey for you at %[1]s. It works once, and until %[2]s. Never forward it.

%[3]s

If you can sign in without it, do so at %[1]s/passkeys or where you always do. That ends the link.
`, at, opens, in.Link)
	}
	if in.Own && in.Opened {
		return "Somebody used your recovery key", fmt.Sprintf(`Somebody came to %[1]s/recover with your recovery key. It waited because you can still sign in without it, as far as this instance knows. Since %[2]s it opens.

If it was you, come back with the same key. It adds a new passkey for you, and ends everything that you are signed in with.

If it was not you, sign in now, at %[1]s/passkeys or where you always do. That calls it off, unless somebody has used it by then. Then make a new recovery key, which ends this one.
`, at, opens)
	}
	if in.Own {
		return "Somebody used your recovery key", fmt.Sprintf(`Somebody came to %[1]s/recover with your recovery key. As far as this instance knows, you can still sign in without it. So the key opens nothing before %[2]s.

If it was you, come back with the same key after that. It adds a new passkey for you, and ends everything that you are signed in with.

If it was not you, sign in before that time, at %[1]s/passkeys or where you always do. That calls it off. Then make a new recovery key, which ends this one.
`, at, opens)
	}
	whose, ask := "the "+nameOfOwner(in.Owns), "Ask them now whether it was them."
	if nameOfOwner(in.Owns) == "" {
		whose, ask = "somebody who signs in there", "The audit log says who it is. Ask them now whether it was them."
	}
	if in.Opened {
		return "Somebody used the recovery key of " + whose, fmt.Sprintf(`Somebody came to %s/recover with the recovery key of %s. It waited because that person can still sign in without it, as far as this instance knows. Since %s it signs in whoever has it as that person.

%s If it was not, they sign in now, which calls it off, unless somebody has used it by then.
`, at, whose, opens, ask)
	}
	return "Somebody used the recovery key of " + whose, fmt.Sprintf(`Somebody came to %s/recover with the recovery key of %s. As far as this instance knows, that person can still sign in without it. So the key opens nothing before %s. After that it signs in whoever has it as that person.

%s If it was not, they sign in before that time, which calls it off.
`, at, whose, opens, ask)
}

func days(n int) string {
	if n == 1 {
		return "one day"
	}
	return fmt.Sprintf("%d days", n)
}
