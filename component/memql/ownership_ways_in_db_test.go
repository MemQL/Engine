package memql

import (
	"context"
	"testing"
	"time"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/stretchr/testify/require"
)

// TestAHandoverEndsWhatIsOpenAndNothingElse: of the rows that say how somebody signs in, a
// handover writes a new version of each link, badge and recovery key that works and that
// the row does not say they made themselves. It leaves every other row as it is, and of
// those it writes it changes nothing but that they are over.
func TestAHandoverEndsWhatIsOpenAndNothingElse(t *testing.T) {
	const link = "v1:identity:enrolmentToken"
	now := time.Now().UTC()
	in := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339Nano) }
	aLink := func(user, by string, more map[string]any) map[string]any {
		row := map[string]any{"userId": user, "issuedBy": by, "tokenHash": "a-hash", "expiresAt": in(time.Hour)}
		for field, value := range more {
			row[field] = value
		}
		return row
	}
	credential := func(kind, user string, holds, more map[string]any) map[string]any {
		row := map[string]any{"userId": user, "identityType": kind, "credentials": holds, "label": "a label", "active": true}
		for field, value := range more {
			row[field] = value
		}
		return row
	}
	badge := func(by string) map[string]any { return map[string]any{"keyHash": "a-hash", "registeredBy": by} }
	key := func(by string) map[string]any {
		return map[string]any{"keyHash": "a-hash", "mintedBy": by, "boundOwnerUserId": userRef("recipient")}
	}
	over := map[string]any{"active": false}
	recipient, staff := userRef("recipient"), userRef("staff")
	type row struct {
		concept string
		payload map[string]any
	}
	ends := map[string]row{
		"link":                  {link, aLink(recipient, staff, nil)},
		"link-with-bare-ids":    {link, aLink("recipient", "staff", nil)},
		"badge":                 {conceptIdentityIdentity, credential("badge", recipient, badge(staff), nil)},
		"badge-of-nobody-named": {conceptIdentityIdentity, credential("badge", recipient, badge(""), nil)},
		"key":                   {conceptIdentityIdentity, credential("recovery_key", recipient, key(staff), nil)},
		"key-of-the-program":    {conceptIdentityIdentity, credential("recovery_key", recipient, key("system:identity-svc"), nil)},
	}
	unsaid := credential("badge", recipient, badge(staff), nil)
	delete(unsaid, "active") // the sign-in node takes it for one that works
	ends["badge-that-does-not-say"] = row{conceptIdentityIdentity, unsaid}
	stays := map[string]row{
		"own-link":           {link, aLink(recipient, recipient, nil)},
		"own-link-bare":      {link, aLink(recipient, "recipient", nil)},
		"expired-link":       {link, aLink(recipient, staff, map[string]any{"expiresAt": in(-time.Minute)})},
		"used-link":          {link, aLink(recipient, staff, map[string]any{"consumedAt": in(-time.Minute)})},
		"revoked-link":       {link, aLink(recipient, staff, map[string]any{"revokedAt": in(-time.Minute)})},
		"somebody-elses":     {link, aLink(userRef("operator"), staff, nil)},
		"own-badge":          {conceptIdentityIdentity, credential("badge", recipient, badge(recipient), nil)},
		"ended-badge":        {conceptIdentityIdentity, credential("badge", recipient, badge(staff), over)},
		"badge-of-staff":     {conceptIdentityIdentity, credential("badge", staff, badge(userRef("operator")), nil)},
		"own-key":            {conceptIdentityIdentity, credential("recovery_key", recipient, key("recipient"), nil)},
		"replaced-key":       {conceptIdentityIdentity, credential("recovery_key", recipient, key(staff), over)},
		"passkey":            {conceptIdentityIdentity, credential("passkey", recipient, map[string]any{"credentialId": "an-id", "publicKey": "a-key", "registeredBy": recipient}, nil)},
		"personal-token":     {conceptIdentityIdentity, credential("api_key", recipient, map[string]any{"keyHash": "a-hash"}, nil)},
		"address-they-prove": {conceptIdentityIdentity, credential("magic_link", recipient, map[string]any{"verifiedAt": in(-time.Hour)}, nil)},
	}
	for _, scope := range []string{"organization", "instance"} {
		t.Run(scope, func(t *testing.T) {
			e, _ := ownerFixture(t, "")
			_, err := e.Ownership(context.Background(), OwnershipRequest{Actor: "operator", Action: "claim"})
			require.NoError(t, err)
			for _, rows := range []map[string]row{ends, stays} {
				for id, is := range rows {
					seedAuthorityFixture(t, e, is.concept, id, is.payload)
				}
			}
			handOn(t, e, scope, "operator", "recipient")

			versions := func(is row, id string) int64 {
				count, err := e.database().NewSelect().Model((*memorynodes.MemoryNode)(nil)).
					Where("concept = ? AND id = ?", is.concept, is.concept+":"+id).Count(context.Background())
				require.NoError(t, err)
				return count
			}
			for id, is := range stays {
				require.EqualValues(t, 1, versions(is, id), "%s: it was written", id)
			}
			for id, is := range ends {
				require.EqualValues(t, 2, versions(is, id), "%s: it was not ended", id)
				stored, want := storedVersionOf(t, e, is.concept, id), map[string]any{}
				for field, value := range is.payload {
					want[field] = value
				}
				if is.concept == link {
					at, err := time.Parse(time.RFC3339Nano, stringFromAny(stored["revokedAt"]))
					require.NoError(t, err, id)
					require.WithinDuration(t, time.Now(), at, time.Minute, id)
					want["revokedAt"] = stored["revokedAt"]
				} else {
					want["active"] = false
				}
				require.Equal(t, want, stored, id)
			}
		})
	}
}
