package memql

// WHAT WAS MADE FOR SOMEBODY BEFORE THEY BECAME AN OWNER. Whoever manages people makes
// ways to sign in as somebody: a link that adds a passkey, a badge, a recovery key. Whoever
// has one of an owner is that owner, so the handover ends each that somebody else made. Here
// they are made on the people page and used at the sign-in node's own routes, before and
// after handovers that are made as the ownership page makes them.

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
	"github.com/MemQL/Engine/component/auth/authtest"
	concept "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/identity/adminops"
	memqlengine "github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/id"
)

const (
	aLink  = "a link that adds a passkey"
	aBadge = "a badge"
	aKey   = "a recovery key"
)

// howRefused is the code that each way in is refused with once it is ended.
var howRefused = map[string]string{aLink: "enrolment_revoked", aBadge: "badge_revoked", aKey: "recovery_deactivated"}

// handedOver is an instance that a-owner owns, by both owner roles where those decide, and
// whose sign-in node answers at its routes.
type handedOver struct {
	*doors
	terminal string // the session of a shared terminal, which takes badges
}

func newHandedOver(t *testing.T) *handedOver {
	t.Helper()
	if auth.PlacesDecide() {
		authtest.EverybodyIs(t, auth.PlaceMember) // what they may do their role says, on the call
	}
	h := &handedOver{doors: newDoors(t)}
	h.placedPeople.page.IdentityBaseURL = func(context.Context) string { return "https://identity.example.test" }
	h.place(t, "another-owner", "owner", false) // the instance has one owner
	h.oneManager(t)
	require.NoError(t, h.engine.StartOwnership(context.Background(), "a-owner", ""))
	if !auth.PlacesDecide() { // where they do, a-owner has everything already
		_, err := h.engine.Ownership(context.Background(), memqlengine.OwnershipRequest{Actor: "a-owner", Action: "claim"})
		require.NoError(t, err)
	}
	h.terminal = h.waysIn(t, "another-user")[ownSessionWay].token
	return h
}

// asks has the people page make a way in for somebody, and returns what it is used with and
// what the page answers.
func (h *handedOver) asks(ctx context.Context, what, user string) (string, adminops.Result) {
	page := h.placedPeople.page
	user = "v1:identity:user:" + user
	switch what {
	case aLink:
		res := page.IssueEnrolmentLink(ctx, adminops.EnrolmentLink{UserId: user})
		_, code, _ := strings.Cut(res.EnrolmentURL, "#code=")
		return code, res
	case aKey:
		res := page.RotateRecoveryKey(ctx, user)
		return res.RecoveryKey, res
	}
	number := id.NewShortId()
	_, res := page.RegisterBadge(ctx, adminops.BadgeRegistration{BadgeId: number, Label: "floor", OwnerUserId: user})
	return number, res
}

// makes is asks by somebody who may.
func (h *handedOver) makes(t *testing.T, what, by, role, user string) string {
	t.Helper()
	with, res := h.asks(as(by, role), what, user)
	require.True(t, res.OK, "%s for %s by %s: %s", what, user, by, res.ErrorMessage)
	return with
}

// refused uses a way in, and is what the sign-in node refuses it with, "" when it works.
func (h *handedOver) refused(t *testing.T, what, with string) string {
	t.Helper()
	path, authorization, body := "/auth/webauthn/register/begin", "Enrolment "+with, map[string]string{}
	switch what {
	case aKey:
		authorization = "Recovery " + with
	case aBadge:
		path, authorization, body = "/auth/badge/grant", "Bearer "+h.terminal, map[string]string{"badgeId": with}
	}
	rec := callIdentity(t, h.routes, path, authorization, body)
	if rec.Code == http.StatusOK {
		return ""
	}
	var said struct{ ErrorCode string }
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &said), rec.Body.String())
	require.NotEmpty(t, said.ErrorCode, rec.Body.String())
	return said.ErrorCode
}

// entries is what the log says of an action, the oldest first.
func (h *handedOver) entries(t *testing.T, action string) []map[string]any {
	t.Helper()
	var rows []concept.MemoryNode
	require.NoError(t, h.db.NewSelect().Model(&rows).Where("concept = ?", "v1:identity:auditEvent").
		Where("payload->>'action' = ?", action).OrderExpr(`"createdAt" ASC`).Scan(context.Background()))
	entries := make([]map[string]any, len(rows))
	for i, row := range rows {
		require.NoError(t, json.Unmarshal(row.Payload, &entries[i]))
	}
	return entries
}

func TestAHandoverEndsTheWaysInThatOthersMade(t *testing.T) {
	authtest.BothWays(t, aHandoverEndsTheWaysInThatOthersMade)
}

func aHandoverEndsTheWaysInThatOthersMade(t *testing.T) {
	for _, role := range ownerRoles() {
		t.Run(role, func(t *testing.T) {
			h := newHandedOver(t)
			type made struct{ what, with string }
			var ends, stays, ownersToo, own []made
			for what := range howRefused {
				by := "developer"
				if what == aBadge {
					by = "admin"
				}
				ends = append(ends, made{what, h.makes(t, what, "a-"+by, by, "a-viewer")})
				stays = append(stays, made{what, h.makes(t, what, "a-"+by, by, "another-viewer")})
			}
			stays = append(stays, made{aBadge, h.makes(t, aBadge, "a-viewer", "viewer", "a-viewer")})
			// An Admin makes each for themselves. The Instance Owner makes some for them.
			for what := range howRefused {
				own = append(own, made{what, h.makes(t, what, "a-admin", "admin", "a-admin")})
			}
			for _, what := range []string{aLink, aBadge} {
				ownersToo = append(ownersToo, made{what, h.makes(t, what, "a-owner", "owner", "a-admin")})
			}
			work := func(who string, ways []made) {
				t.Helper()
				for _, way := range ways {
					assert.Empty(t, h.refused(t, way.what, way.with), "%s: %s", who, way.what)
				}
			}
			ended := func(who string, ways []made) {
				t.Helper()
				for _, way := range ways {
					assert.Equal(t, howRefused[way.what], h.refused(t, way.what, way.with), "%s: %s", who, way.what)
				}
			}
			work("before the handover, somebody else's for a Viewer", ends)
			work("before the handover, everybody else's", slices.Concat(stays, own, ownersToo))

			h.handOn(t, role, "a-owner", "a-viewer")
			ended("after they took the role over, somebody else's for them", ends)
			work("after it, their own badge and what somebody has who is no owner", slices.Concat(stays, own, ownersToo))

			h.handOn(t, role, "a-viewer", "a-admin")
			ended("after an Admin took it over, the Instance Owner's for them", ownersToo)
			work("after it, what they made for themselves", slices.Concat(stays, own))
		})
	}
}

// Each that a handover ends has an entry in the log, like one that the people page ends:
// who had it, who made it, and that the handover ended it. It goes with the handover's.
func TestTheLogNamesEachWayInThatAHandoverEnded(t *testing.T) {
	authtest.BothWays(t, theLogNamesEachWayInThatAHandoverEnded)
}

func theLogNamesEachWayInThatAHandoverEnded(t *testing.T) {
	h := newHandedOver(t)
	h.makes(t, aLink, "a-developer", "developer", "a-viewer")
	h.makes(t, aBadge, "a-admin", "admin", "a-viewer")
	h.makes(t, aKey, "a-developer", "developer", "a-viewer")
	h.handOn(t, ownerRoles()[0], "a-owner", "a-viewer")

	handover := h.entries(t, "ownership_accept")
	require.Len(t, handover, 1)
	require.NotEmpty(t, handover[0]["correlationId"])
	for action, is := range map[string]struct{ category, named, kind, madeBy string }{
		"enrolment_link_revoked": {"admin", "enrolmentTokenId", "v1:identity:enrolmentToken:", "a-developer"},
		"badge_revoked":          {"identity", "identityId", "v1:identity:identity:", "a-admin"},
		"recovery_key_revoked":   {"admin", "recoveryKeyId", "v1:identity:identity:", "a-developer"},
	} {
		entries := h.entries(t, action)
		if !assert.Len(t, entries, 1, action) {
			continue
		}
		entry := entries[0]
		for field, want := range map[string]any{
			"category": is.category, "outcome": "success", "actorUserId": "v1:identity:user:a-viewer", "actorRole": "viewer",
			"targetType": "user", "targetId": "a-viewer", "targetEmail": "a-viewer@example.test",
			"correlationId": handover[0]["correlationId"],
		} {
			assert.Equal(t, want, entry[field], "%s: %s", action, field)
		}
		detail, _ := entry["detail"].(map[string]any)
		assert.Equal(t, "ownership_accept", detail["reason"], action)
		assert.Equal(t, "v1:identity:user:"+is.madeBy, detail["madeBy"], action)
		assert.Contains(t, detail[is.named], is.kind, action)
	}
}

// The change of owner and the end of each way in are kept together or not at all: while
// one of them cannot be recorded nobody becomes the owner, and everything works as before.
func TestNobodyBecomesTheOwnerWhileAWayInStays(t *testing.T) {
	authtest.BothWays(t, nobodyBecomesTheOwnerWhileAWayInStays)
}

func nobodyBecomesTheOwnerWhileAWayInStays(t *testing.T) {
	h := newHandedOver(t)
	ways := map[string]string{
		aLink:  h.makes(t, aLink, "a-developer", "developer", "a-viewer"),
		aBadge: h.makes(t, aBadge, "a-admin", "admin", "a-viewer"),
		aKey:   h.makes(t, aKey, "a-developer", "developer", "a-viewer"),
	}
	database := func(statement string) {
		t.Helper()
		_, err := h.db.ExecContext(context.Background(), statement)
		require.NoError(t, err)
	}
	h.invite(t, ownerRoles()[0], "a-owner", "a-viewer")
	owner := func() string {
		t.Helper()
		if !auth.PlacesDecide() {
			return strings.TrimPrefix(h.stored(t, "v1:accounts:account:self", "ownerUserId"), "v1:identity:user:")
		}
		if h.stored(t, "v1:identity:user:a-viewer", "role") == "owner" {
			return "a-viewer"
		}
		return "a-owner"
	}
	actions := []string{"enrolment_link_revoked", "badge_revoked", "recovery_key_revoked"}
	for _, action := range actions {
		database(`CREATE FUNCTION no_entry() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'the log is full'; END $$`)
		database(`CREATE TRIGGER no_entry BEFORE INSERT ON "MemoryNodes" FOR EACH ROW WHEN (NEW.payload->>'action' = '` + action + `') EXECUTE FUNCTION no_entry()`)
		require.ErrorContains(t, h.accept("a-viewer"), "the log is full", action)
		database(`DROP FUNCTION no_entry() CASCADE`)

		require.Equal(t, "a-owner", owner(), action)
		for what, with := range ways {
			require.Empty(t, h.refused(t, what, with), "%s: %s", action, what)
		}
		for _, recorded := range append(actions, "ownership_accept") {
			require.Empty(t, h.entries(t, recorded), action)
		}
	}
	require.NoError(t, h.accept("a-viewer"), "the invitation is still good")
	require.Equal(t, "a-viewer", owner())
	for what, with := range ways {
		require.Equal(t, howRefused[what], h.refused(t, what, with), what)
	}
}
