package memql

// address_shown.go -- SOMEBODY WHOM A LINK LET IN SHOWS THAT THEIR ADDRESS IS THEIRS.
//
// Whoever has the link of an invitation is who it lets in. So the address on the row of
// such a person is the one that somebody was invited with, and it may be another who
// came in: whom the link was passed on to, or who read it on its way. The row says so
// (v1:identity:user: letInBy names the invitation, and addressShownAt is empty), and
// whoever manages an account's people reads it (accountAccess, addressNotShown).
//
// The first sign-in by a letter to that address, or through the directory with it, is
// made by whoever has the address. From then on that is who the person is. All by which
// somebody was that person until then ends in the same write as the mark, because it may
// be another's: passkeys, tokens, a badge, sessions, an assistant's connections, and
// whatever would still turn into one of them. The run of an app has no row, and is over with
// the counter on theirs (over_at_epoch, component/identity). A deletion of the account that
// was asked for is called off. The sign-in itself goes on, and what is added after it is kept.
//
// What it does NOT end is what was done with that access: a record they wrote, a name they
// gave themselves, somebody they invited. The audit entry says when the address was shown.
//
// # What began before it does not outlast it
//
// A sign-in reads first and writes later. One that read before this and writes after it
// would leave a session behind that this did not see. So whoever writes access for a person
// with the mark holds the write to the row of the person as they read it
// (ContextWithRowVersionFence; component/identity, Store.AsRead). This takes the lock of
// that fence first of all: such a write is either stored before, and found here, or it
// comes after and is refused. Whatever is found is read again under the lock of its own
// row, so that a refresh at the same moment does not bring it back.
//
// # How long it takes
//
// Whoever was let in before may leave a great many rows behind, and the sign-in waits for
// this. So it reads and writes only what still lets somebody in, each kind in one statement:
// the rows that are over are looked at once, by the database. How many good ones a person
// has whose address was never shown is limited where they are stored (address_not_shown.go).
//
// # A node of the release before
//
// It keeps both fields on every write (undeclared_fields.go) and acts on neither: a letter
// that signs somebody in there ends nothing, and the mark stands until the next one here.

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
)

const (
	conceptIdentityAuthSession    = "v1:identity:authSession"
	conceptIdentityEnrolmentToken = "v1:identity:enrolmentToken"
	conceptIdentityAuthCode       = "v1:identity:authCode"
	conceptIdentityConnectTicket  = "v1:identity:connectTicket"
	conceptIdentityDeviceCode     = "v1:identity:deviceCode"
	conceptIdentityApproval       = "v1:identity:approvalRequest"
)

// AddressShownBy is the sign-in that shows an address.
type AddressShownBy struct {
	Address             string // the one that the letter went to, or that the directory vouched for
	How                 string // letter or directory
	SourceIP, UserAgent string
}

// accessOfPeople is every kind of row by which somebody is a person, or is about to be.
var accessOfPeople = []accessOfAPerson{
	{conceptIdentityIdentity, []string{"userId"},
		`payload->>'active' = 'true' AND payload->>'identityType' IN ('passkey', 'api_key', 'badge', 'account_token', 'recovery_key')`,
		func(row map[string]any, _ string) { row["active"] = false }},
	{conceptIdentityAuthSession, []string{"userId", "subject"}, notYet("revokedAt") + notRunOut,
		func(row map[string]any, now string) { row["revokedAt"], row["revokedReason"] = now, "all_sessions" }},
	{conceptIdentityEnrolmentToken, []string{"userId"}, notYet("revokedAt") + " AND " + notYet("consumedAt") + notRunOut,
		func(row map[string]any, now string) { row["revokedAt"] = now }},
	{conceptIdentityAuthCode, []string{"userId"}, notYet("consumedAt") + notRunOut,
		func(row map[string]any, now string) { row["consumedAt"] = now }},
	{conceptIdentityConnectTicket, []string{"userId"}, notYet("consumedAt") + notRunOut,
		func(row map[string]any, now string) { row["consumedAt"] = now }},
	{conceptIdentityDeviceCode, []string{"approvedByUserId"}, `payload->>'status' = 'approved'` + notRunOut,
		func(row map[string]any, now string) { row["status"], row["deniedAt"] = "denied", now }},
	// One that was given out still serves the change that it is for, until that used it.
	{conceptIdentityApproval, []string{"approvedBy"}, `(payload->>'state' = 'approved' OR payload->>'state' = 'taken' AND ` + notYet("usedAt") + `)` + notRunOut,
		func(row map[string]any, now string) {
			if row["state"] == "taken" {
				row["usedAt"] = now
				return
			}
			row["state"] = "declined"
		}},
}

// accessOfAPerson is one kind of such a row: which fields name the person, what the newest
// version says while the row is good, and what ends it. Of the keys, the kinds that are not
// named are a machine's, or were made by a sign-in that showed the address: a letter's, and
// the directory's link.
type accessOfAPerson struct {
	concept string
	names   []string
	good    string
	end     func(row map[string]any, now string)
}

func notYet(field string) string { return `coalesce(payload->>'` + field + `', '') = ''` }

// notRunOut leaves out what ran out a while ago, which is most of what a person ever had. The
// ten minutes are for a node whose clock is behind, and for what is still answered after its
// end (ApprovalServesAfter, component/identity).
const notRunOut = ` AND CASE WHEN payload->>'expiresAt' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}' THEN (payload->>'expiresAt')::timestamptz > now() - interval '10 minutes' ELSE true END`

// goodRows is the newest version of every row of the kind by which somebody is the person, of
// those that are still good, by id. A row names the person in either spelling. ids narrows it
// to those rows.
func (a accessOfAPerson) goodRows(ctx context.Context, db bun.IDB, userID string, ids []string) ([]memorynodes.MemoryNode, error) {
	theirs := db.NewSelect().ColumnExpr("DISTINCT id").TableExpr(`"MemoryNodes"`).Where("concept = ?", a.concept).
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			for _, field := range a.names {
				q = q.WhereOr("payload->>? IN (?)", field, bun.In([]string{userID, conceptIdentityUser + ":" + userID}))
			}
			return q
		})
	if ids != nil {
		theirs = db.NewSelect().ColumnExpr("unnest(?::text[]) AS id", pgdialect.Array(ids))
	}
	var rows []memorynodes.MemoryNode
	err := db.NewRaw(`SELECT id, concept, "createdAt", payload FROM (?) theirs CROSS JOIN LATERAL (
			SELECT concept, "createdAt", payload FROM "MemoryNodes" n WHERE n.concept = ? AND n.id = theirs.id ORDER BY n."createdAt" DESC LIMIT 1
		) newest WHERE `+a.good, theirs, a.concept).Scan(ctx, &rows)
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows, err
}

// endAccess ends every good row of one kind by which somebody is the person, and answers what
// those hold now. those narrows it to the rows it says yes to; nil is all of them. A row is
// read again under its own lock, so that a use of it at the same moment does not bring it back.
func (w *accountAccessWriter) endAccess(ctx context.Context, access accessOfAPerson, userID, now string, those func(row map[string]any) bool) ([]map[string]any, error) {
	good := func(ids []string) (rows []memorynodes.MemoryNode, err error) {
		rows, err = access.goodRows(ctx, w.tx, userID, ids)
		if those != nil {
			rows = slices.DeleteFunc(rows, func(row memorynodes.MemoryNode) bool { return !those(accountRowPayload(row)) })
		}
		return rows, err
	}
	rows, err := good(nil)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	if err := lockVersionsOfRows(ctx, w.tx, ids); err != nil {
		return nil, err
	}
	if rows, err = good(ids); err != nil {
		return nil, err
	}
	return w.changeRows(ctx, access.concept, rows, func(row map[string]any) { access.end(row, now) })
}

// endAllAccess ends every good row by which somebody is the person, and answers how many keys,
// sessions and connections were among them.
func (w *accountAccessWriter) endAllAccess(ctx context.Context, userID, now string) (keys, sessions, connections int, err error) {
	for _, access := range accessOfPeople {
		ended, err := w.endAccess(ctx, access, userID, now, nil)
		if err != nil {
			return 0, 0, 0, err
		}
		for _, row := range ended {
			switch {
			case access.concept == conceptIdentityIdentity:
				keys++
			case access.concept == conceptIdentityAuthSession && stringFromAny(row["source"]) == "assistant":
				connections++
			case access.concept == conceptIdentityAuthSession:
				sessions++
			}
		}
	}
	return keys, sessions, connections, nil
}

// AddressShown is asked at a sign-in by a letter or through the directory, before anything
// is made for it (the file header). ended says whether the person had the mark. For whoever
// has none it changes nothing. An error leaves everything as it was, and the sign-in must
// not go on: it would leave whoever was let in before with their access.
func (e *MemQLEngine) AddressShown(ctx context.Context, userID string, by AddressShownBy) (ended bool, err error) {
	db := e.database()
	if db == nil {
		return false, errors.New("address_shown: this node has no database")
	}
	userID = BareShortId(userID)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var written []memorynodes.Node
	err = db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		// The person's own lock before the one of all authority, which is the order that a
		// write held to their row takes them in.
		if err := lockRowVersions(ctx, tx, conceptIdentityUser, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		stored, found, err := authorityRow(ctx, tx, conceptIdentityUser, userID)
		if err != nil {
			return err
		}
		person := accountRowPayload(stored)
		address := strings.TrimSpace(by.Address)
		if !found || address == "" || !strings.EqualFold(address, strings.TrimSpace(stringFromAny(person["primaryEmail"]))) {
			return errors.New("address_shown: the address is not this person's")
		}
		if !addressNotShown(person) {
			return nil
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		s := &accountAccessState{users: map[string]memorynodes.MemoryNode{userID: stored}}
		ctx, w := e.newAccountAccessWriter(ctx, tx, s, userID, accountAuthorityMutation{}, "addressShown")

		epoch, _ := intWithOkFromAny(person["revocationEpoch"])
		person["addressShownAt"], person["revocationEpoch"], person["signInPolicy"] = now, epoch+1, "any"
		person["deletionScheduledAt"] = "" // whoever asked for it may have been the other one
		if err := w.appendRow(ctx, conceptIdentityUser, userID, person); err != nil {
			return err
		}
		keys, sessions, connections, err := w.endAllAccess(ctx, userID, now)
		if err != nil {
			return err
		}
		if err := w.appendRow(ctx, conceptIdentityAuditEvent, id.NewShortId(), map[string]any{
			"occurredAt": now, "category": "identity", "action": "address_shown",
			"actorUserId": conceptIdentityUser + ":" + userID, "actorEmail": stringFromAny(person["primaryEmail"]), "actorRole": stringFromAny(person["role"]),
			"actorIdentityId": "", "targetType": "user", "targetId": userID, "targetEmail": stringFromAny(person["primaryEmail"]),
			"detail": map[string]any{"by": by.How, "invitationId": stringFromAny(person["letInBy"]),
				"signInKeys": keys, "sessions": sessions, "connections": connections},
			"sourceIP": by.SourceIP, "userAgent": by.UserAgent, "correlationId": w.correlationId, "outcome": "success", "failureReason": "", "prevEventHash": "",
		}); err != nil {
			return err
		}
		written = w.written
		return nil
	})
	if err != nil {
		return false, err
	}
	e.announceAccountAccessWrites(ctx, userID, written)
	return len(written) > 0, nil
}

// addressNotShown is the mark: a link let the person in, and nobody has shown yet that the
// address on the row is theirs.
func addressNotShown(person map[string]any) bool {
	return stringFromAny(person["letInBy"]) != "" && stringFromAny(person["addressShownAt"]) == ""
}
