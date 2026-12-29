package memql

// way_back.go -- A MANAGER HELPS AN OWNER BACK IN.
//
// The Owner of the instance has lost what signs them in, and their recovery key too. The
// Manager starts a way back. The Owner is written to at once, and a day after the sender
// accepted that letter a link goes to the Owner's own address, which adds a passkey for them.
//
//   - The Manager never has the link: it is made as its letter is sent, and only its hash is
//     stored. No answer, entry of the log or line of a node says it, or where it went.
//   - Any sign-in of the Owner ends it, and with it a link that is out.
//   - It is over as well when the Manager is the Manager no more, or was not at any time since,
//     when the instance has another Owner, and a day after the link went out.
//   - The Owner and the Manager who started it can end it.
//
// AN INSTANCE WITHOUT ITS OWNER GOES TO ITS MANAGER. When the Owner is gone the Manager asks for
// the instance, with a passkey. The Owner gets a letter now and one each week. Once thirty days
// have counted, the Manager becomes the Owner with one more touch of a passkey: the same change
// as a handover by hand (changeOwners). It ends as above, and so does all of it with a sign-in
// of the Owner on the last day.
//
//   - An Owner who works in an open window is not gone either: a browser of theirs that was there
//     since the Manager asked ends it (ownerWasHere). A window that nobody looks at only delays:
//     its session ends some day, and the next time counts from its own start.
//   - A day counts from a letter that went out, for a week at most. So the days between the time
//     that a letter was due and the time that it went out don't count, and neither do those of a
//     letter that came back, also when that is heard later (IdentityLetterBounced).
//   - One letter goes at the moment that all have counted, and the others go on each week. The
//     Manager has two weeks to finish. Then it is over, and the next time counts from nothing.
//   - The former Owner is written to once the instance is the Manager's.
//   - While the Owner's recovery key waits, or opened less than a day ago, nobody finishes: they
//     are on their way back.
//
// THE DAY STARTS WITH THE LETTER (identity_letters.go). When no letter goes out there is no day
// and no link. The Manager then ends the way, repairs what sends the letters, and starts anew.
// Once a letter went out, the next way starts a day later at the earliest, so that nobody is
// sent one letter after the other.
//
// Whoever writes a way holds the lock of all authority, and judges by rows read under it. With
// roles that decide none of this exists.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/core/id"
)

// WayBackLink is the way that gives the Owner a link for a new passkey.
const WayBackLink = "link"

// WayBackInstance is the way by which the Manager becomes the Owner.
const WayBackInstance = "instance"

const (
	takeOverDays   = 30
	takeOverNeeds  = takeOverDays * 24 * time.Hour
	takeOverLetter = 7 * 24 * time.Hour  // from one letter to the next, and what one counts for
	takeOverWaits  = 14 * 24 * time.Hour // for the Manager, once it is ready
)

const (
	wayBackWait = 24 * time.Hour // from the letter to the link, and between two ways
	wayBackLink = 24 * time.Hour // how long the link is good
)

// WayBackAct is what somebody does about a way back: who, in which session of theirs, which
// kind, whether the instance sends letters, when, and from where. Passkey is the one that they
// touched for it. What needs one and names none only says whether they may.
type WayBackAct struct {
	Actor, Session, Kind string
	Passkey              string
	Letters              bool
	Now                  time.Time
	SourceIP, UserAgent  string

	taking *string // the way that this takes the instance by, once it is about to be stored
}

// WayBack is a way back as the Owner and its Manager see it. LetterAt is empty until the Owner
// was written to. LetterOwed says that a letter is due and has not gone out, and that nothing
// goes on before it does. The link goes out at LinkAt, or went then when LinkSent says so. Of
// the instance Days have counted of the Needed ones, and Ready says that it can be taken, until
// ReadyUntil.
type WayBack struct {
	Kind       string `json:"kind"`
	AskedAt    string `json:"askedAt"`
	LetterAt   string `json:"letterAt,omitempty"`
	LetterOwed bool   `json:"letterOwed,omitempty"`
	LinkAt     string `json:"linkAt,omitempty"`
	LinkSent   bool   `json:"linkSent,omitempty"`
	LinkEndsAt string `json:"linkEndsAt,omitempty"`
	Days       int    `json:"days,omitempty"`
	Needed     int    `json:"needed,omitempty"`
	Ready      bool   `json:"ready,omitempty"`
	ReadyUntil string `json:"readyUntil,omitempty"`
}

var (
	// ErrWayBackNotYours refuses everybody whose it is not to start or to end one.
	ErrWayBackNotYours = &BuiltinRefusal{
		Status: 7, // PermissionDenied
		Code:   "manager_required", Sentence: "a way back for the Owner is started by the Manager, and ended by one of the two",
	}
	// ErrWayBackNoLetters refuses to start one that no letter could begin.
	ErrWayBackNoLetters = &BuiltinRefusal{
		Status: 9, // FailedPrecondition
		Code:   "way_back_no_letters", Sentence: "no letter can reach the Owner from here: the instance sends no email, or has no address of theirs. Whoever installed it lets the Owner back in",
	}
	// ErrWayBackTooSoon refuses another one while the letter of the last one is not a day old.
	ErrWayBackTooSoon = &BuiltinRefusal{
		Status: 9, // FailedPrecondition
		Code:   "way_back_too_soon", Sentence: "the Owner was written to less than a day ago, so another way back starts later",
	}
	// ErrWayBackOlderNode refuses to start one while the instance is being updated.
	ErrWayBackOlderNode = &BuiltinRefusal{
		Status: 9, // FailedPrecondition
		Code:   "way_back_older_node", Sentence: "a sign-in node of an older version is still running, and a sign-in there would not end a way back. Try again once all of them are updated",
	}
	// ErrWayBackTooEarly refuses the instance to a Manager whose days are not over.
	ErrWayBackTooEarly = &BuiltinRefusal{
		Status: 9, // FailedPrecondition
		Code:   "way_back_too_early", Sentence: "not all of the days have counted yet, or the Owner has not been asked",
	}
	// ErrWayBackOwnerReturns refuses it while the Owner comes back with their recovery key.
	ErrWayBackOwnerReturns = &BuiltinRefusal{
		Status: 9, // FailedPrecondition
		Code:   "way_back_owner_returns", Sentence: "somebody came with the recovery key of the Owner, so the instance stays theirs for now",
	}
	// ErrWayBackOver refuses what a way back would give once it is over.
	ErrWayBackOver = &BuiltinRefusal{
		Status: 9, // FailedPrecondition
		Code:   "way_back_over", Sentence: "this way back is over",
	}
)

// wayBack is a row of identity_way_back.
type wayBack struct {
	ID         string    `bun:"id"`
	Kind       string    `bun:"kind"`
	Owner      string    `bun:"owner_user_id"`
	Manager    string    `bun:"manager_user_id"`
	AskedAt    time.Time `bun:"asked_at"`
	LetterAt   time.Time `bun:"letter_at"`
	LinkID     string    `bun:"link_id"`
	LinkAt     time.Time `bun:"link_at"`
	LinkEndsAt time.Time `bun:"link_ends_at"`

	sent []time.Time // the letters of 'instance' that went out and did not come back
}

// openWaysBack are those that nobody has closed.
func openWaysBack(ctx context.Context, db bun.IDB) (ways []wayBack, err error) {
	err = db.NewRaw(`SELECT id, kind, owner_user_id, manager_user_id, asked_at, letter_at, link_id, link_at, link_ends_at
		FROM identity_way_back WHERE ended_at IS NULL ORDER BY kind`).Scan(ctx, &ways)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	for i := range ways {
		if err == nil && ways[i].Kind == WayBackInstance {
			err = ways[i].readSent(ctx, db)
		}
	}
	return ways, err
}

func (way *wayBack) readSent(ctx context.Context, db bun.IDB) error {
	way.sent = nil
	err := db.NewRaw(`SELECT settled_at FROM identity_letter WHERE about = ? AND kind = ? AND settled = 'sent' ORDER BY settled_at`, way.ID, LetterTakeOver).Scan(ctx, &way.sent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return err
}

// over is why a way that is open is over all the same, "" while it stands. s is the instance as
// it is now.
func (way wayBack) over(ctx context.Context, db bun.IDB, s *accountAccessState, now time.Time) (string, error) {
	switch {
	case s.instanceOwner() != way.Owner:
		return "another-owner", nil
	case s.storedRole(way.Manager) != auth.PlaceManager.Role():
		return "manager-gone", nil
	case !way.LinkAt.IsZero() && !now.Before(way.LinkEndsAt):
		return "link-ran-out", nil
	}
	if _, ready := way.counted(now); !ready.IsZero() && !now.Before(ready.Add(takeOverWaits)) {
		return "not-taken", nil
	}
	away, err := db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).Where("concept = ?", conceptIdentityUser).
		Where("id IN (?)", bun.In([]string{way.Manager, conceptIdentityUser + ":" + way.Manager})).
		Where(`"createdAt" > ? AND (payload->>'active' IS DISTINCT FROM 'true' OR payload->>'place' IS DISTINCT FROM ?)`, way.AskedAt, string(auth.PlaceManager)).Exists(ctx)
	if err != nil || away {
		return "manager-gone", err
	}
	here, how, err := ownerWasHere(ctx, db, way.Kind, way.Owner)
	if err != nil || here.After(way.AskedAt) {
		return how, err
	}
	return "", nil
}

// ownerWasHere is when the Owner was last seen here, as far as it matters to a kind of way, and
// how. A sign-in matters to both. It ends a way itself (CallOffRecovery), and what is read here
// is one at a node that knows of none. For the instance it matters too that a browser of theirs
// renewed its session. For a link it does not: they can be signed in and have no passkey left.
//
// The session of an agent provider or a program goes on without anybody, so it says nothing.
func ownerWasHere(ctx context.Context, db bun.IDB, kind, owner string) (last time.Time, how string, err error) {
	if last, err = lastTouchOf(ctx, db, owner); err != nil {
		return last, "", err
	}
	how = "signed-in"
	var rows []memorynodes.MemoryNode
	if err := db.NewSelect().Model(&rows).DistinctOn("id").Where("concept = ?", conceptIdentityAuthSession).
		Where("payload->>'subject' IN (?)", bun.In([]string{owner, conceptIdentityUser + ":" + owner})).
		Where("payload->>'source' IN ('oidc_cookie', 'bff_exchange')").OrderExpr(`id ASC, "createdAt" DESC`).Scan(ctx); err != nil {
		return last, "", err
	}
	for _, row := range rows {
		p := accountRowPayload(row)
		for _, seen := range []struct{ field, how string }{{"firstAuthenticatedAt", "signed-in"}, {"lastRefreshedAt", "at-work"}} {
			stored := stringFromAny(p[seen.field])
			if stored == "" || seen.how == "at-work" && kind != WayBackInstance {
				continue
			}
			at, err := time.Parse(time.RFC3339Nano, stored)
			if err != nil {
				return last, "", fmt.Errorf("session %s: %s cannot be read: %w", BareShortId(row.ID), seen.field, err)
			}
			if at.After(last) {
				last, how = at, seen.how
			}
		}
	}
	return last, how, nil
}

// counted is how much has counted by then, from each letter that went out until the next one and
// for a week at most, and since when that is enough, zero while it is not.
func (way wayBack) counted(now time.Time) (counted time.Duration, ready time.Time) {
	for i, at := range way.sent {
		until := now
		if i+1 < len(way.sent) && way.sent[i+1].Before(until) {
			until = way.sent[i+1]
		}
		days := min(max(until.Sub(at), 0), takeOverLetter)
		if left := takeOverNeeds - counted; ready.IsZero() && days >= left {
			ready = at.Add(left)
		}
		counted += days
	}
	return counted, ready
}

// nextLetter is when the letter after the last one is due: a week later, or at the moment that
// all days have counted, if that comes first.
func (way wayBack) nextLetter() time.Time {
	if len(way.sent) == 0 {
		return way.AskedAt
	}
	last := way.sent[len(way.sent)-1]
	if counted, _ := way.counted(last); counted < takeOverNeeds {
		return last.Add(min(takeOverNeeds-counted, takeOverLetter))
	}
	return last.Add(takeOverLetter)
}

// shown is a way as the two see it.
func (way wayBack) shown(now time.Time) WayBack {
	at := func(moment time.Time) string {
		if moment.IsZero() {
			return ""
		}
		return moment.UTC().Format(time.RFC3339)
	}
	out := WayBack{Kind: way.Kind, AskedAt: at(way.AskedAt), LetterAt: at(way.LetterAt), LetterOwed: way.LetterAt.IsZero()}
	if way.Kind == WayBackInstance {
		counted, ready := way.counted(now)
		out.Days, out.Needed, out.Ready = min(int(counted/(24*time.Hour)), takeOverDays), takeOverDays, !ready.IsZero()
		if out.Ready {
			out.ReadyUntil = at(ready.Add(takeOverWaits))
		}
		out.LetterOwed = !out.Ready && !now.Before(way.nextLetter())
		return out
	}
	if out.LinkSent = !way.LinkAt.IsZero(); out.LinkSent {
		out.LinkAt, out.LinkEndsAt = at(way.LinkAt), at(way.LinkEndsAt)
	} else if !way.LetterAt.IsZero() {
		due := way.LetterAt.Add(wayBackWait)
		out.LinkAt, out.LetterOwed = at(due), !now.Before(due)
	}
	return out
}

// WaysBack are the ways back that stand, for the Owner whom they are about and the Manager who
// started them. Anybody else reads that there is none.
func (e *MemQLEngine) WaysBack(ctx context.Context, reader string, now time.Time) ([]WayBack, error) {
	db := e.database()
	if db == nil {
		return nil, errors.New("way back: this node has no database")
	}
	if !auth.PlacesDecide() {
		return nil, nil
	}
	reader = BareShortId(reader)
	open, err := openWaysBack(ctx, db)
	open = slices.DeleteFunc(open, func(way wayBack) bool { return reader != way.Owner && reader != way.Manager })
	if err != nil || len(open) == 0 {
		return nil, err
	}
	s, err := loadAccountAccess(ctx, db, "self")
	if err != nil {
		return nil, err
	}
	var out []WayBack
	for _, way := range open {
		over, err := way.over(ctx, db, s, now)
		if err != nil {
			return nil, err
		}
		if over == "" {
			out = append(out, way.shown(now))
		}
	}
	return out, nil
}

// mayActOnWaysBack is refuseWhoMayNot for an act, before anything is held or loaded for it.
func (e *MemQLEngine) mayActOnWaysBack(ctx context.Context, act WayBackAct, ownerToo bool) error {
	db := e.database()
	if db == nil {
		return errors.New("way back: this node has no database")
	}
	if !auth.PlacesDecide() {
		return ErrNoPermissionsHere
	}
	return refuseWhoMayNot(ctx, db, act.Actor, ownerToo)
}

// refuseWhoMayNot refuses whoever is neither the Manager nor, where the Owner may too, the Owner,
// by their row alone. What it lets through is judged again with everything held.
func refuseWhoMayNot(ctx context.Context, db bun.IDB, actor string, ownerToo bool) error {
	row, _, err := authorityRow(ctx, db, conceptIdentityUser, BareShortId(actor))
	if err != nil {
		return err
	}
	if role := auth.StoredRole(accountRowPayload(row)); role != auth.PlaceManager.Role() && !(ownerToo && role == auth.RoleOwner) {
		return ErrWayBackNotYours
	}
	return nil
}

// whileWaysHeld runs change with the ways that stand, while nobody else changes one, a person or
// an owner. Those that are over are closed first, and stay closed when change refuses.
func (e *MemQLEngine) whileWaysHeld(ctx context.Context, act WayBackAct, via string, change func(ctx context.Context, w *accountAccessWriter, stand []wayBack) error) error {
	db := e.database()
	if db == nil {
		return errors.New("way back: this node has no database")
	}
	if !auth.PlacesDecide() {
		return ErrNoPermissionsHere
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var written []memorynodes.Node
	var refused *BuiltinRefusal
	stored := false // but for the commit
	err := db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		s, err := loadAccountAccess(ctx, tx, "self")
		if err != nil {
			return err
		}
		if act.Session != "" {
			session, found, err := readSessionAccount(ctx, tx, act.Session)
			if err != nil {
				return err
			}
			if found && (BareShortId(session.UserID) != BareShortId(act.Actor) || session.AccountID != "self") {
				return ErrWayBackNotYours
			}
		}
		ctx, w := e.newAccountAccessWriter(ctx, tx, s, BareShortId(act.Actor), accountAuthorityMutation{}, via)
		open, err := openWaysBack(ctx, tx)
		if err != nil {
			return err
		}
		var stand []wayBack
		for _, way := range open {
			over, err := way.over(ctx, tx, s, act.Now)
			if err == nil && over != "" {
				err = w.endWayBack(ctx, way, over, WayBackAct{Now: act.Now})
			}
			if err != nil {
				return err
			}
			if over == "" {
				stand = append(stand, way)
			}
		}
		closed := len(w.written)
		if err := tx.RunInTx(ctx, nil, func(_ context.Context, tx bun.Tx) error { // it gets the context of the transaction around it
			w.tx = tx
			return change(ctx, w, stand)
		}); errors.As(err, &refused) {
			w.written = w.written[:closed]
		} else if err != nil {
			return err
		}
		written, stored = w.written, true
		return nil
	})
	if err != nil && stored && refused == nil && act.taking != nil && *act.taking != "" {
		taken, unread := wayIsTaken(ctx, db, *act.taking)
		if unread != nil {
			return fmt.Errorf("%w: %w: %w", ErrOwnershipUncertain, err, unread)
		}
		if taken {
			e.Logger.Warn("way back: the instance changed hands, and the answer of the commit was lost", "error", err.Error())
			err = nil
		}
	}
	if err != nil {
		return err
	}
	e.announceAccountAccessWrites(ctx, BareShortId(act.Actor), written)
	if refused != nil {
		return refused
	}
	return nil
}

// wayIsTaken says whether the instance changed hands by a way, after a commit that gave an error
// (ownershipIsStored has why).
func wayIsTaken(ctx context.Context, db *bun.DB, way string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	var how string
	err := db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT ended FROM identity_way_back WHERE id = ?`, way).Scan(&how)
	})
	return how == "taken", err
}

func wayOfKind(ways []wayBack, kind string) (wayBack, bool) {
	for _, way := range ways {
		if way.Kind == kind {
			return way, true
		}
	}
	return wayBack{}, false
}

// whoTouched refuses whoever may not become the Owner: the passkey has ended since they touched
// it, or their address is not shown to be theirs.
func (w *accountAccessWriter) whoTouched(ctx context.Context, passkey string) error {
	if addressNotShown(accountRowPayload(w.s.users[w.actor])) {
		return ErrAddressNotShown
	}
	if passkey == "" {
		return nil
	}
	row, _, err := authorityRow(ctx, w.tx, conceptIdentityIdentity, passkey)
	if err != nil {
		return err
	}
	if p := accountRowPayload(row); p["identityType"] != "passkey" || !boolFromAny(p["active"]) || BareShortId(stringFromAny(p["userId"])) != w.actor {
		return ErrSignInEnded
	}
	return nil
}

// StartWayBack starts one for the Owner. A Manager who asks again reads how theirs stands.
func (e *MemQLEngine) StartWayBack(ctx context.Context, act WayBackAct) (WayBack, error) {
	var out WayBack
	if err := e.mayActOnWaysBack(ctx, act, false); err != nil {
		return out, err
	}
	err := e.whileWaysHeld(ctx, act, "wayBackStarted", func(ctx context.Context, w *accountAccessWriter, stand []wayBack) error {
		owner := w.s.instanceOwner()
		if act.Kind != WayBackLink && act.Kind != WayBackInstance || owner == "" || w.s.storedRole(w.actor) != auth.PlaceManager.Role() {
			return ErrWayBackNotYours
		}
		if way, ok := wayOfKind(stand, act.Kind); ok {
			out = way.shown(act.Now)
			return nil
		}
		_, addressed, err := noticeRecipient(ctx, w.tx, owner)
		if err != nil {
			return err
		}
		if !act.Letters || !addressed {
			return ErrWayBackNoLetters
		}
		soon, err := w.tx.NewSelect().Table("identity_way_back").Where("kind = ? AND owner_user_id = ? AND letter_at > ?", act.Kind, owner, act.Now.Add(-wayBackWait)).Exists(ctx)
		if err != nil {
			return err
		}
		if soon {
			return ErrWayBackTooSoon
		}
		if older, err := olderSignInNode(ctx, w.tx); err != nil {
			return err
		} else if older {
			return ErrWayBackOlderNode
		}
		letter, detail := LetterWayBack, map[string]any{}
		if act.Kind == WayBackInstance {
			if err := w.whoTouched(ctx, act.Passkey); err != nil || act.Passkey == "" {
				return err
			}
			letter, detail["passkeyId"] = LetterTakeOver, conceptIdentityIdentity+":"+BareShortId(act.Passkey)
		}
		way := wayBack{ID: id.NewShortId(), Kind: act.Kind, Owner: owner, Manager: w.actor, AskedAt: act.Now}
		last, _, err := ownerWasHere(ctx, w.tx, way.Kind, owner)
		if err != nil {
			return err
		}
		if last.After(way.AskedAt) { // the clock of another node is ahead: that was before this
			way.AskedAt = last
		}
		if _, err := w.tx.ExecContext(ctx, `INSERT INTO identity_way_back (id, kind, owner_user_id, manager_user_id, asked_at) VALUES (?, ?, ?, ?, ?)`,
			way.ID, way.Kind, way.Owner, way.Manager, way.AskedAt.UTC()); err != nil {
			return err
		}
		if err := writeIdentityLetter(ctx, w.tx, letter, way.ID, "first", owner, act.Now); err != nil {
			return err
		}
		out = way.shown(act.Now)
		return w.recordWayBack(ctx, way, "way_back_started", act, detail)
	})
	if err != nil {
		return WayBack{}, err
	}
	return out, nil
}

// TakeOver makes the Manager who asked for the instance its Owner, once the days have counted.
func (e *MemQLEngine) TakeOver(ctx context.Context, act WayBackAct) error {
	act.Kind, act.taking = WayBackInstance, new(string)
	if err := e.mayActOnWaysBack(ctx, act, false); err != nil {
		return err
	}
	return e.whileWaysHeld(ctx, act, "wayBackTaken", func(ctx context.Context, w *accountAccessWriter, stand []wayBack) error {
		way, ok := wayOfKind(stand, WayBackInstance)
		if w.actor == "" || w.s.storedRole(w.actor) != auth.PlaceManager.Role() || ok && way.Manager != w.actor {
			return ErrWayBackNotYours
		}
		if !ok || !way.shown(act.Now).Ready {
			return ErrWayBackTooEarly
		}
		if returns, err := comesWithTheirKey(ctx, w.tx, way.Owner, act.Now); err != nil {
			return err
		} else if returns {
			return ErrWayBackOwnerReturns
		}
		if err := w.whoTouched(ctx, act.Passkey); err != nil || act.Passkey == "" {
			return err
		}
		*act.taking = way.ID
		if err := w.endWayBack(ctx, way, "taken", act); err != nil {
			return err
		}
		if err := w.forgetHandover(ctx); err != nil {
			return err
		}
		former, addressed, err := noticeRecipient(ctx, w.tx, way.Owner)
		if err != nil {
			return err
		}
		if addressed {
			// At this address, whatever becomes of it: from now on others can change it.
			if _, err := w.tx.ExecContext(ctx, `INSERT INTO identity_letter (id, kind, about, round, recipient_user_id, due_at, address) VALUES (?, ?, ?, 'taken', ?, ?, ?)`,
				id.NewShortId(), LetterTakenOver, way.ID, way.Owner, act.Now, former.Email); err != nil {
				return err
			}
		}
		// Whoever was only away keeps their standing: the Manager's place is free at this moment.
		plan := &handOverPlan{is: HandOver{Former: TickedPerson{ID: way.Owner}}, says: HandOverAnswer{Former: AfterHandOver{Is: BecomesManager}}}
		written, err := e.changeOwners(ctx, w.tx, w.s, w.actor, ownersChange{action: "take_over", former: way.Owner,
			instance: w.actor, organization: w.actor, named: w.s.namedOwner(), now: act.Now, plan: plan})
		w.written = append(w.written, written...)
		return err
	})
}

// comesWithTheirKey reports whether the Owner is on their way back with a recovery key: it waits,
// or it opened less than a day ago.
func comesWithTheirKey(ctx context.Context, db bun.IDB, owner string, now time.Time) (bool, error) {
	keys, err := recoveryKeysOf(ctx, db, owner)
	if err != nil {
		return false, err
	}
	for _, row := range keys {
		key := recoveryKeyOf(row, memorynodes.MemoryNode{})
		opens, err := key.time("opensAt")
		if err != nil {
			return false, err
		}
		if key.letterOwed() || !opens.IsZero() && now.Before(opens.Add(recoveryWait)) {
			return true, nil
		}
	}
	return false, nil
}

// forgetHandover takes back what the former Owner had begun on the ownership page: whom they
// invited, and whom it was to go to.
func (w *accountAccessWriter) forgetHandover(ctx context.Context) error {
	stored, err := json.Marshal(ownerSettings{Revision: id.NewShortId()})
	if err == nil {
		_, err = w.tx.ExecContext(ctx, "UPDATE identity_ownership SET state=?::jsonb WHERE account_id='instance'", string(stored))
	}
	return err
}

// EndWayBack ends one, for its Owner or the Manager who started it. One that is over is no error.
func (e *MemQLEngine) EndWayBack(ctx context.Context, act WayBackAct) error {
	if err := e.mayActOnWaysBack(ctx, act, true); err != nil {
		return err
	}
	return e.whileWaysHeld(ctx, act, "wayBackEnded", func(ctx context.Context, w *accountAccessWriter, stand []wayBack) error {
		if w.actor == "" || w.actor != w.s.instanceOwner() && w.s.storedRole(w.actor) != auth.PlaceManager.Role() {
			return ErrWayBackNotYours
		}
		way, ok := wayOfKind(stand, act.Kind)
		if !ok {
			return nil
		}
		return w.endWayBack(ctx, way, "ended", act)
	})
}

// endWayBack closes a way and the link that it made, unless that is what was used.
func (w *accountAccessWriter) endWayBack(ctx context.Context, way wayBack, how string, by WayBackAct) error {
	if _, err := w.tx.ExecContext(ctx, `UPDATE identity_way_back SET ended_at = ?, ended = ? WHERE id = ? AND ended_at IS NULL`, by.Now.UTC(), how, way.ID); err != nil {
		return err
	}
	if err := w.endLink(ctx, way.LinkID, by.Now); err != nil {
		return err
	}
	return w.recordWayBack(ctx, way, "way_back_ended", by, map[string]any{"how": how})
}

// endLink ends a link for a passkey that nobody has used.
func (w *accountAccessWriter) endLink(ctx context.Context, link string, now time.Time) error {
	if link == "" {
		return nil
	}
	row, found, err := authorityRow(ctx, w.tx, conceptIdentityEnrolmentToken, link)
	p := accountRowPayload(row)
	if err != nil || !found || stringFromAny(p["consumedAt"]) != "" || stringFromAny(p["revokedAt"]) != "" {
		return err
	}
	p["revokedAt"] = storedTime(now)
	return w.appendRow(ctx, conceptIdentityEnrolmentToken, link, p)
}

// endWaysBackOf ends every way that is about an Owner: they signed in, came back with their
// recovery key, or handed the instance on. The caller holds the lock of all authority.
func (w *accountAccessWriter) endWaysBackOf(ctx context.Context, owner, how string, by WayBackAct) error {
	open, err := openWaysBack(ctx, w.tx)
	if err != nil {
		return err
	}
	for _, way := range open {
		if way.Owner == BareShortId(owner) {
			if err := w.endWayBack(ctx, way, how, by); err != nil {
				return err
			}
		}
	}
	return nil
}

// WayBackWaits reports whether a way back is open for somebody, for a sign-in of theirs. Hardly
// anybody has one, so no sign-in holds a lock for it before this says so.
func (e *MemQLEngine) WayBackWaits(ctx context.Context, person string) (bool, error) {
	db := e.database()
	if db == nil {
		return false, errors.New("way back: this node has no database")
	}
	return db.NewSelect().Table("identity_way_back").Where("ended_at IS NULL AND owner_user_id = ?", BareShortId(person)).Exists(ctx)
}

// recordWayBack writes what happened to a way into the audit log. by is who did it, nobody for
// what the instance did itself.
func (w *accountAccessWriter) recordWayBack(ctx context.Context, way wayBack, action string, by WayBackAct, detail map[string]any) error {
	detail["kind"], detail["wayBack"] = way.Kind, way.ID
	actor, person := "", map[string]any{}
	if who := BareShortId(by.Actor); who != "" {
		row, _, err := authorityRow(ctx, w.tx, conceptIdentityUser, who)
		if err != nil {
			return err
		}
		actor, person = conceptIdentityUser+":"+who, accountRowPayload(row)
	}
	return w.appendRow(ctx, conceptIdentityAuditEvent, id.NewShortId(), map[string]any{
		"occurredAt": storedTime(by.Now), "category": "identity", "action": action, "outcome": "success", "failureReason": "",
		"actorUserId": actor, "actorEmail": stringFromAny(person["primaryEmail"]), "actorRole": stringFromAny(person["role"]),
		"actorIdentityId": "", "targetType": "user", "targetId": way.Owner, "targetEmail": "",
		"detail": detail, "sourceIP": by.SourceIP, "userAgent": by.UserAgent, "correlationId": w.correlationId, "prevEventHash": "",
	})
}

// The letters of a way back: the one that tells the Owner, the one with the link, the one that
// says each week that the Manager asked for the instance, and the one that says it is theirs now.
const (
	LetterWayBack     = "way-back"
	LetterWayBackLink = "way-back-link"
	LetterTakeOver    = "take-over"
	LetterTakenOver   = "taken-over"
)

// readWayBack asks whether the way that a letter is about still stands.
func (letter *IdentityLetter) readWayBack(ctx context.Context, db bun.IDB, now time.Time) (stands bool, err error) {
	s, err := loadAccountAccess(ctx, db, "self")
	if err != nil {
		return false, err
	}
	way, stands, err := letter.row.wayBack(ctx, db, s, now)
	if counted, ready := way.counted(now); !ready.IsZero() {
		letter.OpensAt = ready.Add(takeOverWaits)
	} else {
		letter.DaysLeft = int((takeOverNeeds - counted + 24*time.Hour - 1) / (24 * time.Hour))
	}
	return stands, err
}

// wayBack is the way that a letter is about, and whether it stands.
func (letter identityLetterRow) wayBack(ctx context.Context, db bun.IDB, s *accountAccessState, now time.Time) (wayBack, bool, error) {
	open, err := openWaysBack(ctx, db)
	if err != nil {
		return wayBack{}, false, err
	}
	for _, way := range open {
		if way.ID == letter.About && way.Owner == letter.Recipient {
			over, err := way.over(ctx, db, s, now)
			return way, err == nil && over == "", err
		}
	}
	return wayBack{}, false, nil
}

// wayBackLetterIsOut settles a letter of a way back. With the one that tells the Owner the day
// begins, and the letter with the link is due when it is over.
func (e *MemQLEngine) wayBackLetterIsOut(ctx context.Context, tx bun.Tx, letter identityLetterRow, now time.Time) ([]memorynodes.Node, error) {
	if _, err := tx.ExecContext(ctx, accountAuthorityLock); err != nil {
		return nil, err
	}
	first, err := settleIdentityLetter(ctx, tx, letter.ID, "sent", now)
	if err != nil || !first {
		return nil, err
	}
	s, err := loadAccountAccess(ctx, tx, "self")
	if err != nil {
		return nil, err
	}
	way, stands, err := letter.wayBack(ctx, tx, s, now)
	if err != nil {
		return nil, err
	}
	if !stands {
		if letter.Kind != LetterWayBackLink { // it was ended while its letter was on its way: the next one waits for it
			_, err = tx.ExecContext(ctx, `UPDATE identity_way_back SET letter_at = ? WHERE id = ?`, now.UTC(), letter.About)
		}
		return nil, err
	}
	ctx, w := e.newAccountAccessWriter(ctx, tx, s, "", accountAuthorityMutation{}, "wayBackLetterIsOut")
	if letter.Kind == LetterWayBackLink {
		if _, err := tx.ExecContext(ctx, `UPDATE identity_way_back SET link_at = ? WHERE id = ?`, now.UTC(), way.ID); err != nil {
			return nil, err
		}
		return w.written, w.recordWayBack(ctx, way, "way_back_link_sent", WayBackAct{Now: now}, map[string]any{})
	}
	if letter.Kind == LetterTakeOver { // it is among way.sent by now
		if _, err := tx.ExecContext(ctx, `UPDATE identity_way_back SET letter_at = ? WHERE id = ?`, now.UTC(), way.ID); err != nil {
			return nil, err
		}
		if err := writeIdentityLetter(ctx, tx, LetterTakeOver, way.ID, storedTime(now), way.Owner, way.nextLetter()); err != nil {
			return nil, err
		}
		return w.written, w.recordWayBack(ctx, way, "way_back_letter_sent", WayBackAct{Now: now}, map[string]any{"days": way.shown(now).Days})
	}
	if _, err := tx.ExecContext(ctx, `UPDATE identity_way_back SET letter_at = ? WHERE id = ?`, now.UTC(), way.ID); err != nil {
		return nil, err
	}
	if err := writeIdentityLetter(ctx, tx, LetterWayBackLink, way.ID, "link", way.Owner, now.Add(wayBackWait)); err != nil {
		return nil, err
	}
	return w.written, w.recordWayBack(ctx, way, "way_back_letter_sent", WayBackAct{Now: now}, map[string]any{})
}

// wayBackLetterBounced takes back what a letter of a way back had counted for. The caller has
// marked it, and holds the lock of all authority. sent is when it went out.
func (e *MemQLEngine) wayBackLetterBounced(ctx context.Context, tx bun.Tx, letter identityLetterRow, sent, now time.Time) ([]memorynodes.Node, error) {
	s, err := loadAccountAccess(ctx, tx, "self")
	if err != nil {
		return nil, err
	}
	way, stands, err := letter.wayBack(ctx, tx, s, now)
	if err != nil || !stands {
		return nil, err
	}
	ctx, w := e.newAccountAccessWriter(ctx, tx, s, "", accountAuthorityMutation{}, "wayBackLetterBounced")
	if letter.Kind == LetterWayBackLink || !way.LinkAt.IsZero() {
		return w.written, w.endWayBack(ctx, way, "letter-came-back", WayBackAct{Now: now})
	}
	// A day after the one that came back, so that nobody is sent one after the other.
	due := sent.Add(wayBackWait)
	var last any
	if n := len(way.sent); n > 0 {
		last = way.sent[n-1].UTC()
		if sent.Before(way.sent[n-1]) {
			due = way.nextLetter()
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE identity_way_back SET letter_at = ? WHERE id = ?`, last, way.ID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE identity_letter SET settled_at = ?, settled = 'over' WHERE about = ? AND kind = ? AND settled_at IS NULL`, now.UTC(), way.ID, LetterWayBackLink); err != nil {
		return nil, err
	}
	if err := owedAgain(ctx, tx, letter, now, due); err != nil {
		return nil, err
	}
	return w.written, w.recordWayBack(ctx, way, "way_back_letter_came_back", WayBackAct{Now: now}, map[string]any{"days": way.shown(now).Days})
}

// NewLink is a link for a passkey as a sign-in node made it: the engine gets its hash alone.
type NewLink struct{ ID, Hash string }

// WayBackLinkFor stores the link that a letter of a way back is about to take to the Owner. One
// that was made before for a letter that did not go is ended. It answers when the link is over.
func (e *MemQLEngine) WayBackLinkFor(ctx context.Context, letter IdentityLetter, link NewLink, now time.Time) (time.Time, error) {
	ends := now.Add(wayBackLink)
	err := e.whileWaysHeld(ctx, WayBackAct{Now: now}, "wayBackLink", func(ctx context.Context, w *accountAccessWriter, stand []wayBack) error {
		way, ok := wayOfKind(stand, WayBackLink)
		if letter.Kind != LetterWayBackLink || !ok || way.ID != letter.row.About || way.LetterAt.IsZero() || now.Before(way.LetterAt.Add(wayBackWait)) || !way.LinkAt.IsZero() {
			return ErrWayBackOver
		}
		if err := w.endLink(ctx, way.LinkID, now); err != nil {
			return err
		}
		if err := w.appendRow(ctx, conceptIdentityEnrolmentToken, link.ID, map[string]any{
			"userId": conceptIdentityUser + ":" + way.Owner, "tokenHash": link.Hash, "issuedBy": conceptIdentityUser + ":" + way.Manager,
			"expiresAt": storedTime(ends), "consumedAt": "", "consumedFromIP": "", "revokedAt": "", "sourceIP": "",
		}); err != nil {
			return err
		}
		_, err := w.tx.ExecContext(ctx, `UPDATE identity_way_back SET link_id = ?, link_ends_at = ? WHERE id = ?`, BareShortId(link.ID), ends.UTC(), way.ID)
		return err
	})
	return ends, err
}

// SpendWayBackLink uses a link up, if a way back made it, and ends every way of its Owner. It
// answers false for any other link. ErrWayBackOver says that the way was over by now: then the
// link gives nothing.
func (e *MemQLEngine) SpendWayBackLink(ctx context.Context, link string, by WayBackAct) (bool, error) {
	db := e.database()
	if db == nil {
		return false, errors.New("way back: this node has no database")
	}
	link = BareShortId(link)
	if ours, err := db.NewSelect().Table("identity_way_back").Where("link_id = ?", link).Exists(ctx); err != nil || !ours {
		return false, err
	}
	if !auth.PlacesDecide() {
		return true, ErrWayBackOver
	}
	return true, e.whileWaysHeld(ctx, WayBackAct{Now: by.Now}, "wayBackUsed", func(ctx context.Context, w *accountAccessWriter, stand []wayBack) error {
		way, ok := wayOfKind(stand, WayBackLink)
		if !ok || way.LinkID != link {
			return ErrWayBackOver
		}
		row, _, err := authorityRow(ctx, w.tx, conceptIdentityEnrolmentToken, link)
		if err != nil {
			return err
		}
		p := accountRowPayload(row)
		if stringFromAny(p["consumedAt"]) != "" || stringFromAny(p["revokedAt"]) != "" {
			return ErrWayBackOver
		}
		p["consumedAt"], p["consumedFromIP"] = storedTime(by.Now), by.SourceIP
		if err := w.appendRow(ctx, conceptIdentityEnrolmentToken, link, p); err != nil {
			return err
		}
		by.Actor = way.Owner
		return w.endWaysBackOf(ctx, way.Owner, "used", by)
	})
}
