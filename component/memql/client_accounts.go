package memql

// Being in a client account. Primary staff reach a client account only when
// that account admitted them. This file holds the rule's pieces that do not
// need the loaded account state: which membership rows place a person, which
// row speaks for a person in a group (membershipPlace), and the per-request
// answer for every client account at once. accountAccessState.inAccount is
// the same answer over one loaded account. The two go through membershipPlace
// and accountOwnGroup, so they cannot disagree about a row they both see.
//
// Whoever asks what a place opens for whoever calls reads it through
// callerAccountRoles, which says what of it counts on the call.

import (
	"context"
	"strings"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// The membership origins that place a primary person in a client account
// without an approval. Only account access management may write them: the
// store refuses any other writer that would create one
// (validateAccountAuthorityAppend), so a lifecycle writer cannot mint a place.
const (
	membershipOriginTransfer = "transfer" // the previous owner's place after a transfer
	membershipOriginBoundary = "boundary" // placed, or made to count as it stood, by the one-time pass
	membershipOriginCreator  = "creator"  // the primary person who created the account
)

// membershipPlaces: one active membership row of an account's own group
// places a primary person in that account only when the account gave it.
//
// Anyone who is not an operator is placed by the row itself: their rows are
// written by the account's own managers or by an invitation they accepted,
// and nothing about them changes in this step. An operator is placed by one
// of the counted origins, or by an approval from someone else. The approver
// being the person themselves never counts -- placesNewMembers refuses a
// self-placement, but a row that did not pass through that refusal must not
// let a person approve their own way in.
func membershipPlaces(payload map[string]any, userID string, operator bool) bool {
	if !operator {
		return true
	}
	switch stringFromAny(payload["origin"]) {
	case membershipOriginTransfer, membershipOriginBoundary, membershipOriginCreator:
		return true
	}
	approver := BareShortId(stringFromAny(payload["clientApprovedBy"]))
	return approver != "" && approver != BareShortId(userID)
}

// membershipAccountRole is the role an account's own membership row gives: its
// organizationRole when that is a valid role other than Owner (the single
// Owner is derived from account.ownerUserId), else Viewer, role()'s rule for a
// client account.
func membershipAccountRole(payload map[string]any) auth.AccountRole {
	role := auth.AccountRole(stringFromAny(payload["organizationRole"]))
	if auth.ValidAccountRole(role) && role != auth.AccountOwner {
		return role
	}
	return auth.AccountViewer
}

// clientAccountRoles is every CLIENT account one person is in, keyed by bare
// account id, with the role that account gave them. It never contains "self":
// the primary account keeps its cluster-role meaning and is answered by role().
// It is what the rows say of somebody who is named. What the caller's own place
// opens is callerAccountRoles' to say.
//
// It is read from rows on every request, never from memory one node holds,
// because a place given on one replica must be seen on the next request to
// another. It is memoised for the request when the account scope memo is
// installed and correct without it: the memo is a cost measure, never a
// correctness input (membershipsFor's rule).
//
// It deliberately does not call loadAccountAccess, which reads every user,
// group, membership, invitation and grant: this runs on authorization paths,
// so it reads only the person's own row, the account rows, the person's own
// membership rows and the groups those place them by
// (readClientAccountRoles).
//
// A FAILED READ ANSWERS NOTHING (nobody is in anything) and is noted with
// auth.NoteReadFailure, activeGroupIdsForUser's rule: the tolerant answer for
// a gate that widens, and a caller that would rather refuse can see the note,
// also one that the memo answers.
func (e *MemQLEngine) clientAccountRoles(ctx context.Context, userID string) map[string]auth.AccountRole {
	roles, _, _ := e.accountRolesForBoundary(ctx, userID)
	return roles
}

// Resolve the primary restriction in the same snapshot as client roles.
// Keep self out of the client map and avoid another per-row account lookup.
// The zero value is an account without an owner of its own, whose rows stay with
// their tier. So whoever could not read which it is answers split, with no role.
//
// role is the place that the organization approved, which is what counts for somebody the boundary
// judges. written is the one that is written down for them, however they came to it
// (writtenPrimaryRole), and counts for everybody else. Both are the Owner's for whoever stands
// over the account (standsOverOrganization). Whoever is suspended has neither, but that
// they are a Viewer: their session may still be open, and they only look in it as before.
type primaryAccess struct {
	split         bool
	role, written auth.AccountRole
}

func (e *MemQLEngine) accountRolesForBoundary(ctx context.Context, userID string) (map[string]auth.AccountRole, primaryAccess, error) {
	userID = BareShortId(strings.TrimSpace(userID))
	entry := &clientRolesEntry{}
	if memo, _ := ctx.Value(accountScopeMemoKey{}).(*accountScopeMemo); memo != nil {
		entry = memo.clientRolesEntry(userID)
	}
	entry.once.Do(func() {
		entry.roles, entry.err = e.readAccountRoles(ctx, userID, &entry.primary, false)
		if entry.err != nil {
			entry.primary = primaryAccess{split: true}
		}
	})
	auth.NoteReadFailure(ctx, entry.err)
	out := make(map[string]auth.AccountRole, len(entry.roles))
	for k, v := range entry.roles {
		out[k] = v
	}
	return out, entry.primary, entry.err
}

// callerAccountRoles is every client account that whoever calls is in, with what
// counts there of their place, and what they are to the primary account: the
// one reader for whatever such a place opens, changes or lets be handled at once.
//
// WITH A BADGE A PLACE COUNTS FOR NO MORE THAN THE TERMINAL'S OWN ROLE STANDS FOR
// (highestPlaceOnCall). A badge acts with the lower of two, its wearer's and the
// terminal's, and in an account the wearer's is the place that they have there.
// Their own role on the instance says how high the role on the call is, and does
// not limit the place, as it does not in their own session. Owning an account
// counts like a place in it, and so does standing over the primary account. Beside that
// owning the instance counts for nothing: no terminal lends an owner's role
// (auth.UsableBadgeCeiling).
//
// Every role stands for a Viewer's place at least, so this takes nobody out of an
// account. One that the instance made for itself stands for no higher place,
// wherever it ranks (accountRoleForClusterRole). What the account named for them
// (allowedApps) and what was granted to them is theirs with a badge too, and what
// counts of their place says whether they only read there.
//
// In somebody's own session, by a token of their own, in what the server does for
// them and in a role test all of their place counts. The request's memo holds what
// the rows say, for the two are the same person and can be asked in one request.
// What counts is worked out for each actor.
//
// A FAILED READ is answered as clientAccountRoles answers it, and returned as well.
func (e *MemQLEngine) callerAccountRoles(ctx context.Context) (map[string]auth.AccountRole, primaryAccess, error) {
	ac, _ := auth.AccessFromContext(ctx)
	if ac == nil {
		return map[string]auth.AccountRole{}, primaryAccess{}, nil
	}
	roles, primary, err := e.accountRolesForBoundary(ctx, ac.UserId)
	most := highestPlaceOnCall(ctx)
	primary.role, primary.written = placeAtMost(primary.role, most), placeAtMost(primary.written, most)
	return placesAtMost(roles, most), primary, err
}

// readCallerAccountRoles is the same for the client accounts, read past the
// request's memo and with nothing but the error where a read failed, as
// readClientAccountRoles does it (MayManageClientPerson).
func (e *MemQLEngine) readCallerAccountRoles(ctx context.Context) (map[string]auth.AccountRole, error) {
	ac, _ := auth.AccessFromContext(ctx)
	if ac == nil {
		return map[string]auth.AccountRole{}, nil
	}
	roles, err := e.readClientAccountRoles(ctx, BareShortId(strings.TrimSpace(ac.UserId)))
	return placesAtMost(roles, highestPlaceOnCall(ctx)), err
}

// placeOnCall is what counts on this call of a place that the caller was found to
// have, for a decision that has the account's rows in hand
// (accountHierarchyDecision).
func placeOnCall(ctx context.Context, place auth.AccountRole) auth.AccountRole {
	return placeAtMost(place, highestPlaceOnCall(ctx))
}

// highestPlaceOnCall is the highest place in an account that counts for whoever
// calls: with a badge the one that the terminal's own role stands for
// (auth.BadgeTerminalRole), and for everybody else the Owner's, which is no limit.
func highestPlaceOnCall(ctx context.Context) auth.AccountRole {
	if terminal, badge := auth.BadgeTerminalRole(ctx); badge {
		return accountRoleForClusterRole(string(terminal))
	}
	return auth.AccountOwner
}

// placeAtMost is the lower of a place and the highest that counts. No place stays none.
func placeAtMost(place, most auth.AccountRole) auth.AccountRole {
	if auth.AccountRoleRank(place) > auth.AccountRoleRank(most) {
		return most
	}
	return place
}

// placesAtMost lowers each place in roles so, and returns it.
func placesAtMost(roles map[string]auth.AccountRole, most auth.AccountRole) map[string]auth.AccountRole {
	for account, place := range roles {
		roles[account] = placeAtMost(place, most)
	}
	return roles
}

// readClientAccountRoles is the resolution itself, with a failed read told
// apart from "in no account" for a caller that must refuse on one and not
// answer as if the person were in nothing (MayManageClientPerson). userID is
// the bare id.
//
// IT READS THE PERSON'S OWN MEMBERSHIPS AND THE GROUPS THEY NAME, never the
// two concepts whole: this runs on every request of a person the client
// boundary judges. The account read stays whole, because it is one row per
// account and every active account must be asked whether it names the person
// as its owner.
//
// Under accountAuthorityLock it reads on the lock holder's transaction
// (authorityReader, authority_tx.go says why).
func (e *MemQLEngine) readClientAccountRoles(ctx context.Context, userID string) (map[string]auth.AccountRole, error) {
	return e.readAccountRoles(ctx, userID, nil, false)
}

// readAccountRoles answers an active person's roles. With anyState it answers
// where a person who is suspended is placed as well: it is for asking whose
// they are (MayManageClientPerson), never for what they may do.
func (e *MemQLEngine) readAccountRoles(ctx context.Context, userID string, primary *primaryAccess, anyState bool) (map[string]auth.AccountRole, error) {
	out := map[string]auth.AccountRole{}
	if e == nil {
		return out, nil
	}
	db := e.authorityReader(ctx)
	if db == nil || auth.PlacesDecide() {
		return out, nil // with places an account gives nobody a role
	}
	// Authorization evidence: the person's stored role decides whether they
	// are an operator, whose membership rows place them only when the account
	// gave them.
	//
	// This reads the newest user row and judges it with activeAuthorityUser
	// and the stored role string, the very evidence inAccount judges, rather
	// than through organizationUserRole: that one also drops a person whose
	// role slug the catalog does not know and treats a row with no `active`
	// key as active, and either difference would let the two answers disagree.
	user, found, err := authorityRow(ctx, db, conceptIdentityUser, userID)
	if err != nil {
		return nil, err
	}
	userPayload := accountRowPayload(user)
	found = found && (anyState || activeAuthorityUser(userPayload))
	if !found && primary == nil {
		return out, nil
	}
	stored := auth.StoredRole(userPayload)
	if anyState {
		stored = auth.StoredRoleInAnyState(userPayload)
	}
	operator := auth.IsClusterOperator(stored)

	// Authorization evidence: an account's status decides whether it places
	// anybody, and its owner reference is the Owner's place.
	accounts, err := authorityRows(ctx, db, conceptAccount)
	if err != nil {
		return nil, err
	}
	active := map[string]bool{}
	var organization map[string]any
	for _, row := range accounts {
		id := BareShortId(row.ID)
		p := accountRowPayload(row)
		if id == "self" && primary != nil && separateOwnership(p) {
			primary.split, organization = true, p
			if found && p["status"] == "active" && standsOverOrganization(p, userPayload, userID) {
				primary.role, primary.written = auth.AccountOwner, auth.AccountOwner
			}
		}
		if id == "" || id == "self" || stringFromAny(p["status"]) != "active" {
			continue
		}
		active[id] = true
		if BareShortId(stringFromAny(p["ownerUserId"])) == userID {
			out[id] = auth.AccountOwner
		}
	}

	if !found && !primary.split {
		return map[string]auth.AccountRole{}, nil
	}
	members, err := authorityMembershipsForUser(ctx, db, userID)
	if err != nil {
		return nil, err
	}
	if primary != nil && primary.split && primary.role == "" {
		membership := newestMembership(members, "acct-self", userID)
		role, written := approvedPrimaryRole(membership, userID), writtenPrimaryRole(organization, membership, userID, stored)
		if !found {
			if role = ""; written != auth.AccountViewer {
				written = ""
			}
		}
		if role != "" || written != "" {
			group, ok, err := authorityRow(ctx, db, conceptIdentityGroup, "acct-self")
			if err != nil {
				return nil, err
			}
			if ok && accountOwnGroup(accountRowPayload(group), "self") {
				primary.role, primary.written = role, written
			}
		}
	}
	if !found {
		return map[string]auth.AccountRole{}, nil
	}
	placed := map[string]auth.AccountRole{}
	asked := map[string]bool{}
	for _, row := range members {
		groupID := BareShortId(stringFromAny(accountRowPayload(row)["groupId"]))
		accountID := strings.TrimPrefix(groupID, "acct-")
		if !strings.HasPrefix(groupID, "acct-") || !active[accountID] || asked[accountID] {
			continue
		}
		asked[accountID] = true
		if _, owner := out[accountID]; owner {
			continue
		}
		if role := membershipPlace(members, groupID, userID, operator); role != "" {
			placed[accountID] = role
		}
	}
	if len(placed) == 0 {
		return out, nil
	}

	// Only the groups the person is placed by, under both spellings of each
	// id.
	groupIDs := make([]string, 0, 2*len(placed))
	for accountID := range placed {
		groupIDs = append(groupIDs, "acct-"+accountID, conceptIdentityGroup+":acct-"+accountID)
	}
	var groupRows []memorynodes.MemoryNode
	if err := db.NewSelect().Model(&groupRows).DistinctOn("id").
		Where("concept = ?", conceptIdentityGroup).
		Where("id IN (?)", bun.In(groupIDs)).
		OrderExpr(`id ASC, "createdAt" DESC`).Scan(ctx); err != nil {
		return nil, err
	}
	groups := authorityRowsByBareID(groupRows)
	for accountID, role := range placed {
		if accountOwnGroup(accountRowPayload(groups["acct-"+accountID]), accountID) {
			out[accountID] = role
		}
	}
	return out, nil
}

// authorityRowsByBareID keys the newest versions authorityRows (or a read
// ordered like it) answers by bare id, the way loadAccountAccess keys them.
//
// A row whose id was stored in BOTH spellings comes back twice, once per
// stored id, and becomes one entry here: the one that sorts last. That is the
// row a loaded account state keeps, and the resolver must keep the same one
// or the two would answer differently about a person. For an account's own
// group and its memberships the ids start "acct-", so the row kept is the
// canonical spelling; the engine stores only that spelling, so it is the
// newer of the two unless a bare row was inserted around the engine after it.
func authorityMembershipsForUser(ctx context.Context, db bun.IDB, userID string) (map[string]memorynodes.MemoryNode, error) {
	// ONLY THIS PERSON'S ROWS, in either spelling of their id. The filter
	// runs before the newest-version collapse, which is safe because the
	// store refuses a change of userId on an existing membership
	// (account_membership_immutable, account_authority_store.go): every
	// version of a row names the same person, so a row is kept or dropped
	// whole.
	var memberRows []memorynodes.MemoryNode
	if err := db.NewSelect().Model(&memberRows).DistinctOn("id").
		Where("concept = ?", conceptIdentityGroupMembership).
		Where("payload->>'userId' IN (?)", bun.In([]string{userID, conceptIdentityUser + ":" + userID})).
		OrderExpr(`id ASC, "createdAt" DESC`).Scan(ctx); err != nil {
		return nil, err
	}
	return authorityRowsByBareID(memberRows), nil
}

func authorityRowsByBareID(rows []memorynodes.MemoryNode) map[string]memorynodes.MemoryNode {
	byID := make(map[string]memorynodes.MemoryNode, len(rows))
	for _, row := range rows {
		byID[BareShortId(row.ID)] = row
	}
	return byID
}

// accountOwnGroup reports whether a group row is an account's own group:
// active, account-kind and tied to the account its id names. A group whose id
// merely starts with acct- places nobody. One test for inAccount and for the
// resolver.
func accountOwnGroup(group map[string]any, accountID string) bool {
	return stringFromAny(group["status"]) == "active" && stringFromAny(group["kind"]) == "account" &&
		BareShortId(stringFromAny(group["accountId"])) == accountID
}

// membershipPlace is the role a group's membership gives a person, "" for
// none. It is the ONE answer inAccount (over a loaded account state) and the
// resolver (from rows) both give, so the two cannot drift.
//
// BOTH SPELLINGS OF AN ID ARE ONE PERSON AND ONE GROUP. A membership's userId
// and groupId are compared bare, so a row that stores them canonical (the
// engine's own writes) and one that stores them bare (a direct insert) are
// rows of the same person in the same group.
//
// THE NEWEST ROW IS THE PLACE. A person has one membership of a group, at a
// derived id, and a second row for the same person and group is a second
// answer to "are they a member". The row written last decides, as the newest
// version decides for one id: a removal written after an older row ends the
// place that row gave, and an older approval does not survive a newer row
// nobody in the account gave. Rows written at the same instant are told
// apart by id, so the answer never follows map order.
//
// rows is keyed by bare row id (accountAccessState.members,
// authorityRowsByBareID); groupID and userID are bare.
func membershipPlace(rows map[string]memorynodes.MemoryNode, groupID, userID string, operator bool) auth.AccountRole {
	place := newestMembership(rows, groupID, userID)
	if place == nil || stringFromAny(place["status"]) != "active" || !membershipPlaces(place, userID, operator) {
		return ""
	}
	return membershipAccountRole(place)
}

// newestMembership is the payload of the row that speaks for a person in a
// group, membershipPlace's choice (the newest of the rows naming them in it,
// in either spelling, ties by id), or nil when no row names them. It is its
// own function so the account access roster says how a person came in from
// the very row that places them (accountAccessState.placedBy).
func newestMembership(rows map[string]memorynodes.MemoryNode, groupID, userID string) map[string]any {
	var newest memorynodes.MemoryNode
	var place map[string]any
	for _, row := range rows {
		p := accountRowPayload(row)
		if p == nil || BareShortId(stringFromAny(p["groupId"])) != groupID || BareShortId(stringFromAny(p["userId"])) != userID {
			continue
		}
		if place == nil || row.CreatedAt.After(newest.CreatedAt) || (row.CreatedAt.Equal(newest.CreatedAt) && row.ID > newest.ID) {
			newest, place = row, p
		}
	}
	return place
}
