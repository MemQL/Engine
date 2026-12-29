package memql

// way_back_letters.go -- WHAT THE LETTERS NEED CAN'T BE CHANGED MEANWHILE.
//
// While a way back for the Owner waits, one that the Manager started (way_back.go) or their
// recovery key (recovery_key_use.go), nobody but the Owner changes the connection that sends the
// letters, its secrets, or the address that they go to. Not somebody else's call, and no work of
// the server either: whoever could would keep the Owner from hearing of it, or have the link.
// Who the letters are from is a setting of the nodes alone, and no row.
//
// Each such write asks one question, lettersAreKept, under the lock of all authority, and is
// stored before that lock is let go. So a way starts before the write, which is refused then, or
// after it.

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
)

// ErrLettersAreKept refuses such a write.
var ErrLettersAreKept = &BuiltinRefusal{
	Status: 9, // FailedPrecondition
	Code:   "way_back_waits",
	Sentence: "a way back for the Owner waits for its letters, so only the Owner changes what sends them and the address they go to. " +
		"Whoever started it can end it first",
}

// settingKinds are the kinds of a setting, which has a name.
var settingKinds = map[string]bool{
	"v1:platform:globalSecret": true, "v1:platform:partitionSecret": true,
	conceptGlobalVariable: true, conceptPartitionVariable: true,
}

// sendsLetters reports whether a setting is one of the connection that sends the letters.
func sendsLetters(name any) bool {
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(stringFromAny(name))), "EMAIL_ACS_")
}

// settingOfLetters reports whether a write is of such a setting, by the name that it has or gets.
func (s *bunStore) settingOfLetters(ctx context.Context, node *memorynodes.MemoryNode) (bool, error) {
	if !settingKinds[node.Concept] || !auth.PlacesDecide() {
		return false, nil
	}
	var next map[string]any
	if err := json.Unmarshal(node.Payload, &next); err != nil {
		return false, err
	}
	if sendsLetters(next["name"]) {
		return true, nil
	}
	prior, _, err := authorityRow(ctx, s.db, node.Concept, node.ID)
	return sendsLetters(accountRowPayload(prior)["name"]), err
}

// refuseSettingOfLetters refuses the write of such a setting while the letters are kept. That it
// was used is no change of it.
func refuseSettingOfLetters(ctx context.Context, db bun.IDB, node *memorynodes.MemoryNode) error {
	var next map[string]any
	if err := json.Unmarshal(node.Payload, &next); err != nil {
		return err
	}
	prior, found, err := authorityRow(ctx, db, node.Concept, node.ID)
	if err != nil {
		return err
	}
	before := accountRowPayload(prior)
	delete(before, "lastUsedAt")
	delete(next, "lastUsedAt")
	if found && reflect.DeepEqual(before, next) {
		return nil
	}
	return refuseWhileLettersAreKept(ctx, db)
}

// refuseWhileLettersAreKept refuses everybody but the Owner while a way back waits. The caller
// holds the lock of all authority.
func refuseWhileLettersAreKept(ctx context.Context, db bun.IDB) error {
	owner, kept, err := lettersAreKept(ctx, db, time.Now())
	if err != nil || !kept {
		return err
	}
	asking, failures := auth.ContextHearingReadFailures(ctx)
	subject, _ := auth.SubjectFromContext(ctx)
	if BareShortId(subject.UserId) == owner && isTheOwner(asking) {
		return nil
	}
	if unread := failures.Err(); unread != nil {
		auth.NoteReadFailure(ctx, unread)
		return unreadRefusal(ctx, "way_back_unavailable", "who you are in this organization", unread)
	}
	return ErrLettersAreKept
}

// lettersAreKept is that question: who the Owner is, and whether a way back waits for them.
func lettersAreKept(ctx context.Context, db bun.IDB, now time.Time) (owner string, kept bool, err error) {
	if !auth.PlacesDecide() {
		return "", false, nil
	}
	owners, err := activePrimaryOwners(ctx, db)
	if err != nil || len(owners) != 1 {
		return "", false, err
	}
	owner = owners[0]
	keys, err := recoveryKeysOf(ctx, db, owner)
	if err != nil {
		return "", false, err
	}
	for _, row := range keys {
		key := recoveryKeyOf(row, memorynodes.MemoryNode{})
		opens, err := key.time("opensAt")
		if err != nil {
			return "", false, err
		}
		if key.letterOwed() || now.Before(opens) {
			return owner, true, nil
		}
	}
	open, err := openWaysBack(ctx, db)
	if err != nil || len(open) == 0 {
		return owner, false, err
	}
	s, err := loadAccountAccess(ctx, db, "self")
	if err != nil {
		return "", false, err
	}
	for _, way := range open {
		over, err := way.over(ctx, db, s, now)
		if err != nil || over == "" {
			return owner, err == nil, err
		}
	}
	return owner, false, nil
}
