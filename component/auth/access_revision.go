package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
)

// access_revision.go -- the revision of one person's effective access: a
// digest that stays the same while what they may do stays the same, and
// changes when it changes.
//
// # What goes in
//
// What the person MAY DO, and nothing about why:
//
//   - their role, which also decides what they rank above;
//   - their revocation counter, which a change of role and an
//     administrator's revocation raise, and which retires every token minted
//     before it;
//   - every (verb, resource) pair they hold across the instance, from
//     EffectiveCapabilities;
//   - every pair they hold in each organization they are in, from the
//     engine's per-organization answer.
//
// A pair they do not hold is not in it, whether their role never held it, a
// grant denies it or a limit on their role bars it: those are the same access.
// Where an answer came from is not in it either. A group now allowing what the
// role already allowed changes no access, so it moves no revision. An
// organization where they hold nothing is the same as no organization.
//
// # How it is hashed
//
// The facts are put in one canonical form (pairs sorted and without repeats,
// the role folded to its slug) and encoded as JSON, so each verb, resource and
// account id is a field of its own and no two different sets of facts can run
// together into the same text. The revision is the SHA-256 of that encoding,
// in hex. The JSON carries a version, so that if what goes in ever changes,
// every revision changes with it rather than two meanings sharing one value.

// AccessFacts is what a person's access revision is computed from.
type AccessFacts struct {
	Role            Role
	RevocationEpoch int64
	// Decisions is the person's answer across the instance
	// (EffectiveCapabilities).
	Decisions []Decision
	// InAccounts is the person's answer in each organization they are in,
	// keyed by the organization's account id.
	InAccounts map[string][]Decision
}

// accessRevisionVersion is the version of what AccessRevision hashes.
const accessRevisionVersion = 1

type revisionPair struct {
	Verb     string `json:"verb"`
	Resource string `json:"resource"`
}

type revisionAccount struct {
	Account string         `json:"account"`
	Held    []revisionPair `json:"held"`
}

type revisionFacts struct {
	Version  int               `json:"version"`
	Role     string            `json:"role"`
	Epoch    int64             `json:"epoch"`
	Held     []revisionPair    `json:"held"`
	Accounts []revisionAccount `json:"accounts"`
}

// AccessRevision is the revision of the access these facts describe: 64 hex
// digits, the same for the same access.
func AccessRevision(facts AccessFacts) string {
	canonical := revisionFacts{
		Version:  accessRevisionVersion,
		Role:     normalizeSlug(string(facts.Role)),
		Epoch:    facts.RevocationEpoch,
		Held:     heldPairs(facts.Decisions),
		Accounts: []revisionAccount{},
	}
	for account, decisions := range facts.InAccounts {
		account = strings.TrimSpace(account)
		pairs := heldPairs(decisions)
		if account == "" || len(pairs) == 0 {
			continue
		}
		canonical.Accounts = append(canonical.Accounts, revisionAccount{Account: account, Held: pairs})
	}
	sort.Slice(canonical.Accounts, func(i, j int) bool {
		return canonical.Accounts[i].Account < canonical.Accounts[j].Account
	})
	// Two keys of the map can only meet here if they differ by surrounding
	// space; merging them keeps the encoding a function of the access.
	merged := canonical.Accounts[:0]
	for _, a := range canonical.Accounts {
		if n := len(merged); n > 0 && merged[n-1].Account == a.Account {
			merged[n-1].Held = mergePairs(merged[n-1].Held, a.Held)
			continue
		}
		merged = append(merged, a)
	}
	canonical.Accounts = merged

	// Marshalling structs of strings, integers and slices cannot fail.
	encoded, _ := json.Marshal(canonical)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// heldPairs is the sorted set of pairs the decisions hold.
func heldPairs(decisions []Decision) []revisionPair {
	return mergePairs(nil, pairsOf(decisions))
}

func pairsOf(decisions []Decision) []revisionPair {
	out := make([]revisionPair, 0, len(decisions))
	for _, d := range decisions {
		if !d.Held {
			continue
		}
		out = append(out, revisionPair{Verb: strings.TrimSpace(d.Verb), Resource: strings.TrimSpace(d.Resource)})
	}
	return out
}

// mergePairs is the sorted set of the pairs in a and b.
func mergePairs(a, b []revisionPair) []revisionPair {
	set := map[revisionPair]struct{}{}
	for _, p := range a {
		set[p] = struct{}{}
	}
	for _, p := range b {
		set[p] = struct{}{}
	}
	out := make([]revisionPair, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Resource != out[j].Resource {
			return out[i].Resource < out[j].Resource
		}
		return out[i].Verb < out[j].Verb
	})
	return out
}
