package memql

// WHAT A CONCEPT SAYS BEFORE IT IS LOADED: who reads its rows, and who writes
// them.
//
// Neither has a default that is right. A concept that says nothing would be
// read by whoever may read data and written by whoever may write data, and
// nobody could tell whether its author meant that or forgot to say otherwise.
// So the loader does not load one (buildUnifiedConceptsWithOrigins). It is
// reported with its name and with what to write, and that stops the node, every
// test and every tool that loads the tree.
//
//   - WHO READS is @rowAuthz.
//   - WHO WRITES is the same annotation where its tier judges a new row too. The
//     owned tier fills in the caller as the owner (rowauthz_insert_stamp.go), and
//     the cluster-owner tier refuses everybody else's (create_rank_floor.go). The
//     other tiers have nothing to judge a new row by: public, gatedQueries by
//     itself, a relationship, and the owned tier whose owner is the row's own id.
//     A concept with one of those says @serverWritten as well.
//   - WHY is asked of the public tier alone. It keeps nobody from a row, which is
//     also what a tier chosen in haste says. A read floor on the lowest role is one
//     that everybody reaches, so it is written as the public tier.
//
// What a concept does say about the rows of accounts shows them to no role below the
// administrators (rowauthz_across_accounts.go).
//
// A BUNDLE MOUNTED FROM MEMQL_DSL_PATH IS TOLD, NOT REFUSED. It was not built
// with the engine it meets, and a node that runs with one has to start after an
// update as it did before. Its concepts are loaded as they are, and the node says
// once at its start which of them leave their rows to whoever may read or write
// data (warnUnstatedRules), and which show the rows of accounts so
// (shownAcrossAccounts). Everything else is refused: what is built into a
// program, and a tree somebody checks, because whoever builds or checks one can
// write the line.

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// The codes a concept is refused with for what it leaves unsaid.
const (
	RuleReadersUnstated = "row_readers_unstated"
	RuleWritersUnstated = "row_writers_unstated"
	RuleReasonUnstated  = "row_public_reason_unstated"
)

// RuleShownAcrossAccounts is the code of a concept and of a query that show the rows of
// one account to people of another: to a role, which ranks the same in every account.
const RuleShownAcrossAccounts = "row_shown_across_accounts"

// readerForms and writerForm are what an author is shown to write. The language takes
// via= as well. A concept with it shows its rows to nobody, so nothing here offers it.
const (
	readerForms = `@rowAuthz(owner="<field>") for rows that belong to the person the field names, ` +
		`@rowAuthz(clusterOwner) for the deployment's own, with rankFloor="<role>" where that role and those above it read them too, ` +
		`@rowAuthz(gatedQueries) for rows that are read with the queries that say who may call them and in no other way, ` +
		`@rowAuthz(public, requiresIdentity, reason="...") for rows everybody who reads data may see. Each of the last two needs @serverWritten beside it`
	writerForm = `@serverWritten for rows the server writes, with through="..." for the mutations a client may write them with ` +
		`and clusterOwner where the cluster owner writes them too`
)

// unstatedRule is what a concept leaves unsaid about who reads and who writes
// its rows, or that it shows the rows of accounts by rank (shownByRank), or nil.
func unstatedRule(c *memorynodes.Concept) *gateLoadRefusal {
	refused := func(code, format string, args ...any) *gateLoadRefusal {
		return &gateLoadRefusal{code: code, message: fmt.Sprintf("concept %q ", c.Name) + fmt.Sprintf(format, args...)}
	}
	shown := shownByRank(c, roleLadder{})
	switch tier := c.RowAuthz; {
	case tier == nil:
		return refused(RuleReadersUnstated, "does not say who reads its rows. Write one of these above it: %s", readerForms)
	case !judgesANewRow(tier) && !c.ServerWritten:
		return refused(RuleWritersUnstated, "does not say who writes its rows: %s leaves a new one to whoever may write data. Add %s", rowAuthzAsWritten(tier), writerForm)
	case tier.Tier == langparser.RowAuthzPublic && strings.TrimSpace(tier.Reason) == "":
		return refused(RuleReasonUnstated, `is open to everybody who reads data and does not say why: add reason="..." to its @rowAuthz(public)`)
	case shown != nil:
		return shown
	case everybodyReaches(tier.RankFloor):
		writes := `@serverWritten(clusterOwner)`
		if tier.Tier == langparser.RowAuthzOwned {
			writes = `@serverWritten(through="...")`
		}
		return refused(RuleReasonUnstated, `is open to everybody who reads data and does not say why: rankFloor=%q names the lowest role, `+
			`which everybody has or stands above. Write @rowAuthz(public, requiresIdentity, reason="...") with %s`, tier.RankFloor, writes)
	}
	return nil
}

// rowAuthzAsWritten is a tier as its concept declares it.
func rowAuthzAsWritten(tier *langparser.RowAuthzDecl) string {
	says, err := langparser.FormatRowAuthz(*tier)
	if err != nil {
		return "@rowAuthz(" + string(tier.Tier) + ")"
	}
	return says
}

// everybodyReaches reports whether a read floor names the lowest role. One that
// names no role at all is refused with the other names nothing answers to
// (validateRowAuthzUnownedSlugs).
func everybodyReaches(floor string) bool {
	rank := auth.RankByRole(auth.Role(strings.TrimSpace(floor)))
	return rank > 0 && rank <= auth.RankByRole(auth.RoleReader)
}

// asksForARank reports whether a construct is called by a rank that not everybody has.
// One that names the lowest role says nothing about who may call it.
func asksForARank(fn *Function) bool {
	return strings.TrimSpace(fn.RequiresRank) != "" && !everybodyReaches(fn.RequiresRank)
}

// judgesANewRow reports whether a tier decides who may store a row that is not
// there yet.
func judgesANewRow(tier *langparser.RowAuthzDecl) bool {
	switch tier.Tier {
	case langparser.RowAuthzClusterOwner:
		return true
	case langparser.RowAuthzOwned:
		return strings.TrimSpace(tier.Owner) != langparser.RowAuthzSelfOwnedField
	}
	return false
}

// ShowsTheInstanceEveryRow reports whether a kind shows each of its rows to the
// instance's own work (ContextAsInstance), which reads with the owner role and is
// nobody. A tier does that is public, that says clusterOwner or that has a rank floor,
// and so does a kind that states none. Any other goes by whose a row is, or by the query
// that asks.
func ShowsTheInstanceEveryRow(tier *langparser.RowAuthzDecl) bool {
	return tier == nil || tier.Tier == langparser.RowAuthzPublic || tier.Tier == langparser.RowAuthzClusterOwner ||
		tier.ClusterOwnerBypass || readFloorDeclared(tier)
}

// isUnstated reports whether the concept was not loaded for what it leaves
// unsaid.
func (s ConceptSkip) isUnstated() bool {
	var refused *gateLoadRefusal
	if !errors.As(s.Err, &refused) {
		return false
	}
	switch refused.code {
	case RuleReadersUnstated, RuleWritersUnstated, RuleReasonUnstated:
		return true
	}
	return false
}

// warnUnstatedRules names the loaded concepts that leave their rows to whoever
// may read or write data: those of a mounted bundle, because no other concept
// that does is loaded. One that is open without a reason is not among them. It says
// who reads the rows, and an operator cannot say why. Nor is one that shows the rows of
// accounts by rank: the start names those together with the queries that show them.
//
// ONE LINE with the whole list. The list is what somebody acts on, and dozens of
// lines at every start of every node are how a warning stops being read. It names the
// folders to write in, because an id does not: a namespace.pin files what a folder
// holds under another name.
func warnUnstatedRules(logger *slog.Logger, concepts map[string]*memorynodes.Concept) {
	var open []string
	folders := map[string]bool{}
	for id, c := range concepts {
		if unstated := unstatedRule(c); unstated != nil && (unstated.code == RuleReadersUnstated || unstated.code == RuleWritersUnstated) {
			open = append(open, id+" ["+unstated.code+"]")
			folder, _, _ := strings.Cut(c.DeclaredIn, "/")
			folders[folder] = true
		}
	}
	if len(open) == 0 {
		return
	}
	sort.Strings(open)
	logger.Warn("unified loader: concepts of a mounted bundle do not say who reads or who writes their rows",
		"component", "memql.unifiedLoader",
		"count", len(open),
		"total", len(concepts),
		"concepts", strings.Join(open, ", "),
		"folders", strings.Join(slices.Sorted(maps.Keys(folders)), ", "),
		"hint", "where nothing says who reads the rows of a concept, whoever may read data reads them, and where nothing says who writes them, "+
			"whoever may write data writes them. Write what is missing above each concept, in its folder of MEMQL_DSL_PATH. "+
			"The rule is enforced once it is there, so writing one changes what people see and change. "+
			"Who reads them: "+readerForms+". Who writes them: "+writerForm)
}
