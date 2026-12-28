package memql

// A ROLE RANKS THE SAME IN EVERY ACCOUNT.
//
// @belongsTo(account) says that each row of a concept is part of an account. The roles of
// the instance are part of none: a writer is a writer, whichever account they are in. So
// what shows rows to a role shows them to people of other accounts. Over rows of accounts
// the loader takes that for the administrators and those above them, whom a client's
// account admits one by one (client_boundary.go), and for no role below. It refuses
//
//   - rankVisible, which shows a row to whoever ranks as high as its owner, who can have
//     the lowest role. With rankStrict, whoever ranks higher changes it too.
//   - rankFloor with a role below the administrators.
//   - a query that a role below them may call, where the concept leaves its rows to the
//     queries that say who may call them (gatedQueries). One that keeps to its caller's own
//     rows shows nobody another's.
//
// account="accountId" beside owner= is what a concept says instead: it shows a row to the
// people of its own account.
//
// WHAT A MESSAGE SHOWS TO WRITE INSTEAD opens rows to those whom the message names, to a row's
// owner where the rule has owner=, and to nobody else. Where clients write the concept
// (clientsWrite), a row's owner and the people of its account (account=) change it as well, so
// the message says that, or says who alone writes. A role above the administrators that a rule
// names stays the lowest that reads every row.
//
// IT IS ASKED TWICE. The engine's own roles are known when a concept is loaded, so one that
// names them is not loaded (unstatedRule). How high any other role stands, and who may call
// a query, is known when everything is loaded, and the start asks for those
// (shownAcrossAccounts). Such a role counts by the rank that it has on the instance then:
// whoever moves it below the administrators stops the next start of a program that names it
// over rows of accounts. So the message gives its rank.
//
// A RIGHT IS HELD BY THE ROLES THAT IT IS SHIPPED TO. What an operator gives to a role, a
// group or a person while a node runs is the instance's to decide, and no start is refused
// for it. The program is refused for the rights that it ships itself, to the roles that it
// ships, at the ranks that it ships them with. So a right is judged the same on every instance.
// A role that a query asks for beside the right (@requiresRank) counts by the rank that it has
// on the instance, as above.
//
// A FOLDER MOUNTED FROM MEMQL_DSL_PATH was not built with the node it meets, and stops no
// start. One line of the log names which of its concepts and queries show rows across
// accounts, and which queries of the program a right or a role of the folder opens. That line
// is about this instance: each role counts by the rank that it has there, and one that was
// made there counts too. A role that is retired there opens nothing, nor does a right that was
// taken back.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// nobodysRows are the concepts of accounts in which rankVisible compares nobody, each with
// the reason. It is about the rank of an owner: a floor is refused there as anywhere.
var nobodysRows = map[string]string{
	conceptIdentityGroup: `a group is the deployment's record, so its ownerUserId is always empty and nobody ranks beside its owner. ` +
		`rankVisible is there for unowned="admin", which shows the row to the administrators`,
	conceptIdentityGroupMembership: `a membership is what the deployment decided about a person, who does not own it, so its ownerUserId is always empty too. ` +
		`rankVisible is there for unowned="admin", as on a group`,
}

// shownByRank is why a concept shows rows of accounts to a role below the administrators, or
// nil. An empty ladder ranks the engine's own roles. A floor that names no role is refused as
// that (validateRowAuthzUnownedSlugs).
func shownByRank(c *memorynodes.Concept, ladder roleLadder) *gateLoadRefusal {
	tier := c.RowAuthz
	if tier == nil || !c.AccountScoped() {
		return nil
	}
	var does []string
	if tier.RankVisible && nobodysRows[c.Name] == "" {
		does = append(does, "shows a row to whoever ranks as high as its owner")
		if tier.RankStrict {
			does = append(does, "lets whoever ranks higher change it")
		}
	}
	floor := normalizeCatalogSlug(tier.RankFloor)
	if rank := ladder.rankAtLoad(floor); standsBelowTheAdministrators(rank) {
		does = append(does, fmt.Sprintf("shows every row from the role %q up %s", floor, asItRanks(rank)))
	}
	if len(does) == 0 {
		return nil
	}
	belongs, others := langparser.FormatBelongsTo(*c.BelongsTo), withoutItsRank(tier, ladder)
	people, everyRow := ofItsAccount(others), ofAField(others)
	// owner= leaves a new row to whoever may write data, and account= a stored one to the people
	// of its account. Where the owner of the instance alone writes, that is said beside them.
	instead, clients := rowAuthzAsWritten(&people), clientsWrite(c)
	if clients && tier.Tier == langparser.RowAuthzClusterOwner {
		instead, clients = instead+" with @serverWritten(clusterOwner)", false
	}
	// A role above the administrators that the rule names stays the lowest that reads every row.
	everyRow.RankFloor = cmp.Or(others.RankFloor, unlessBelowThem(tier.Unowned, ladder), string(auth.RoleAdmin))
	readers := "the administrators and those above them"
	if everyRow.RankFloor != string(auth.RoleAdmin) {
		readers = fmt.Sprintf("the role %q and those above it", everyRow.RankFloor)
	}
	says := fmt.Sprintf("concept %q shows the rows of one account to people of another: they belong to accounts (%s), a role ranks the same in every account, and %s %s. "+
		"Write %s in its place for a row's owner and the people of its account to %s, or %s for %s to read every row",
		c.Name, belongs, rowAuthzAsWritten(tier), strings.Join(does, ", and "), instead, whatTheyDo(clients), rowAuthzAsWritten(&everyRow), readers)
	if tier.RankStrict {
		says += ". Neither keeps an owner of the instance from changing a row, as rankStrict does with another owner's and with nobody's"
	}
	// Rows of no account take no account=, and a rule that everybody reaches is written
	// otherwise over them.
	if tier.Account == "" && !everybodyReaches(tier.RankFloor) {
		says += ". If the rows are part of no account, write @belongsTo(cluster) in place of " + belongs
	}
	return shownAcross(says)
}

// shownAcross is the refusal that says this, and what fieldToName is where it is in there.
func shownAcross(says string) *gateLoadRefusal {
	if strings.Contains(says, fieldToName) {
		says += ". " + fieldToName + " is the one that says whose a row is"
	}
	return &gateLoadRefusal{code: RuleShownAcrossAccounts, message: says}
}

// standsBelowTheAdministrators reports whether a name with this rank is a role below them.
// One that is no role's ranks 0.
func standsBelowTheAdministrators(rank int) bool {
	return rank > 0 && rank < auth.RankByRole(auth.RoleAdmin)
}

// asItRanks is how high a role stands that is below the administrators.
func asItRanks(rank int) string {
	return fmt.Sprintf("(rank %d, below the administrators' %d)", rank, auth.RankByRole(auth.RoleAdmin))
}

// fieldToName stands for a field that only the author of a concept can name.
const fieldToName = "<field>"

// withoutItsRank is a rule without what shows its rows to a role below the administrators.
// rankStrict and unowned= say how rankVisible is meant, so they go with it.
func withoutItsRank(tier *langparser.RowAuthzDecl, ladder roleLadder) langparser.RowAuthzDecl {
	others := *tier
	others.RankVisible, others.RankStrict, others.Unowned = false, false, ""
	others.RankFloor = unlessBelowThem(others.RankFloor, ladder)
	return others
}

// unlessBelowThem is a role that a rule names, by its own name, or "" where it stands below the
// administrators. One whose rank is not known is never called lower than it may be.
func unlessBelowThem(role string, ladder roleLadder) string {
	name := normalizeCatalogSlug(role)
	if standsBelowTheAdministrators(ladder.rankAtLoad(name)) {
		return ""
	}
	return name
}

// ofSomebody is a rule that also says whose a row is. clusterOwner and gatedQueries are rules
// by themselves, and words beside owner=. The field with a row's account names no person.
func ofSomebody(tier langparser.RowAuthzDecl) langparser.RowAuthzDecl {
	if tier.Tier != langparser.RowAuthzOwned {
		tier.ClusterOwnerBypass, tier.GatedQueries = tier.Tier == langparser.RowAuthzClusterOwner, tier.Tier == langparser.RowAuthzGatedQueries
		tier.Tier, tier.Owner = langparser.RowAuthzOwned, fieldToName
	}
	if tier.Owner == langparser.BelongsToAccountField {
		tier.Owner = fieldToName
	}
	return tier
}

// ofAField is a rule in which a field says whose a row is, where the row itself does. The row
// gate asks nothing more of a row that is its owner (owner="id"), so an account= or a role
// beside it shows the row to nobody, and is not in the rule that takes its place.
func ofAField(tier langparser.RowAuthzDecl) langparser.RowAuthzDecl {
	if tier.Owner == langparser.RowAuthzSelfOwnedField {
		tier.Owner, tier.Account, tier.RankFloor = fieldToName, "", ""
	}
	return tier
}

// ofItsAccount is a rule that also shows a row to the people of its account. The language
// takes account= beside owner= alone.
func ofItsAccount(tier langparser.RowAuthzDecl) langparser.RowAuthzDecl {
	account := cmp.Or(tier.Account, langparser.BelongsToAccountField)
	tier = ofAField(ofSomebody(tier))
	tier.Account = account
	return tier
}

// clientsWrite reports whether the rows of a concept are written by others than the server and
// the owner of the instance, as far as its rule lets them.
func clientsWrite(c *memorynodes.Concept) bool {
	return !c.ServerWritten || len(c.WrittenThrough) > 0
}

// whatTheyDo is what a row's owner and the people of its account do with a row that owner= and
// account= show them.
func whatTheyDo(theyWrite bool) string {
	if theyWrite {
		return "read and change it"
	}
	return "read it"
}

// shownAcrossAccounts is each concept and each query of a tree that shows rows of accounts to
// a role below the administrators. A query does where its own gate decides which rows it
// reads (decidedByItsGate). Any other shows its caller what the concept shows them. A query
// that nobody below them may call but for what a mounted folder ships is there with the
// folder's file, by which it is told and not refused (reportUnlessMounted).
func (e *MemQLEngine) shownAcrossAccounts(ctx context.Context, tree fs.FS, all []*memorynodes.Concept, fns *FunctionRegistry) []constructProblem {
	// The roles and rights of the instance, with what is shipped and has no row yet. rankLadder
	// has its ranks from there too. Where they cannot be read, rights are asked as shipped.
	instance := e.rbacCatalog.Load()
	if instance == nil {
		instance, _ = e.loadRbacCatalog(ctx)
	}
	ladder := instance.ladder()
	var out []constructProblem
	ofAccounts := map[string]*memorynodes.Concept{}
	for _, c := range all {
		if !c.AccountScoped() {
			continue
		}
		ofAccounts[c.Name] = c
		if shown := shownByRank(c, ladder); shown != nil {
			out = append(out, constructProblem{concept: c.Name, construct: c.Name, file: c.DeclaredIn, err: shown})
		}
	}
	slices.SortFunc(out, func(a, b constructProblem) int { return strings.Compare(a.concept, b.concept) })

	from := func(origin string) memqldsl.Source { return memqldsl.SourceOf(tree, undecorateOrigin(origin)) }
	var engines, apps, folders []*SeedDefinition
	for _, def := range e.seeds.All() {
		switch from(def.Origin) {
		case memqldsl.SourceRuntime:
			folders = append(folders, def)
		case memqldsl.SourcePack:
			apps = append(apps, def)
		default:
			engines = append(engines, def)
		}
	}
	engineShips := buildRbacCatalog(rbacRowsOf(engines))
	programShips := buildRbacCatalog(rbacRowsOf(slices.Concat(engines, apps)))
	allShip := buildRbacCatalog(rbacRowsOf(slices.Concat(engines, apps, folders)))
	instance = cmp.Or(instance, allShip)
	anyRole := func(string) bool { return true }
	fns.Range(func(key string, fn *Function) bool {
		kind := ofAccounts[strings.TrimSpace(fn.BoundConcept)]
		if !isQueryKind(fn) || !decidedByItsGate(fn, kind) || keepsToItsCaller(fn, kind) {
			return true
		}
		file, right := undecorateOrigin(fn.Origin), fn.RequiresCapability
		who, rank := calledBelowTheAdministrators(fn, ladder, programShips, anyRole)
		if mounted := from(fn.Origin) == memqldsl.SourceRuntime; mounted || who == "" {
			// A folder stops nothing in the program. The log names what it opens on this
			// instance: a query of its own, whoever ships the right, and one of the program
			// where the folder ships the right or the role.
			who, rank = calledBelowTheAdministrators(fn, ladder, instance, func(role string) bool {
				return allShip.grants[role][auth.VerbResource(right)] && (mounted || shippedIn(folders, role, right) != "")
			})
			if who == "" {
				return true
			}
			if !mounted {
				file = shippedIn(folders, who, right)
			}
		}
		// An app can take back what an app gives, and not what the engine does.
		givenIn := ""
		if byEngine, _ := calledBelowTheAdministrators(fn, ladder, engineShips, anyRole); byEngine == "" {
			givenIn = shippedIn(apps, who, right)
		}
		out = append(out, constructProblem{concept: kind.Name, construct: key, file: file, err: shownByAQuery(key, fn, kind, ladder, who, rank, givenIn)})
		return true
	})
	return out
}

// shownByAQuery is why a query over a gated concept shows rows of accounts to a role below the
// administrators, and what to write instead. givenIn is the file of an app with the right that
// lets the role call it, where taking that right back is enough.
func shownByAQuery(key string, fn *Function, kind *memorynodes.Concept, ladder roleLadder, who string, rank int, givenIn string) *gateLoadRefusal {
	person := ofSomebody(withoutItsRank(kind.RowAuthz, ladder))
	account, theyDo := ofItsAccount(person), whatTheyDo(clientsWrite(kind))
	takeBack, own, theirs := "", "keep it to its caller's own rows", fmt.Sprintf("the people of a row's account, leave out who may call the query: %q shows them their rows", kind.Name)
	if givenIn != "" {
		takeBack = fmt.Sprintf("take that right from the role and leave it to the administrators or those above them (%s gives it to %q), or ", givenIn, who)
	}
	if person.Owner == fieldToName {
		own = fmt.Sprintf("write %s above %q for a row's owner to %s, and keep the query to its caller's own rows", rowAuthzAsWritten(&person), kind.Name, theyDo)
	}
	if person.Account == "" || person.Owner == langparser.RowAuthzSelfOwnedField {
		theirs = fmt.Sprintf("a row's owner and the people of its account to %s, write %s above %q and leave out who may call the query", theyDo, rowAuthzAsWritten(&account), kind.Name)
	}
	return shownAcross(fmt.Sprintf("query %q shows the rows of one account to people of another: whoever has the role %q %s may call it, in any account (%s), and %q, whose rows belong to accounts (%s), "+
		"shows them to whoever may call a query that says who may (gatedQueries). "+
		"So %slet @requiresRank(\"admin\") or a right that only the administrators or those above them hold say who may call the query, or mark it @serverOnly, or %s (@actor, and `row.%s == actor.userId` in its filter). "+
		"For %s",
		key, who, asItRanks(rank), gateAsWritten(fn), kind.Name, langparser.FormatBelongsTo(*kind.BelongsTo), takeBack, own, person.Owner, theirs))
}

// shippedIn is the file of these seeds that gives a role a right, or, where none does, the one
// that ships the role: the first by its name, or "" where there is neither.
func shippedIn(seeds []*SeedDefinition, role string, right CapabilityRequirement) string {
	files := map[string][]*SeedDefinition{}
	for _, def := range seeds {
		file := undecorateOrigin(def.Origin)
		files[file] = append(files[file], def)
	}
	ofTheRole := ""
	for _, file := range slices.Sorted(maps.Keys(files)) {
		ships := buildRbacCatalog(rbacRowsOf(files[file]))
		if ships.grants[role][auth.VerbResource(right)] {
			return file
		}
		if ofTheRole == "" && ships.resolve(role) != "" {
			ofTheRole = file
		}
	}
	return ofTheRole
}

// keepsToItsCaller reports whether the filter of a query over a gated concept leaves its
// caller no row but their own. A filter that asks for the owner of the instance leaves
// everybody else none.
func keepsToItsCaller(fn *Function, kind *memorynodes.Concept) bool {
	tier := *kind.RowAuthz
	tier.ClusterOwnerBypass = true
	if tier.Tier == langparser.RowAuthzGatedQueries {
		tier.Tier = langparser.RowAuthzClusterOwner
	}
	verdict, _ := analyzeImplication(fn.Expr, &tier)
	return verdict == verdictImplied
}

// calledBelowTheAdministrators is the lowest role below them that may call a query which says
// who may, with its rank, or "" where none may. has are the roles with their ranks and rights,
// and counts picks among those that hold the right. A query that names no role is refused as
// that (validateRequiresRankSlugs).
func calledBelowTheAdministrators(fn *Function, ladder roleLadder, has *rbacCatalog, counts func(role string) bool) (string, int) {
	asked, right := normalizeCatalogSlug(fn.RequiresRank), fn.RequiresCapability
	from := ladder.rankAtLoad(asked)
	if fn.ServerOnly || asked != "" && !standsBelowTheAdministrators(from) {
		return "", 0
	}
	if !right.declared() {
		return asked, from
	}
	who, lowest := "", auth.RankByRole(auth.RoleAdmin)
	for _, role := range has.Slugs() {
		if rank, _ := has.Rank(role); (asked == "" || rank >= from) && rank < lowest && has.Holds(role, right.Verb, right.Resource) && counts(role) {
			who, lowest = role, rank
		}
	}
	return who, lowest
}

// gateAsWritten is what a query says of who may call it.
func gateAsWritten(fn *Function) string {
	var says []string
	if fn.RequiresRank != "" {
		says = append(says, fmt.Sprintf("@requiresRank(%q)", fn.RequiresRank))
	}
	if right := fn.RequiresCapability; right.declared() {
		says = append(says, fmt.Sprintf("@requiresCapability(%q, %q)", right.Verb, right.Resource))
	}
	return strings.Join(says, " and ")
}

// showsAcrossAccounts reports whether the concept was not loaded for showing the rows of one
// account to people of another.
func (s ConceptSkip) showsAcrossAccounts() bool {
	var refused *gateLoadRefusal
	return errors.As(s.Err, &refused) && refused.code == RuleShownAcrossAccounts
}
