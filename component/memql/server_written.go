package memql

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/ast"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// WHO WRITES A SERVER-WRITTEN KIND.
//
// Some rows are only worth something because the server wrote them: a session
// is what a refresh token answers for, a credential is who may sign in as
// whom, an audit entry is what really happened, and the row of a person says
// what they may do. `@serverWritten` on the concept says so, and
// refuseServerWrittenKind holds every write to it at the one seam all writes
// cross (executeWrite): the caller's role decides nothing, and a named
// mutation and a bare insert() are asked the same.
//
// The server's own code writes with internal origin, stamped for the one write
// after it has checked its caller (component/auth/call_origin.go). Two more
// writers can be admitted, and only the declaration can admit them, so a
// reader finds the whole list of writers above the concept:
//
//   - `clusterOwner`: the cluster owner, with a mutation or with none. The
//     deployment's configuration variables are written that way. Where places
//     decide, a construct that asks for a right to run the instance lends its
//     caller the same (running_the_instance.go).
//   - `through="a, b"`: the mutations of the concept's own domain a client may
//     write the rows with. The mutation is recognised by its registry key, so
//     one of the same name in another domain is not it, and neither is a bare
//     insert() that writes the same fields. Each says itself who may call it
//     (writerStatesItsCaller), which the load checks.
//
// EVERY OTHER MUTATION OVER THE CONCEPT IS THE SERVER'S AND SAYS SO, with
// `@serverOnly`. No client can write with one, so one that says nothing would
// be offered to clients, by the generated SDK and by an app's catalogue, only
// to be refused at every call. unstatedWriterProblems refuses it at load.
//
// A MUTATION THAT INSERTS MAKES A ROW, AND CHANGES NONE. The engine treats an
// insert onto a stored id as an edit of that row, which would let "add a
// person" rewrite one. For a kind the server writes, the difference is the
// point: refuseInsertOverStored keeps the insert to new rows, for the cluster
// owner as well.

// refuseServerWrittenKind refuses a write to a server-written concept from
// anyone its declaration does not name. It reads nothing of the payload or of
// the stored row, so a refused write reads nothing and cannot be partial.
func refuseServerWrittenKind(ctx context.Context, c *memorynodes.Concept, mutation MutationNode) error {
	if !c.ServerWritten || auth.OriginFromContext(ctx).IsInternal() {
		return nil
	}
	if c.ClusterOwnerWritten {
		if _, escaped := rowAuthzWriteEscape(ctx); escaped || lentForTheInstance(ctx, c, mutation) {
			return nil
		}
	}
	if writtenThrough(c, mutation.Construct) {
		return nil
	}
	others := ""
	if c.ClusterOwnerWritten {
		others = ", or the cluster owner"
	}
	if len(c.WrittenThrough) > 0 {
		others += ", or one of its mutations: " + strings.Join(c.WrittenThrough, ", ")
	}
	return fmt.Errorf("%s: @serverWritten requires internal origin%s; use the concept's authorized capability", c.Name, others)
}

// refuseInsertOverStored refuses an insert through one of a server-written
// concept's own mutations when the id it names already has a row.
func refuseInsertOverStored(ctx context.Context, c *memorynodes.Concept, mutation MutationNode, id string) error {
	if !c.ServerWritten || auth.OriginFromContext(ctx).IsInternal() || !writtenThrough(c, mutation.Construct) {
		return nil
	}
	return fmt.Errorf("%s: @serverWritten -- %s makes a new row, and %q is already one: an insert changes no stored row of this concept", c.Name, mutation.Name, BareShortId(id))
}

// writtenThrough reports whether construct, a registry key, is one of the
// mutations the concept's declaration names.
func writtenThrough(c *memorynodes.Concept, construct string) bool {
	return construct != "" && slices.ContainsFunc(c.WrittenThrough, func(name string) bool {
		return writerKey(c, name) == construct
	})
}

// writerKey is the registry key of a mutation a concept names as its writer:
// a construct of the domain the concept is declared in.
func writerKey(c *memorynodes.Concept, name string) string {
	return QualifyConstruct(conceptRootDomain(c.Name), name)
}

// refuseRoleBeyondCaller judges the role a client's write puts on a person,
// with the rule the administration of people uses (auth.MayAssignRole): nobody
// gives a role at or above their own, or one with authority over people they
// do not hold. Server code that writes a person has asked it already, for the
// person it acts for.
func refuseRoleBeyondCaller(ctx context.Context, id string, payload map[string]any, meta writeMeta) error {
	if auth.OriginFromContext(ctx).IsInternal() {
		return nil
	}
	role := stringFromAny(payload["role"])
	kind, person, held := auth.AssignOnCreation, "", ""
	if meta.priorExisted {
		if role == meta.priorUserRole {
			return nil
		}
		kind, person, held = auth.AssignOnReRole, BareShortId(id), string(meta.priorUserStands)
	}
	var actor auth.UserContext
	if ac, ok := auth.AccessFromContext(ctx); ok && ac != nil {
		actor = auth.UserContext{ID: ac.UserId, Role: ac.Role}
	}
	if !meta.priorExisted && auth.PlacesDecide() && role == auth.ArrivalRole(role) {
		// What everybody new is stored with is no role that somebody is given, and the rule
		// knows none by that word: whoever may make a reader may make a member.
		role = string(auth.RoleReader)
	}
	// No membership is known here, so a role scoped to one account is refused:
	// it is given by inviting the person into that account.
	if refusal := auth.MayAssignRole(actor, kind, person, held, role, nil); refusal != auth.AssignAllowed {
		return fmt.Errorf("%s: %s: %s", conceptIdentityUser, refusal, auth.AssignRefusalSentence(refusal, actor.Role, role))
	}
	return nil
}

// CodeAddressInUse, CodeAccountSuspended and CodePersonRemoved are why nobody new gets an
// address: it is somebody's who has an account, who is suspended and can be let in again, or
// who was removed and can be brought back. A client keys its own words on them, whichever way of adding a
// person refused.
const (
	CodeAddressInUse     = "address_in_use"
	CodeAccountSuspended = "account_suspended"
	CodePersonRemoved    = "person_removed"
)

// refuseAddressOfSomebody refuses to put an address on a person that somebody
// else has, when a client writes the row: an address signs one person in. Whose
// it is, is the question that server code has asked before it makes somebody
// (identity.Store.HolderOfAddress). Whoever is active has their address, and so
// has whoever is suspended or was removed, in whichever letter case it is kept, and
// somebody deleted has none. Nothing in the store keeps an address to one person, so an
// edit that leaves it as it is asks nothing, and goes on for people who share one.
//
// Two writes at the same instant do not see each other.
func (e *MemQLEngine) refuseAddressOfSomebody(ctx context.Context, id string, payload map[string]any, meta writeMeta) error {
	address := strings.TrimSpace(stringFromAny(payload["primaryEmail"]))
	if auth.OriginFromContext(ctx).IsInternal() || address == "" || address == strings.TrimSpace(meta.priorUserAddress) {
		return nil
	}
	people, err := e.peopleByAddress(ctx, address)
	if err != nil {
		return fmt.Errorf("%s: whose address it is cannot be read, so nobody gets it: %w", conceptIdentityUser, err)
	}
	var suspended error
	for _, person := range people {
		if BareShortId(person.ID) == BareShortId(id) || !strings.EqualFold(strings.TrimSpace(person.Address), address) {
			continue
		}
		if person.Active {
			return &BuiltinRefusal{
				Status:   9, // FailedPrecondition
				Code:     CodeAddressInUse,
				Sentence: "the address belongs to somebody who has an account",
			}
		}
		if person.Removed && suspended == nil {
			suspended = refusedAsOfSomebodyRemoved()
		}
		if person.Suspended {
			suspended = &BuiltinRefusal{
				Status:   9, // FailedPrecondition
				Code:     CodeAccountSuspended,
				Sentence: "the address belongs to somebody who is suspended and can be let in again",
			}
		}
	}
	return suspended
}

func refusedAsOfSomebodyRemoved() *BuiltinRefusal {
	return &BuiltinRefusal{
		Status:   9, // FailedPrecondition
		Code:     CodePersonRemoved,
		Sentence: "the address belongs to somebody who was removed and can be brought back",
	}
}

// addressedPerson is what of a person's row says whether an address is theirs.
type addressedPerson struct {
	ID, Address                string
	Active, Suspended, Removed bool
}

// peopleByAddress reads everybody whose address contains this one, in any letter
// case, as includes() compares it (compileJSONValueComparison). Its caller
// compares the address whole.
func (e *MemQLEngine) peopleByAddress(ctx context.Context, address string) ([]addressedPerson, error) {
	db := e.database()
	if db == nil {
		return nil, errors.New("memory engine database not configured")
	}
	newest := db.NewSelect().Model((*memorynodes.MemoryNode)(nil)).DistinctOn("id").
		Where("concept = ?", conceptIdentityUser).OrderExpr(`id ASC, "createdAt" DESC`)
	var people []addressedPerson
	err := db.NewSelect().TableExpr("(?) AS newest", newest).ColumnExpr("id").
		ColumnExpr(`payload->>'primaryEmail' AS address`).
		ColumnExpr(`COALESCE(payload->>'active', '') = 'true' AS active`).
		ColumnExpr(`COALESCE(payload->>'suspendedAt', '') <> '' AS suspended`).
		ColumnExpr(`COALESCE(payload->>'removedAt', '') <> '' AS removed`).
		Where(`strpos(lower((payload->>'primaryEmail') COLLATE "C.utf8"), lower(?::text COLLATE "C.utf8")) > 0`, address).
		Scan(ctx, &people)
	return people, err
}

// RuleWrittenThrough: a mutation @serverWritten(through=) names is not one a
// client may write the concept with.
const RuleWrittenThrough = "server_written_through"

// RuleWriterUnstated: a mutation over a server-written concept is neither
// named by it nor @serverOnly.
const RuleWriterUnstated = "server_written_writer_unstated"

// constructProblem is one refusal about what is over a concept: the mutations that
// write it and the queries that read it.
type constructProblem struct {
	concept string
	err     *gateLoadRefusal
	// construct and file are the registry key and the file of the mutation or
	// query it is about. Empty where the concept's own declaration is wrong, but
	// for one that a mounted bundle is told of: the concept's id and its file. A
	// query that a right or a role of such a bundle opens has the file with that.
	construct, file string
}

// writtenThroughProblems checks every mutation a concept names as its writer,
// once all of them are loaded. A name that is not one is refused at load: a
// misspelled one would close the kind to the people it was opened for, and one
// that asks nothing about its caller would open it to everybody.
func writtenThroughProblems(all []*memorynodes.Concept, fns *FunctionRegistry) []constructProblem {
	var out []constructProblem
	for _, c := range all {
		if c == nil || fns == nil {
			continue
		}
		for _, name := range c.WrittenThrough {
			if why := notAWriterOf(c, name, fns); why != "" {
				out = append(out, constructProblem{concept: c.Name, err: &gateLoadRefusal{
					code:    RuleWrittenThrough,
					message: fmt.Sprintf("concept %q declares @serverWritten(through=...) with %q, %s", c.Name, name, why),
				}})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].concept < out[j].concept })
	return out
}

func notAWriterOf(c *memorynodes.Concept, name string, fns *FunctionRegistry) string {
	fn, ok := fns.Lookup(writerKey(c, name))
	switch {
	case !ok || fn == nil:
		return fmt.Sprintf("and the %s domain declares no such mutation", conceptRootDomain(c.Name))
	case fn.MutationTemplate == nil:
		return "which is not a mutation"
	case fn.MutationTemplate.Concept != c.Name:
		return fmt.Sprintf("which writes %q", fn.MutationTemplate.Concept)
	case fn.ServerOnly:
		return "which is @serverOnly: no client calls it, so it is not to be named here"
	case !writerStatesItsCaller(c, fn):
		return "which does not say who may call it: give it @requiresRank above the lowest role, or @requiresCapability, or let it write " +
			"the caller's own row (`id: actor.userId`, or the owner field of the concept's @rowAuthz stamped from actor.userId)"
	}
	return ""
}

// unstatedWriterProblems checks the other side: every mutation over a
// server-written concept that the concept does not name says that it is the
// server's own. Where the declaration admits the cluster owner, one may ask for
// the owner's rank instead, or for a right to run the instance where that lends
// the kind.
func unstatedWriterProblems(all []*memorynodes.Concept, fns *FunctionRegistry) []constructProblem {
	written := map[string]*memorynodes.Concept{}
	for _, c := range all {
		if c != nil && c.ServerWritten {
			written[c.Name] = c
		}
	}
	if len(written) == 0 || fns == nil {
		return nil
	}
	var out []constructProblem
	fns.Range(func(key string, fn *Function) bool {
		if fn == nil || fn.MutationTemplate == nil || fn.ServerOnly {
			return true
		}
		c := written[fn.MutationTemplate.Concept]
		if c == nil || writtenThrough(c, key) ||
			c.ClusterOwnerWritten && (strings.TrimSpace(fn.RequiresRank) == string(auth.RoleOwner) || isLent(c) && changesTheInstance(fn.RequiresCapability)) {
			return true
		}
		todo := "mark it @serverOnly"
		if c.ClusterOwnerWritten {
			todo += ", or give it @requiresRank(\"owner\") if it is the cluster owner's"
		}
		if namespace, _ := SplitConstructKey(key); namespace == conceptRootDomain(c.Name) {
			todo += ", or name it in the concept's @serverWritten(through=\"...\") if a client may call it"
		} else {
			todo += " (the concept names mutations of its own domain alone)"
		}
		out = append(out, constructProblem{concept: c.Name, construct: key, file: undecorateOrigin(fn.Origin), err: &gateLoadRefusal{
			code:    RuleWriterUnstated,
			message: fmt.Sprintf("mutation %q writes %q, which the server writes (@serverWritten), and no client can call it: %s", key, c.Name, todo),
		}})
		return true
	})
	return out
}

// writerStatesItsCaller reports whether a mutation says itself who may call
// it: by a rank or a capability, or by writing only a row that is the
// caller's own. Whose a row is, the owned tier says by a field of it, and
// where no tier does the row's own id can.
func writerStatesItsCaller(c *memorynodes.Concept, fn *Function) bool {
	if asksForARank(fn) || fn.RequiresCapability.complete() {
		return true
	}
	t := fn.MutationTemplate
	if c.RowAuthz == nil || c.RowAuthz.Tier != langparser.RowAuthzOwned || c.RowAuthz.Owner == langparser.RowAuthzSelfOwnedField {
		return isCallersId(t.IDTemplate)
	}
	owner, writes := writtenTo(t, c.RowAuthz.Owner)
	if t.Kind == ast.MutationKindUpdate && !writes {
		// The tier compares the stored owner with the caller.
		return true
	}
	return isCallersId(owner)
}

// isCallersId reports whether a mutation value is exactly `actor.userId`.
func isCallersId(value any) bool {
	member, ok := value.(*ast.MemberExpr)
	if !ok || member == nil || member.Field != "userId" {
		return false
	}
	envelope, ok := member.Object.(*ast.IdentExpr)
	return ok && envelope != nil && envelope.Name == "actor"
}
