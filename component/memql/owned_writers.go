package memql

// WHOSE A ROW IS, WHEN A MUTATION STORES IT.
//
// The owned tier shows a row to the person a field of it names, and holds a change
// to that person. So what the field says when a row is stored decides whose it is.
// A bare insert is given its caller there (rowauthz_insert_stamp.go). A named
// mutation writes what it says, because the ones that make a row FOR somebody have
// to: an administrator's, a server's.
//
// So the load asks each of them one of two things. It writes its caller into the
// field, or it says who may call it. Without either, whoever may write data could
// store a row in another person's name, which that person would find among their own.
// What says who may call it is what a server-written concept asks of the mutations it
// names (writerStatesItsCaller): a rank that not everybody has, or a capability.
// @serverOnly says it is nobody but the server.
//
// A CHANGE IS ASKED WHERE IT CAN WRITE THE FIELD. The tier compares the stored owner
// with the caller before anything is merged, so nobody takes a row that way. A change
// that can name another owner would give a row to a person who has not asked for it.
// One that leaves the field alone is held by the tier and is asked nothing.
//
// A program that has a mutation with neither does not start. A folder mounted from
// MEMQL_DSL_PATH was not built with the node it meets, so there the node starts and
// says once which ones they are.

import (
	"fmt"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	"github.com/MemQL/Engine/component/language/ast"
	langparser "github.com/MemQL/Engine/component/language/parser"
)

// RuleOwnerUnstated: a mutation that stores a row of an owned concept neither writes
// its caller as the owner nor says who may call it.
const RuleOwnerUnstated = "row_owner_unstated"

// asksForTheOwner reports whether the mutations over a concept are asked whose a row
// they store is: its tier goes by a field of the row, and it leaves its writers to
// that tier. A server-written concept says itself who writes it.
func asksForTheOwner(c *memorynodes.Concept) bool {
	return c != nil && !c.ServerWritten && c.RowAuthz != nil &&
		c.RowAuthz.Tier == langparser.RowAuthzOwned && judgesANewRow(c.RowAuthz)
}

// unstatedOwnerProblems is the mutations a client may call that store a row of an
// owned concept and say neither whose it is nor who may call them.
func unstatedOwnerProblems(all []*memorynodes.Concept, fns *FunctionRegistry) []constructProblem {
	owned := map[string]*memorynodes.Concept{}
	for _, c := range all {
		if asksForTheOwner(c) {
			owned[c.Name] = c
		}
	}
	if len(owned) == 0 || fns == nil {
		return nil
	}
	var out []constructProblem
	fns.Range(func(key string, fn *Function) bool {
		if fn == nil || fn.MutationTemplate == nil || fn.ServerOnly {
			return true
		}
		c := owned[fn.MutationTemplate.Concept]
		if c == nil || writerStatesItsCaller(c, fn) {
			return true
		}
		does, leave := "stores a new row of %q without its caller as the owner", ""
		if fn.MutationTemplate.Kind == ast.MutationKindUpdate {
			does, leave = "can give a row of %q to another person", "leave the field alone, or "
		}
		out = append(out, constructProblem{concept: c.Name, construct: key, file: undecorateOrigin(fn.Origin), err: &gateLoadRefusal{
			code: RuleOwnerUnstated,
			message: fmt.Sprintf("mutation %q "+does+", and does not say who may call it. The row belongs to the person its %s names: %swrite the caller there (`%[3]s: actor.userId`), "+
				"or give the mutation @requiresRank above the lowest role, or @requiresCapability, or mark it @serverOnly if no client calls it", key, c.Name, c.RowAuthz.Owner, leave),
		}})
		return true
	})
	return out
}

// writtenTo is what a mutation writes to a field of its row, and whether it may write
// it at all. A payload taken whole from an argument may hold any field, but for those
// the block names beside it, which win.
func writtenTo(t *FunctionMutationTemplate, field string) (value any, may bool) {
	if value, may = t.PayloadOverlayTemplate[field]; may {
		return value, true
	}
	fields, named := t.PayloadTemplate.(map[string]any)
	if !named {
		return nil, t.PayloadTemplate != nil
	}
	value, may = fields[field]
	return value, may
}
