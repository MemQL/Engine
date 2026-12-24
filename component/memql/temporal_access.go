package memql

// temporal_access.go is the engine-side support for the temporal-access
// (`asOf`) visibility rule.
//
// `asOf` is a QUERY-ONLY clause: it compiles to a time-travel read
// against the graph and is rejected anywhere but a query (the parser's
// parseAsOfFunction enforces this for logic / automation / mutation
// bodies via the receiver context; the spec loader uses
// findTemporalAccess below because spec bodies are parsed through the
// context-free ParseExpression entry).
//
// For now-parity visibility, a query whose `asOf` is `latest` returns
// CLOCK-DEPENDENT data (the live tip of the append-only stream), so the
// loaded query metadata is marked time-dependent (Function.LatestMode)
// and consumers can see the result is not reproducible. `asOf <explicit
// timestamp>` names a time that the clock does not move, and is NOT marked.
//
// The mark is about the clock alone. The answer to `asOf <explicit timestamp>`
// changes too: a row is shown to whoever is shown it as it was and as it stands
// now (shownAsItStands), so it changes when a row goes to somebody else, and a
// sweep can delete a version of it.

// findTemporalAccess walks an engine expression tree and returns the
// first TimestampExpression (the compiled `asOf` clause) it finds, or
// nil. It descends the directive wrappers, boolean composition, and
// builtin call arguments so an `asOf` nested under a logic body's
// coalesce / cond / && is still found. It backs both the query-only
// load gate (reject `asOf` outside a query) and the latest-mode
// contract marker (UseLatest -> time-dependent).
func findTemporalAccess(expr ExpressionNode) *TimestampExpression {
	switch n := expr.(type) {
	case nil:
		return nil
	case *TimestampExpression:
		return n
	case *SortExpression:
		return findTemporalAccess(n.Target)
	case *PaginateExpression:
		return findTemporalAccess(n.Target)
	case *RefineExpression:
		return findTemporalAccess(n.Target)
	case *SelectExpression:
		return findTemporalAccess(n.Target)
	case *DepthExpression:
		return findTemporalAccess(n.Target)
	case *CountExpression:
		return findTemporalAccess(n.Target)
	case *ShapeExpression:
		return findTemporalAccess(n.Target)
	case *RelationshipExpression:
		return findTemporalAccess(n.Target)
	case *LogicalExpression:
		if t := findTemporalAccess(n.Left); t != nil {
			return t
		}
		return findTemporalAccess(n.Right)
	case *NotExpression:
		return findTemporalAccess(n.Target)
	case *ArrayPredicateExpression:
		return findTemporalAccess(n.Pred)
	case *FunctionCallExpression:
		// coalesce / cond / concat / ... carry their (positionally
		// indexed) argument expressions in the Args map; descend into
		// any value that is itself an expression node.
		for _, v := range n.Args {
			if inner, ok := v.(ExpressionNode); ok {
				if t := findTemporalAccess(inner); t != nil {
					return t
				}
			}
		}
		return nil
	default:
		return nil
	}
}

// queryLatestMode reports whether a query expression CAN read the live tip
// -- i.e. it may return clock-dependent (non-reproducible) data, so its
// contract must be marked time-dependent. An `asOf <explicit timestamp>` reads
// at a time that does not move, and returns false.
//
// FallbackLatest counts. `asOf args.asOf ?? latest` reads the live tip for
// every caller who omits the argument. This runs at LOAD time on the
// UNEXPANDED node, long before resolveAsOfArg decides which branch a given
// call takes, so the loaded contract has to describe what the query MAY do,
// not what one invocation did. Reading only UseLatest would silently take the
// mark off a query while its behaviour is unchanged: adopting the fallback form
// must be behaviour-identical to `asOf latest`, and the contract marker is part
// of the behaviour a consumer sees.
func queryLatestMode(expr ExpressionNode) bool {
	ts := findTemporalAccess(expr)
	return ts != nil && (ts.UseLatest || ts.FallbackLatest)
}
