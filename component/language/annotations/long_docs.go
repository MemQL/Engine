package annotations

// long_docs.go holds the docs that run to paragraphs. Each is a reader-facing
// rule that used to live only in a hand-written attribute matrix; since that
// page is generated from this registry (docs/public/language/attribute-matrix.md,
// memql#5360), the rule lives here or nowhere. A placement's Doc feeds the
// page, while hover and completion keep reading the one-line Docs[name], so
// the paragraphs below reach the page without lengthening a tooltip -- except
// the few Docs entries defined here (docRowAuthz, docAddToSet,
// docRemoveFromSet, docNoUnset), which both read.
//
// Every claim below was checked against the code that makes it true, and the
// comment above each constant names that code, so the next reader can check
// it again. When the code moves, change the doc here and run
// `make docs-matrix`.

// docDisabled is @disabled on every construct that takes it (one doc, so the
// page prints it once). The paths: functions() and help() in
// component/memql/executor_builtin.go; UTCP promotion in utcp_promote.go; the
// call refusal in
// engine.go and function_validator.go; the builtin executor check in
// executor_builtin.go; automations in automations/scheduler.go, run_relay.go,
// server/server.go and app/utcp_automation_runner.go; the load skips in
// unified_kinds_loader.go (seed), unified_spec_loader.go and
// spec_converter.go (spec, trait) and actions/loader.go (action);
// capabilities in capability_loader.go and
// actions/catalog.go; the underscore rule in core/dslfs/walker.go.
const docDisabled = "Takes the construct out of service without deleting it. Every construct is enabled by default and `@enabled` " +
	"is an accepted no-op, so `@disabled` is the only off switch. A disabled construct stays in the tree, is still maintained, " +
	"and must stay valid, because re-enabling it is only removing the annotation. What it does depends on the construct:\n" +
	"\n" +
	"- A disabled query, mutation, logic or builtin is hidden from `functions()` and from the UTCP surface, its `@utcp` tool " +
	"included, and a direct call is refused with `function \"name\" is disabled`; `help()` still describes it, reporting " +
	"`\"enabled\": false`. A disabled builtin also skips the check that its Go executor exists, so a builtin whose executor " +
	"is gone can be disabled without refusing boot.\n" +
	"- A disabled automation is neither scheduled nor subscribed to its trigger, is dropped from the UTCP surface, and is " +
	"refused on every manual run path: the UTCP dry run and live run, the run relay and the HTTP trigger.\n" +
	"- A disabled seed, action, spec or trait is skipped at load. A seed is never materialised. An action is parsed but not " +
	"registered. A spec or trait is still validated but never " +
	"binds, and its name stays reserved, so a call to it says it is disabled rather than not found.\n" +
	"- A disabled capability is still reconciled against its Go capability and checked for duplicates -- `@disabled` is not " +
	"a validation bypass -- but it is left out of the catalog: `use capabilities....` imports stop resolving it, and an action " +
	"that names it is refused at load with `capability \"name\" is @disabled`. To park DSL ahead of the Go it needs, put the " +
	"file under a `_disabled/` directory instead, which the loaders skip.\n" +
	"\n" +
	"An authored spec or trait keeps the same state through the authoring lifecycle. Staging or promoting a disabled one is " +
	"refused (`construct is @disabled; enable it (remove @disabled from the source) before promoting`). A promoted row that " +
	"is disabled is skipped when the engine re-hydrates authored constructs and counted as `skippedDisabled` rather than " +
	"quarantined; it reserves the name only when nothing live or already reserved holds it, and promoting the corrected " +
	"source or demoting the name releases it. A staged one is skipped without reserving anything. A bundle that authors a " +
	"disabled capability is refused (`capability \"name\" is @disabled`), because a disabled capability compiles to nothing."

// docAddToSet and docRemoveFromSet are the one-paragraph Docs entries (hover
// reads them); the mutation placements add docSetMembershipRules for the page.
const docAddToSet = "On an update mutation: treat the named array-typed payload fields as SETS and UNION the written elements " +
	"into the stored array -- deduped, existing order kept, new members appended in the order given. The membership half " +
	"@appendFields is not: append is not deduped and has no counterpart that removes, so a toggle built on it duplicates on a " +
	"double click. Pairs with @removeFromSet. Format: @addToSet(\"disabledDeployables\"). See memql#4951."

const docRemoveFromSet = "On an update mutation: treat the named array-typed payload fields as SETS and REMOVE the written " +
	"elements from the stored array, keeping the order of what remains. Removing something absent is a no-op rather than an " +
	"error, so the mutation is idempotent and two callers removing the same member both succeed. Pairs with @addToSet, and " +
	"the pair is what lets a set be edited one member at a time instead of read-modify-written whole. Format: " +
	"@removeFromSet(\"disabledDeployables\"). See memql#4951."

// docSetMembershipRules is what @addToSet and @removeFromSet share. The rules
// are setMembershipFields and memberKey in component/memql/executor_mutation.go
// and mutationSetFields and validateSetMembershipFields in
// component/memql/mutation_templates.go.
const docSetMembershipRules = "Both follow the same rules:\n" +
	"\n" +
	"- Only an update mutation may carry it; on an insert it is refused at load, because an insert has no stored set to " +
	"change.\n" +
	"- A field absent from the write is untouched: the stored array survives the read-merge.\n" +
	"- Members compare by their rendered form, so `1` and `\"1\"` are one member. A stored number comes back from JSON as a " +
	"float and its string spelling as a string, and keeping both would be a set that quietly grew.\n" +
	"- A value that is not an array, stored or written, is one member, as with `@appendFields`: `[\"b\"]` added to a stored " +
	"`\"a\"` makes `[\"a\", \"b\"]`. Where nothing is stored the set is empty.\n" +
	"- A stored member that stays is kept as it is, also with a key that the concept does not declare. A write that adds a " +
	"member with such a key is refused, as with `@appendFields`.\n" +
	"- A field named by two of `@appendFields`, `@addToSet` and `@removeFromSet` is refused at load: each rewrites the same " +
	"key, so which one won would depend on the executor's order rather than on anything the mutation says."

// docNoUnset is the Docs entry; the mutation placement adds what "empty"
// means, which is isEmptyPayloadValue in component/memql/executor_mutation.go.
const docNoUnset = "On any mutation: declare the named payload fields ONE-WAY -- a write may set them or change one non-empty " +
	"value to another, but may never take a stored non-empty value back to empty. On the read-merge path a named field " +
	"arriving empty is dropped from the delta when the stored row holds a non-empty value. Closes the gap read-merge cannot " +
	"(it only inherits fields ABSENT from a delta, so a body writing `f: args.f ?? \"\"` blanks the stored value with an " +
	"explicit empty string). Distinct from @createOnly, which forbids any post-create write; @noUnset forbids only set -> " +
	"unset, so a legitimately-later stamp still lands. Format: @noUnset(\"bootstrappedAt\"). See memql#3415."

const docNoUnsetEmpty = "Empty means nil, a blank or whitespace-only string, or an empty array or object. A numeric or " +
	"boolean zero is a value, not an unset: `0` and `false` are written like any other value, and treating them as empty " +
	"would make `@noUnset` unwritable for those types."

// docVersionConcept is @version on a concept; the seed placement carries its
// own.
const docVersionConcept = "Version tag for the concept: a semver string, @version(\"1.0.0\"). Metadata only -- canonical ids " +
	"are not versioned by it (#2613)."

// docServerWritten is the Docs entry for @serverWritten. The rule is
// refuseServerWrittenKind and the load checks writtenThroughProblems and
// unstatedWriterProblems, all in component/memql/server_written.go.
const docServerWritten = "Declares WHO WRITES this concept's rows: the server's own code, and nobody else. Every write that comes from a " +
	"client is refused, whatever the caller's role -- a named mutation and a bare insert alike, on a new row or over a stored " +
	"one. Server code that has checked its caller stamps internal origin for the one write. Two keys admit another writer, and " +
	"the declaration is where a reader finds them:\n" +
	"\n" +
	"- through=\"<mutation>, ...\" names the mutations a client may write the rows with. They belong to the concept's own domain, " +
	"and each says itself who may call it: @requiresRank above the lowest role, @requiresCapability, or a row that is the caller's own. An insert " +
	"mutation named here makes a new row and never changes a stored one. A bare insert is still refused.\n" +
	"- clusterOwner admits the cluster owner, with any mutation or with none.\n" +
	"\n" +
	"Every other mutation over the concept carries @serverOnly (or, beside clusterOwner, @requiresRank(\"owner\")), so that " +
	"nothing is offered to a client that is refused at every call. The load refuses one that does not say so.\n" +
	"\n" +
	"It says nothing about reading: that is @rowAuthz, whose write rules apply on top of this one."

// docRowAuthz is the Docs entry for @rowAuthz (hover reads it as well as the
// page). component/memql's rowauthz_doc_gate_test.go holds it: it must say it is
// ENFORCED ON THE READ PATH (memql#3172), send the reader of via= to another form
// and cite the tests that measure it by name. That every concept has one is
// unstatedRule in component/memql/rowauthz_stated.go.
const docRowAuthz = "Declares WHO MAY SEE this concept's rows, once on the concept, instead of as an `actor.*` term every " +
	"filter over it must remember to carry. Five tiers, one spelling each: @rowAuthz(public) (globally readable by intent -- " +
	"spelled explicitly, because \"no annotation\" and \"declared public\" are different states, with the why beside it in " +
	"reason=\"...\"), @rowAuthz(clusterOwner) " +
	"(administrative), @rowAuthz(owner=\"<field>\") (the field is compared against actor.userId; it must be a field the concept " +
	"declares, OR the literal \"id\" for a SELF-OWNED concept whose owner is the row itself -- memql#3029; `id` and only `id`, " +
	"since createdBy means who WROTE the row, not whose row it is), @rowAuthz(via=\"<spec>\") (a relationship spec, but a " +
	"concept with it shows its rows to nobody: take another form), and @rowAuthz(gatedQueries) (nobody, except through a " +
	"gated query).\n" +
	"\n" +
	"EVERY CONCEPT DECLARES ONE. A concept without it is not loaded, and the start is refused with its name. Neither is one " +
	"whose tier has nothing to judge a new row by -- public, gatedQueries alone, via=, owner=\"id\" -- and that has no " +
	"@serverWritten to say who writes, nor a public one without its reason. A rankFloor on the lowest role is reached by everybody, " +
	"so it is refused as a public tier without a reason is. A bundle mounted from MEMQL_DSL_PATH was not built " +
	"with the engine it meets, so there the concept is loaded as it is and named once in the log: whoever may read data reads " +
	"its rows, whoever may write data writes them.\n" +
	"\n" +
	"WHOSE A NEW ROW IS, under owner=\"<field>\", is what the row says in that field. A bare insert is given its caller there. A " +
	"mutation writes its caller itself (`<field>: actor.userId`), or it says who may call it: @requiresRank above the lowest role, @requiresCapability " +
	"or @serverOnly. An update that can write the field is asked the same, and one that leaves it alone is not. The load refuses " +
	"a mutation that does neither, and names those of a mounted bundle in the log.\n" +
	"\n" +
	"A GATED QUERY is one that states who may call it: @serverOnly, @requiresCapability or @requiresRank above the lowest role. Under gatedQueries " +
	"that statement decides, and the query returns the rows it selects. Every other read -- a raw query string, a query that " +
	"states nothing, a gated query with a refine or a sort of the caller's own around it, a relationship, a subscription, a " +
	"builtin's rows -- is held to the rest of the tier: the owner under @rowAuthz(owner=\"<field>\", gatedQueries), nobody under " +
	"gatedQueries alone. It is the declaration for a row the server reads before there is an actor, or an administrator reads " +
	"about somebody else. It is about reads: where the server alone writes the rows, @serverWritten says so.\n" +
	"\n" +
	"Who reads a concept is said where the concept is, so a gate decides for the queries of the concept's OWN TREE: the " +
	"engine's domains, or the one domain of an app or of a mounted bundle. A query of another tree that states who may call it " +
	"reads the concept like one that states nothing. A program that has one is refused at load, unless the query keeps to rows " +
	"its callers read anyway, and the log names those of a mounted bundle.\n" +
	"\n" +
	"ROWS OF ACCOUNTS (@belongsTo(account)) are shown by rank to the administrators and those above them alone, because a role " +
	"ranks the same in every account. rankVisible, a rankFloor below them, and a gated query that a role below them may call " +
	"and whose filter leaves it more than its caller's own rows, would show the rows of one account to people of another. A program " +
	"that has one is refused at load, and the log names those of a mounted bundle and the queries of the program that a right or " +
	"a role of the bundle opens. account=\"accountId\" shows a row to the people of its own account, and lets " +
	"them change it unless @serverWritten keeps that to the server.\n" +
	"\n" +
	"WHO WROTE A ROW of a public concept is told to whoever may read people (`read` on `principal`). To everybody else its " +
	"`createdBy` is empty, an event of it names no `actor`, and a filter, a sort or a refine by `createdBy` finds none of its " +
	"rows. Every other tier names the writer to whoever reads the row.\n" +
	"\n" +
	"One more FORM, not one more tier: @rowAuthz(owner=\"<field>\", clusterOwner) is the composite -- the owner, OR a cluster " +
	"owner (memql#4312), in either order -- and the form an operator console needs over per-user rows, since a plain owner= " +
	"tier has no cluster-owner bypass. The other keys (account=, rankVisible, rankStrict, unowned=, requiresIdentity, " +
	"reason=, rankFloor=) qualify a tier rather than naming one.\n" +
	"\n" +
	"ENFORCED ON THE READ PATH since Phase 3 (memql#3172): declaring a tier CHANGES WHAT READS RETURN. Two mechanisms, and " +
	"neither consults the filter to decide whether to engage -- the tier's predicate is ANDed into the plan before the read " +
	"runs (resolved from the construct's declared binding, so the narrowing pushes down into SQL), and every row leaving the " +
	"engine is separately admitted against the tier ITS OWN concept declares, which is the only mechanism available to a raw " +
	"client-supplied query string, to graph expansion, or to a TOP-LEVEL BUILTIN CALL whose rows come out of a Go handler " +
	"(memql#3982) -- none of which has a filter to AND anything into.\n" +
	"\n" +
	"AN EARLIER TIME (`asOf`): what a row held then is read by whoever reads the row both as it was and as it stands now. A " +
	"gate speaks for the present, so a gated query that a client asks for another time is held to the rest of the tier, unless " +
	"the query takes the time by its own declaration (`asOf args.at ?? latest`). Under via= nobody reads an earlier time: the " +
	"relationship is asked of one version and not of both. Such a read returns nothing, and it is no error.\n" +
	"\n" +
	"SUBSCRIPTIONS are gated by the same row admission (memql#4309): a graph.node.* event reaches a stream only if the tier " +
	"admits the row for that stream's actor, a `granted` row arrives id-only with payload_omitted set, " +
	"and a mounted concept without a tier is delivered to everyone exactly as its reads already return to everyone -- the live " +
	"feed mirrors the read path rather than running a second rulebook. A concept the node does not know is told to nobody, as no " +
	"statement reads a row of it. The write side is enforced too: update/delete refuse " +
	"when the target row's declared owner is not the actor (memql#3174).\n" +
	"\n" +
	"Implementation: component/memql/rowauthz_enforce.go, called from parser.go. MEASURED BY " +
	"TestClusterOwnerTierInjectsTheAdminGate, TestFilteredReadPathAppliesTheRowGate, " +
	"TestGraphExpansionAppliesTheTraversalGateBeforeItEmitsTheRow, TestTopLevelBuiltinBranchGatesWhatItReturns, " +
	"TestSubscriptionFanOutAppliesTheRowGate, TestGatedQueriesReadWhatNobodyElseDoes, " +
	"TestAQueryOfAnotherTreeReadsWhatItsCallerReadsAnyway and " +
	"TestAConceptThatDoesNotSayItsRulesIsNotLoaded -- named so a reader can check " +
	"whether this is still true rather than trust the " +
	"sentence. Trusting it would have been wrong before: this doc described the tier as parsed-but-unread for as long as " +
	"Phase 3 had been live, which is false in the one direction that costs a reader a wrong authorization assumption, and " +
	"because the doc also feeds editor hover, the error reached every author who hovered the annotation (memql#3727). See " +
	"docs/public/operate/auth/per-row-authz-audit.md and memql#2803."

// docSecretField is @secret on a concept field: the scope statement memql#3036
// and #3182-#3184 settled. component/database/memory-nodes'
// TestSecretEnforcementIsRealAndScoped reads the generated page and fails when
// a surface goes unnamed, or when a surface that now redacts is still described
// as uncovered. Extend the covered list by re-running the enumeration it
// describes, never by appending to it.
const docSecretField = "The field holds a secret. It is emitted as `x-secret`, and every validation surface that quotes a rejected value " +
	"replaces the value with `<redacted>` while the argument name and the declared constraint (enum members, bounds, pattern) " +
	"survive, so the diagnostic stays usable.\n" +
	"\n" +
	"The covered surfaces come from an exhaustive enumeration of validators -- every jsonschema `.Validate(` call site and every " +
	"value-quoting rejection message in the engine -- not from adding one entry at a time. Three incremental passes each shipped a " +
	"scope statement that walked past a surface the next pass found, so extend the list by re-running the enumeration, never by " +
	"appending to it.\n" +
	"\n" +
	"- The **function-args validator** (`component/memql/function_validator.go`): enum, minimum, maximum, pattern and date-time " +
	"(memql#3036).\n" +
	"- The **automation args binder** (`component/automations/args_binding.go`), which applies the same rules to event payloads: a " +
	"`graph.node.created` event carries the concept row's fields flattened into its payload. The loader stamps the secret flag " +
	"from the trigger topic's concept, so the enum and pattern refusals, and the WARN log they are written to, all print " +
	"`<redacted>`, closing the one path by which a row value could reach a structured log (memql#3183).\n" +
	"- **Concept payload validation** (`Concept.validate`, so `Create` and `Delete`), where `@minimum`, `@maximum` and `@format` " +
	"declared on the concept are enforced. The six jsonschema keywords that interpolate the instance value (`minimum`, `maximum`, " +
	"`exclusiveMinimum`, `exclusiveMaximum`, `multipleOf`, `format`) all redact, and every other message stays byte-identical to " +
	"an unannotated field's (memql#3184).\n" +
	"- The DSL-callable `validate` and `preflight` builtins (`component/memql/executor_builtin.go`), which compile the same concept " +
	"schema and return every leaf message to the caller in a result payload.\n" +
	"\n" +
	"The last two resolve secrecy through the schema at the failing instance location, so they cover `@secret` at any nesting " +
	"depth and inherit it onto array elements, unlike `Concept.SecretFields()`, which is top-level only and is not the accessor " +
	"those paths use. A mark counts as well where a folder mounted from `MEMQL_DSL_PATH` declares the concept's id once more, " +
	"although that declaration is left out.\n" +
	"\n" +
	"On the function-args validator, **matching is by argument NAME, not by write target**: an args field is redacted when its " +
	"name appears among the bound concept's `@secret` fields. A mutation writing `apiKey: args.credential` into a `@secret` " +
	"`apiKey` leaves `credential` unredacted, and renaming between argument and field is common, so do not rely on the write " +
	"target. The concept-payload and builtin surfaces resolve through the schema and are not subject to this rule.\n" +
	"\n" +
	"A `@secret` value is **not** redacted from **query results**: any query that projects it returns it in full. That is an " +
	"authorization decision, which needs a definition of \"elevated\" and depends on the per-row authorization model (memql#2803).\n" +
	"\n" +
	"**Length is never redacted anywhere**, deliberately and uniformly: `value too long (N runes, max M)` and the jsonschema " +
	"`minLength` and `maxLength` messages report a rune count for a secret field too. They quote no value, but a length is a " +
	"disclosure; redacting it on one surface would make that surface the only one that differs while withholding nothing the " +
	"others already print.\n" +
	"\n" +
	"So `@secret` stops a credential leaking through a validation diagnostic. It is not a general secrecy guarantee, and not a " +
	"reason to treat a credential in the graph as protected."

// docAccessGateAuthoring is what @accessGate's Docs entry adds after its opening paragraph,
// for the author of a gated construct (hover reads it as well as the page, like docRowAuthz).
// The code that makes each claim true: the refusal of a case-variant reserved name is
// reservedAccessArgFolded (component/memql/access_gate.go), called by
// accessGateEntryFromFunction (access_gate_load.go); what a call may name, the shape rule,
// the warning for an unshaped query and the bare-id answer are accessCallArgs,
// accessResultIsShaped, accessReply and serveCall in component/server/access_handler.go; a
// write at an id that names a row is the read-merge in executeWrite
// (component/memql/executor_mutation.go, memql#1709); an id left out is derived by
// Concept.DeriveContentId (component/database/memory-nodes/concept.go) from the concept and
// the whole payload; a block field applied after a spread is PayloadOverlayTemplate
// (component/memql/mutation_templates.go, memql#401); and a bundle is public because
// component/edge serves it to every host that resolves to a live site (handler.go). The page
// that carries the rest, the wire and the limits, is docs/public/operate/site-access-codes.md.
const docAccessGateAuthoring = "A declared argument that differs from a reserved name only in case, such as `accessCodeID`, is refused at " +
	"load. The handler matches every reserved name exactly, so it would be an ordinary caller-supplied argument, and a filter on it " +
	"would read as scoped to the code while opening to any id a visitor names.\n" +
	"\n" +
	"A code opens gated constructs and nothing else. It protects nothing in a public bundle, which the edge serves to everyone " +
	"who resolves the hostname, so private content belongs in the graph, read through a gated construct. A gated query answers " +
	"with the rows of its `shape` clause, every id bare. One with no `shape` answers only the bare ids of the rows it selected, " +
	"and the server logs a warning naming the site and the construct, so give it one.\n" +
	"\n" +
	"A gated mutation writes with the site owner's authority, and keeping one code's rows from another's is the author's to do:\n" +
	"\n" +
	"- A visitor-chosen id can overwrite another code's row. An insert at an id that already names a row writes a new version " +
	"of it, and every row a gated mutation writes has the same owner. Leave the id out, so the engine derives it from the " +
	"concept and everything the row holds, `accessCodeId` included, or build it from the stamped `accessCodeId`. Where a " +
	"visitor must name the row, mark every field the mutation writes `@createOnly`.\n" +
	"- The handler refuses a reserved name at the top level of the call's `args` and looks no deeper. A nested one under a " +
	"declared object argument reaches the construct, and a bare `args.<object>` spread into the row writes it unless the block " +
	"also names that field, which the engine applies after the spread. Accept named fields (`accept { body }`) instead of " +
	"spreading an object.\n" +
	"- A mutation has no shape clause, so it answers with only the bare id of the row it wrote.\n" +
	"\n" +
	"See docs/public/operate/site-access-codes.md for the wire, what the page must do and the limits."
