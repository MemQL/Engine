package memql

import (
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"

	memqldsl "github.com/MemQL/Engine/dsl"
)

// useImportRe matches a file-top Form-B `use <path>.{ a, b, c }` import, used
// to discover which concept short-names are in local scope (and the namespace
// hint that disambiguates a trailing-segment collision).
var useImportRe = regexp.MustCompile(`(?m)^\s*use\s+([\w.]+)\.\{([^}]*)\}`)

// declaredNamespaceForDomain returns the namespace a domain's concepts
// actually assemble under: its one-line `namespace.pin` when present (the
// escape hatch for a DELIBERATE namespace divergence from the directory),
// otherwise the directory name itself.
//
// The pin needs no threading through the loader: component/memql already
// imports the dsl package, so the tree is reachable from right here.
//
// dsl.Tree() overlays runtime-mounted product domains (MEMQL_DSL_PATH) on the
// embedded tree, so a bundle's own pin is honoured exactly like a core
// domain's. That matters specifically: the ambiguity this rule closes arrives
// from those mounts.
// Candidate loaders pass their own tree through the private helper below;
// they must never bind a replacement against the live domain's old pin.
// The read itself delegates to namespacePin, the loader's own pin reader, so
// there is exactly one definition of "what this domain's pin says". Copying
// its four lines here instead would be two sources of truth for one file, and
// the copy is the one that drifts.
func declaredNamespaceForDomain(domain string) string {
	return declaredNamespaceForDomainFromTree(memqldsl.Tree(), domain)
}

func declaredNamespaceForDomainFromTree(tree fs.FS, domain string) string {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return ""
	}
	if pin := namespacePin(tree, domain); pin != "" {
		return pin
	}
	return domain
}

// declaredNamespaceForOrigin is declaredNamespaceForDomain for a FILE, and it
// is the form the loader must use, because the two disagree on the nested
// `<domain>/<sub>/*.memql` layout.
//
// Boot assembles a concept's id from the origin's whole directory path --
// unified_loader.go's pass 1 is `dir := NamespaceFromFilePath(p)` followed by
// AssembleConceptIdFromDeclInDir(decl, dir, namespacePin(tree, dir)), so
// beta/sub/concepts.memql yields v1:beta/sub:widget. DomainFromFilePath
// returns the LAST directory segment, "sub", which is not a namespace at all,
// and feeding it to the ambient rule would refuse every same-namespace
// reference in a nested file. Deriving the namespace the way boot derives the
// id is what keeps the loader and boot agreeing, which is the whole point of
// this rule.
func declaredNamespaceForOrigin(origin string) string {
	return declaredNamespaceForDomain(NamespaceFromFilePath(origin))
}

// idIsInDomainAmbientScope reports whether a canonical concept id is one this
// domain could have DECLARED -- which is the only honest definition of
// "ambient scope", because it is the exact inverse of assembly.
//
// AssembleConceptIdFromDeclInDir admits three namespaces for a file in `dir`
// with pin `declaredNS` (concept_id.go), and this admits the same three and no
// others:
//
//	namespace == dir            absent @namespace DERIVES the directory
//	namespace == dir + ":..."   an @namespace that colon-EXTENDS the directory
//	namespace == pin            the namespace.pin escape hatch
//
// The match is ANCHORED at the id's namespace rather than a substring search
// of the whole id. A namespace can have several colon-separated segments, so
// an unanchored strings.Contains(id, ":"+ns+":") would match any INTERIOR
// segment: a bundle domain named "probe" would bind v1:catalog:probe:gadget
// with no import at all. This condition is the only thing refusing a foreign
// concept on the ambient path.
func idIsInDomainAmbientScope(id, dir, declaredNS string) bool {
	if id == "" {
		return false
	}
	ns := idNamespace(id)
	if ns == "" {
		return false
	}
	if dir != "" && (ns == dir || strings.HasPrefix(ns, dir+":")) {
		return true
	}
	return declaredNS != "" && ns == declaredNS
}

// idNamespace returns the namespace slice of a canonical concept id --
// "catalog:probe" for "v1:catalog:probe:item".
//
// The version segment is dropped only when it actually LOOKS like one.
// Stripping "everything before the first colon" unconditionally reproduces
// the interior-segment bind this rule exists to close the moment it is handed
// an id without a version prefix: "probe" would match "catalog:probe:gadget".
// Every id AssembleConceptIdFromDecl emits carries `v<major>:`, so this is a
// latent assumption rather than a live hole -- which is the reason to check it
// rather than to rely on it.
func idNamespace(id string) string {
	rest := id
	if v := strings.IndexByte(rest, ':'); v > 0 && isVersionSegment(rest[:v]) {
		rest = rest[v+1:]
	}
	last := strings.LastIndexByte(rest, ':')
	if last <= 0 {
		return "" // no name segment: not a concept id
	}
	return rest[:last]
}

// ambientHints returns the namespace hints to try when resolving a bare name
// in this domain, pin first, directory second, deduplicated.
//
// Two are needed because a domain assembles under two namespaces when it is
// pinned, and a colliding short-name may be declared under either -- the pin
// for an @namespace-annotated concept, the directory for an unannotated one.
// resolveBareConceptNameWithNamespace filters an ambiguous name by ONE hint,
// so a single hint can only ever rescue half of a pinned domain's own
// concepts. Whichever hint resolves, idIsInDomainAmbientScope still has the
// final say, so trying both widens nothing.
func ambientHints(domain, declaredNS string) []string {
	var hints []string
	if declaredNS != "" {
		hints = append(hints, declaredNS)
	}
	if domain != "" && domain != declaredNS {
		hints = append(hints, domain)
	}
	return hints
}

// isVersionSegment reports whether a leading id segment is the `v<digits>`
// version AssembleConceptId emits.
func isVersionSegment(seg string) bool {
	if len(seg) < 2 || seg[0] != 'v' {
		return false
	}
	for i := 1; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return false
		}
	}
	return true
}

// importedConceptHints scans a source file's `use` declarations and returns a
// map of imported short-name -> namespace hint (the leading segment of the
// import path, e.g. "catalog" from `use catalog.concepts.{ item }`).
func importedConceptHints(content string) map[string]string {
	out := map[string]string{}
	for _, m := range useImportRe.FindAllStringSubmatch(content, -1) {
		path := m[1]
		ns := path
		if i := strings.IndexByte(path, '.'); i >= 0 {
			ns = path[:i]
		}
		for _, name := range strings.Split(m[2], ",") {
			name = strings.TrimSpace(name)
			// Form-A-style `x as y` aliasing is not used for concept imports,
			// but tolerate it by taking the local binding (after `as`).
			if i := strings.Index(name, " as "); i >= 0 {
				name = strings.TrimSpace(name[i+4:])
			}
			if name != "" {
				out[name] = ns
			}
		}
	}
	return out
}

// bareConceptNameRe is a concept short name: one identifier, no namespace.
var bareConceptNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ResolveCanonicalIdConceptRefsInNamespace is the namespace-aware form
//
// BOTH arguments describe the ASSEMBLY directory -- the one
// AssembleConceptIdFromDeclInDir was given, which for a nested
// `<domain>/<sub>/*.memql` file is the whole directory path. `domain` is that
// directory; `declaredNS` is its namespace.pin, or the directory again when it
// has none. Passing declaredNS explicitly is what lets a test build a remapped
// fixture without depending on the real tree.
//
// Handing `domain` the LAST path segment is a widening rather than a near
// miss, because the ambient rule admits ids whose namespace IS that directory:
// for catalog/probe/probeSomething.memql it would admit a foreign domain's
// `v1:probe:*` with no import at all. The last segment answers a different
// question -- same-domain scope for the `use` gate -- and the two must not be
// swapped.
func (r *ConceptResolver) ResolveCanonicalIdConceptRefsInNamespace(content, domain, declaredNS string) (string, error) {
	imports := importedConceptHints(content)
	// Normalise rather than fall back. No `declaredNS = domain` fallback is
	// needed: the directory is an ambient namespace in its own right, so with
	// declaredNS empty, ambientHints still offers the directory and
	// idIsInDomainAmbientScope still admits it. Untrimmed input would
	// otherwise be offered as a whitespace hint that matches nothing.
	domain = strings.TrimSpace(domain)
	declaredNS = strings.TrimSpace(declaredNS)

	var b strings.Builder
	i := 0
	inStr := false
	for i < len(content) {
		c := content[i]
		// A backslash escape inside a string consumes the next byte whole, so
		// an escaped quote does not close the string. Without this the tracker
		// desyncs on `"a \" b"`, and with the comment branches below the desync
		// is not harmless: the first `/*` after it is read as a real block
		// comment, finds no closer, and copies THE REST OF THE FILE through
		// verbatim -- so every genuine canonicalId call after that point is
		// silently left un-rewritten. The bare concept name then reaches
		// evaluation unresolved and resolves to nil. Silent, on the path that
		// derives row ids.
		if inStr && c == '\\' && i+1 < len(content) {
			b.WriteString(content[i : i+2])
			i += 2
			continue
		}
		if c == '"' {
			inStr = !inStr
			b.WriteByte(c)
			i++
			continue
		}
		// A comment is PROSE, not code. A scanner that tracked string literals
		// but not comments would treat a `canonicalId(...)` written in a
		// comment as a real call and rewrite the author's comment TEXT -- and
		// a comment naming an unknown concept would become a hard load error.
		//
		// BOTH of the lexer's comment forms are skipped, not just `//`.
		// skipWhitespace in language/parser/lexer.go dispatches to
		// skipLineComment for `//` AND skipBlockComment for `/* */`, so
		// handling only the line form would leave the identical defect alive
		// in block comments -- including a call wrapped across a line break,
		// which is where a block comment is most likely to hold one.
		//
		// Both are copied through verbatim. The inStr check comes first, so a
		// `//` inside a string (a URL in an @description) is not a comment --
		// treating it as one would swallow the rest of the file including real
		// calls.
		if !inStr && strings.HasPrefix(content[i:], "//") {
			end := strings.IndexByte(content[i:], '\n')
			if end < 0 {
				b.WriteString(content[i:])
				i = len(content)
				continue
			}
			b.WriteString(content[i : i+end])
			i += end
			continue
		}
		if !inStr && strings.HasPrefix(content[i:], "/*") {
			// An unterminated block comment runs to end of file, matching
			// skipBlockComment's own behaviour -- the parser reports it, and
			// this scanner must not rewrite the text on the way there.
			end := strings.Index(content[i+2:], "*/")
			if end < 0 {
				b.WriteString(content[i:])
				i = len(content)
				continue
			}
			stop := i + 2 + end + len("*/")
			b.WriteString(content[i:stop])
			i = stop
			continue
		}
		if inStr || !strings.HasPrefix(content[i:], "canonicalId") {
			b.WriteByte(c)
			i++
			continue
		}
		// Match `canonicalId` followed (across optional whitespace) by `(`.
		j := i + len("canonicalId")
		k := j
		for k < len(content) && (content[k] == ' ' || content[k] == '\t') {
			k++
		}
		if k >= len(content) || content[k] != '(' {
			b.WriteString(content[i:j])
			i = j
			continue
		}
		openParen := k
		// Scan the arg list, tracking paren depth + strings.
		depth := 1
		commaIdx := -1
		argInStr := false
		p := openParen + 1
		for p < len(content) && depth > 0 {
			ch := content[p]
			switch {
			case ch == '"':
				argInStr = !argInStr
			case argInStr:
			case ch == '(':
				depth++
			case ch == ')':
				depth--
			case ch == ',' && depth == 1 && commaIdx == -1:
				commaIdx = p
			}
			p++
		}
		if depth != 0 || commaIdx == -1 {
			// Malformed / single-arg -- leave it for the parser to flag.
			b.WriteString(content[i : openParen+1])
			i = openParen + 1
			continue
		}
		closeParen := p - 1
		value := content[openParen+1 : commaIdx]
		secondArg := strings.TrimSpace(content[commaIdx+1 : closeParen])

		if strings.HasPrefix(secondArg, "\"") {
			// A quoted SHORT name -- `canonicalId(x, "item")` -- is the
			// edition-2026 spelling of the bare form: a v1 expression
			// resolves no bare name, so it quotes the imported name, and
			// that resolves here exactly as the bare one does, under the
			// same import and ambient rules and with the same load error
			// for a name this file cannot bind.
			// Any other string -- a canonical id -- is left unchanged. A
			// quoted short name cannot be left unresolved: the engine's
			// canonicalisation knows concepts by their canonical id only, so
			// it would fail on every call.
			name, err := strconv.Unquote(secondArg)
			if err != nil || !bareConceptNameRe.MatchString(name) {
				b.WriteString(content[i : closeParen+1])
				i = closeParen + 1
				continue
			}
			secondArg = name
		}

		nsHint, ok := imports[secondArg]
		if !ok && (declaredNS != "" || domain != "") {
			// Ambient same-NAMESPACE scope.
			//
			// The test is whether this domain could have DECLARED the concept
			// -- the exact inverse of AssembleConceptIdFromDeclInDir, so the
			// directory, a colon-extension of it, and the namespace.pin all
			// count (see idIsInDomainAmbientScope). The simpler rules fail:
			//
			//   - testing the DIRECTORY alone refuses a concept in a pack
			//     whose namespace is pinned elsewhere, and the import the
			//     error asks for is the one the same-domain-use gate strips,
			//     so no spelling works;
			//
			//   - tree-wide UNIQUENESS binds a concept declared ONLY in a
			//     foreign domain with no import, on the path that derives row
			//     ids; it cannot disambiguate a remapped pack's AMBIGUOUS
			//     name; and a bundle mounted at MEMQL_DSL_PATH can make this
			//     tree's reference ambiguous and fail this engine's boot.
			//
			// The declared namespace disambiguates a colliding short-name
			// (the hint filters the candidates) and refuses a foreign concept
			// whose id this domain could not have declared, so the import
			// discipline holds on the id-deriving path.
			//
			// The hint tried first is the pin, then the directory: both are
			// namespaces this domain assembles under, and a colliding
			// short-name may be declared under either.
			for _, hint := range ambientHints(domain, declaredNS) {
				id, aerr := r.resolveBareConceptNameWithNamespace(secondArg, hint)
				if aerr != nil {
					continue
				}
				if idIsInDomainAmbientScope(id, domain, declaredNS) {
					nsHint, ok = hint, true
					break
				}
			}
		}
		if !ok {
			return "", fmt.Errorf("canonicalId: concept %q is neither imported nor a same-domain concept -- add a file-top `use <ns>.concepts.{ %s }` import (or use the canonical-id string form)", secondArg, secondArg)
		}
		canonicalID, err := r.resolveBareConceptNameWithNamespace(secondArg, nsHint)
		if err != nil {
			return "", fmt.Errorf("canonicalId concept %q: %w", secondArg, err)
		}

		b.WriteString("canonicalId(")
		b.WriteString(value)
		b.WriteString(", \"")
		b.WriteString(canonicalID)
		b.WriteString("\")")
		i = closeParen + 1
	}
	return b.String(), nil
}
