package memql

// AN ID IS DECLARED ONCE.
//
// Everything goes by a concept's id: its rows, the queries and mutations bound to
// it, and the rule about who reads and who writes those rows. Two declarations of
// one id are two rules for the same rows, and which of them counted would follow
// from the order files are read in, which nobody chose.
//
// It happens in two ways. A domain declares a name twice, or its namespace.pin puts
// its concepts where another domain's are.
//
//   - IN WHAT A PROGRAM BRINGS, the engine's tree and an app's, the second one is
//     refused, with both files. Whoever builds the program can take one out.
//   - A FOLDER MOUNTED FROM MEMQL_DSL_PATH was not built with the program it meets,
//     and a node that runs with one has to start after an update as it did before.
//     So its declaration is left out, and the node says so once, with both files.
//     What the program brings stands before every folder's, and between folders the
//     first by name.
//
// WHAT IS LEFT OUT TAKES NOTHING WITH IT. Folders are written for each other, so a
// query, mutation, shape, spec, relationship or automation of any mounted folder may
// name a field that only a declaration that was left out has. It is judged by the
// declaration that stands, and where that fails by those that were left out: its own
// folder's, and then the other folders', the first by name (JudgedInItsFolder). That
// decides what loads and nothing else. The id is the same, so every row read and every
// write goes by the declaration that stands: its rule about who reads and who writes,
// and its fields. A write brings no others, and those that a row holds already stay in
// it (undeclared_fields.go). What a program brings is held to the one that stands,
// whatever is mounted beside it.

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path"
	"slices"
	"strings"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	languageAst "github.com/MemQL/Engine/component/language/ast"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// RuleDeclaredTwice is the code an id's second declaration is refused with.
const RuleDeclaredTwice = "concept_declared_twice"

// conceptDeclaration is one declaration of a concept, and the file it is in.
type conceptDeclaration struct {
	file string
	decl *languageAst.ConceptDecl
}

// standingDeclarations picks, of the declarations of each id, the one that stands:
// the engine's before a program's, a program's before a mounted folder's, and
// otherwise the first in the order of the files' paths, which for folders is the
// order of their names. It goes by what is declared, so an id whose declaration
// then fails to load is nobody else's.
func standingDeclarations(declared map[string][]conceptDeclaration, sourceOf func(file string) memqldsl.Source) map[string]conceptDeclaration {
	rank := func(d conceptDeclaration) int {
		switch sourceOf(d.file) {
		case memqldsl.SourceEngine:
			return 0
		case memqldsl.SourceRuntime:
			return 2
		}
		return 1
	}
	out := make(map[string]conceptDeclaration, len(declared))
	for id, all := range declared {
		stands := all[0]
		for _, d := range all[1:] {
			if rank(d) < rank(stands) {
				stands = d
			}
		}
		out[id] = stands
	}
	return out
}

// declaredTwice refuses a program's second declaration of an id. pin is what the
// namespace.pin of the second one's directory says, or "".
func declaredTwice(id string, stands, second conceptDeclaration, pin string) *gateLoadRefusal {
	where := fmt.Sprintf("in %s, and once more in %s", stands.file, second.file)
	todo := "Take one of the two out, or give it a name of its own"
	first, again := path.Dir(stands.file), path.Dir(second.file)
	switch {
	case stands.file == second.file:
		where = "twice in " + stands.file
	case first != again:
		todo = fmt.Sprintf("Give the second a name of its own, or take it out and import the first: use %s.concepts.{ %s }", first, stands.decl.Name)
		if pin != "" {
			todo += fmt.Sprintf(". %s/namespace.pin files the concepts of %s under %q", again, again, pin)
		}
	}
	return &gateLoadRefusal{code: RuleDeclaredTwice, message: fmt.Sprintf(
		"concept %q is declared %s. An id has one declaration, because its rows have one rule about who reads and who writes them. %s", id, where, todo)}
}

// declaresAgain reports whether the concept was not loaded because its id has a
// declaration already.
func (s ConceptSkip) declaresAgain() bool {
	var refused *gateLoadRefusal
	return errors.As(s.Err, &refused) && refused.code == RuleDeclaredTwice
}

// mountedFile reports whether file, which may be a construct's origin, is one of a
// folder mounted from MEMQL_DSL_PATH.
func mountedFile(file string) bool {
	return memqldsl.SourceOf(memqldsl.Tree(), undecorateOrigin(file)) == memqldsl.SourceRuntime
}

// fieldsKnownIn is the fields a construct in file may name of c: those c declares, and
// for a mounted folder's those any of the folders declares under the same id.
func fieldsKnownIn(c *memorynodes.Concept, file string) []string {
	return knownIn(c, file, (*memorynodes.Concept).DeclaredFields)
}

// SecretFieldsKnownIn is the fields of c whose values a construct in file does not quote:
// those c marks @secret, and for a mounted folder's those any of the folders marks so under
// the same id. A row may hold what only a declaration that was left out calls a secret.
func SecretFieldsKnownIn(c *memorynodes.Concept, file string) []string {
	return knownIn(c, file, (*memorynodes.Concept).SecretFields)
}

func knownIn(c *memorynodes.Concept, file string, fields func(*memorynodes.Concept) []string) []string {
	known := fields(c)
	if len(c.LeftOut) > 0 && mountedFile(file) {
		for _, d := range c.LeftOut {
			known = append(known, fields(d)...)
		}
	}
	return known
}

// folderRegistry is the concepts with declarations that were left out in the place of
// those that stand, by id.
type folderRegistry struct {
	memorynodes.Registry
	declared map[string]*memorynodes.Concept
}

func (r folderRegistry) Get(name string) (*memorynodes.Concept, error) {
	c, err := r.Registry.Get(name)
	if err != nil {
		return nil, err
	}
	if d := r.declared[c.Name]; d != nil {
		return d, nil
	}
	return c, nil
}

func (r folderRegistry) List() []*memorynodes.Concept {
	all := r.Registry.List()
	for i, c := range all {
		if c != nil && r.declared[c.Name] != nil {
			all[i] = r.declared[c.Name]
		}
	}
	return all
}

// readingsIn is concepts as a construct of file may read them besides as they stand, in
// the order they are tried: as its own folder declares them, then as each other mounted
// folder does, the first by name, and at last with each id as it is read last, whoever
// declares it. That one is for what goes over the ids of two folders at once. None for
// a file of a program, and where nothing was left out.
func readingsIn(concepts memorynodes.Registry, file string) []memorynodes.Registry {
	if concepts == nil || !mountedFile(file) {
		return nil
	}
	own := folderOf(undecorateOrigin(file))
	folders, readLast := map[string]map[string]*memorynodes.Concept{}, map[string]*memorynodes.Concept{}
	for _, c := range concepts.List() {
		if c == nil {
			continue
		}
		for _, d := range c.LeftOut {
			folder := folderOf(d.DeclaredIn)
			if folders[folder] == nil {
				folders[folder] = map[string]*memorynodes.Concept{}
			}
			folders[folder][c.Name] = d // a folder that declares it more than once means the last one
			if d.DeclaredIn >= c.DeclaredIn {
				readLast[c.Name] = d // files are read in the order of their paths
			}
		}
	}
	var out []memorynodes.Registry
	if declared := folders[own]; declared != nil {
		out = append(out, folderRegistry{Registry: concepts, declared: declared})
		delete(folders, own)
	}
	for _, folder := range slices.Sorted(maps.Keys(folders)) {
		out = append(out, folderRegistry{Registry: concepts, declared: folders[folder]})
	}
	if len(out) == 0 {
		return nil
	}
	return append(out, folderRegistry{Registry: concepts, declared: readLast})
}

// folderOf is the mounted folder a file of the DSL tree lies in: its first directory.
func folderOf(file string) string {
	folder, _, _ := strings.Cut(strings.TrimPrefix(file, "./"), "/")
	return folder
}

// JudgedInItsFolder runs the check of a construct of file against the declarations
// that stand, and where it fails for a mounted folder's against what that folder and
// the others declare (readingsIn). What it returns is the first refusal: a construct
// that holds against none of them is wrong whichever stands.
func JudgedInItsFolder(concepts memorynodes.Registry, file string, check func(memorynodes.Registry) error) error {
	err := check(concepts)
	if err == nil {
		return nil
	}
	for _, reading := range readingsIn(concepts, file) {
		if check(reading) == nil {
			return nil
		}
	}
	return err
}

// parsedInItsFolder is JudgedInItsFolder for a query, a mutation or a logic: what parse
// makes of it against the first of those declarations it holds against. What any of them
// calls a secret is not quoted back in a refusal (SecretFieldsKnownIn). The fields that the
// one that stands leaves to the server are kept from a caller here as well: serverSet is
// true for a mutation that takes one from its caller, and that one is not loaded.
func parsedInItsFolder(concepts memorynodes.Registry, file string, parse func(memorynodes.Registry) (*Function, error)) (fn *Function, serverSet bool, err error) {
	keepSecrets := func(fn *Function) {
		if concepts == nil || fn == nil || fn.BoundConcept == "" {
			return
		}
		if c, err := concepts.Get(fn.BoundConcept); err == nil && c != nil {
			markSecretArgs(fn.ArgsSchema, SecretFieldsKnownIn(c, file))
		}
	}
	fn, err = parse(concepts)
	if err == nil {
		keepSecrets(fn)
		return fn, false, nil
	}
	for _, reading := range readingsIn(concepts, file) {
		again, againErr := parse(reading)
		if againErr != nil || again == nil {
			continue
		}
		keepSecrets(again)
		if t := again.MutationTemplate; t != nil {
			serverSet = validateMutationCallerArgs(concepts, t.Concept, again.Name, mutationBlockFieldsV1(t)) != nil
		}
		return again, serverSet, nil
	}
	return nil, false, err
}

// warnMutationsLeftOut names the mutations of mounted folders that are not loaded
// because the declaration that stands lets only the server set what they take from
// their caller.
func warnMutationsLeftOut(logger *slog.Logger, mutations []string) {
	if logger == nil || len(mutations) == 0 {
		return
	}
	logger.Warn("unified function loader: mutations of a mounted bundle take from their caller what only the server sets, and are left out",
		"component", "memql.unifiedFunctionLoader",
		"count", len(mutations),
		"mutations", strings.Join(mutations, ", "),
		"hint", "a folder of MEMQL_DSL_PATH declares the concept they write as well, and that declaration is left out because the id has one already. "+
			"The one that stands marks the field @serverSet or @internal: stamp it from actor.userId, now or a literal")
}

// followsWhatWasLeftOut reports whether a concept of a mounted folder is only unsound
// about whose account its rows are in because a declaration was left out: what it follows
// is another one's now, and may have no account.
func followsWhatWasLeftOut(concepts memorynodes.Registry, c *memorynodes.Concept) bool {
	return slices.ContainsFunc(readingsIn(concepts, c.DeclaredIn), func(reading memorynodes.Registry) bool {
		return !slices.ContainsFunc(belongsToProblems(reading.List()), func(p belongsToProblem) bool {
			return p.concept == c.Name
		})
	})
}
