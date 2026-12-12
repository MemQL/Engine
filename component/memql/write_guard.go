package memql

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/MemQL/Engine/component/auth"
	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	langparser "github.com/MemQL/Engine/component/language/parser"
	"github.com/MemQL/Engine/core/id"
	memqldsl "github.com/MemQL/Engine/dsl"
)

// A WriteGuard keeps the rules of an app's own concept that a mutation body
// cannot state: rules that compare a write with the row it replaces, with
// the fields it supplied, or with another row.
//
// The engine runs a concept's guard on every write to it, a direct insert()
// as well as a named mutation. It runs after the engine has
// merged the write over the stored row and applied its own stamps and rules,
// and before anything is stored. A guard that returns an error refuses the
// write: nothing is stored and nothing is published. A guard can wrap
// ErrInvalidArgument to report invalid input. The caller gets InvalidArgument
// and a reference to the private log entry containing the guard's diagnosis.
//
// An app registers its guards from Go, in the init() that registers its DSL
// tree, so a program that links the app has the app's concepts and their
// guards together, on every node it runs as.
type WriteGuard func(ctx context.Context, w *GuardedWrite) error

// GuardedWrite is one write as its concept's guard sees it.
type GuardedWrite struct {
	// Concept is the concept written, as "v1:<domain>:<name>".
	Concept string
	// ID is the row written. It is empty on a create that names no id; the
	// engine assigns one when it stores the row.
	ID string
	// Mutation is the named mutation making the write, or empty for a direct
	// insert().
	Mutation string
	// Writer is who makes the write.
	Writer Writer
	// Prior is the stored row this write replaces, or nil when no row has
	// this id.
	Prior map[string]any
	// Supplied holds the fields the write supplied, as supplied: a direct
	// write's payload, or what a named mutation's body rendered.
	Supplied map[string]any
	// Engine runs reads for the guard, with the writer's context to read what
	// the writer may see. A guard must not write: the engine refuses any
	// write made with the guard's context.
	Engine QueryRunner

	row                 map[string]any
	locked              map[string]struct{}
	hostnames           Hostnames
	organizationCapable func(account, verb, resource string) bool
}

// Writer is who makes a guarded write.
type Writer struct {
	// ID is the actor the engine records as the row's writer.
	ID string
	// Role is the writer's role in the instance, empty when it holds none.
	Role string
	// System is true for the instance's own work, such as a seed or an
	// automation, rather than a person's.
	System bool
}

// QueryRunner runs a MemQL query or call.
type QueryRunner interface {
	Execute(ctx context.Context, query string) (*ExecuteResult, error)
}

// Row returns the row as it will be stored. It is a copy: a guard changes
// the row through Set.
func (w *GuardedWrite) Row() map[string]any {
	return cloneMap(w.row)
}

// Set changes one field of the row before it is stored, for a value the
// app derives, such as one carried over from the prior row. The fields the
// engine owns are refused: the reserved fields, the field naming the row's
// owner, the account fields and the fields that reference other rows.
func (w *GuardedWrite) Set(field string, value any) error {
	name := strings.TrimSpace(field)
	if name == "" {
		return errors.New("write guard: Set needs a field name")
	}
	if _, engineOwned := w.locked[name]; engineOwned || memorynodes.IsReservedPayloadField(name) {
		return fmt.Errorf("write guard: %s.%s is kept by the engine, not by the concept's guard", w.Concept, name)
	}
	w.row[name] = cloneValue(value)
	return nil
}

var (
	writeGuardsMu sync.RWMutex
	writeGuards   = map[string]WriteGuard{}
)

// RegisterWriteGuard registers the guard of an app's concept, named as
// "v1:<domain>:<name>". Call it from the init() that registers the app's DSL
// tree. A concept has at most one guard, and the engine's own concepts have
// none: they keep their rules in the engine.
//
// It panics on a programming error, as RegisterPlugin does: a nil guard, a
// malformed name, a concept of the engine's own domains, or a second guard
// for one concept.
func RegisterWriteGuard(concept string, guard WriteGuard) {
	if err := registerWriteGuard(concept, guard); err != nil {
		panic("memql.RegisterWriteGuard: " + err.Error())
	}
}

func registerWriteGuard(concept string, guard WriteGuard) error {
	name := strings.TrimSpace(concept)
	if guard == nil {
		return fmt.Errorf("nil guard for %q", name)
	}
	domain, ok := guardedConceptDomain(name)
	if !ok {
		return fmt.Errorf("%q is not a concept name of the form v1:<domain>:<name>", concept)
	}
	if memqldsl.IsCoreDomain(domain) {
		return fmt.Errorf("%s belongs to the engine's own domain %q; only an app's concepts take a write guard", name, domain)
	}
	writeGuardsMu.Lock()
	defer writeGuardsMu.Unlock()
	if _, taken := writeGuards[name]; taken {
		return fmt.Errorf("%s already has a write guard", name)
	}
	writeGuards[name] = guard
	return nil
}

// UnregisterWriteGuard removes a concept's guard. Programs register guards
// once and keep them; this exists for tests, which register throwaway ones,
// as dsl.UnregisterTree does for a test's DSL tree.
func UnregisterWriteGuard(concept string) {
	writeGuardsMu.Lock()
	defer writeGuardsMu.Unlock()
	delete(writeGuards, strings.TrimSpace(concept))
}

func writeGuardFor(concept string) WriteGuard {
	writeGuardsMu.RLock()
	defer writeGuardsMu.RUnlock()
	return writeGuards[concept]
}

// guardedConceptDomain returns the domain of a concept name of the form
// "v1:<domain>:<name>".
func guardedConceptDomain(concept string) (string, bool) {
	parts := strings.Split(concept, ":")
	if len(parts) != 3 || parts[0] != "v1" {
		return "", false
	}
	for _, part := range parts {
		if part == "" || strings.TrimSpace(part) != part {
			return "", false
		}
	}
	return parts[1], true
}

// CheckWriteGuards reports every registered guard whose concept the registry
// does not hold, unless the concept's domain is a disabled pack. A guard
// that names a concept nothing loads would never run, and the writes it was
// written to refuse would be stored. A node calls this once its concepts are
// loaded, and does not start when it fails.
func CheckWriteGuards(registry memorynodes.Registry) error {
	writeGuardsMu.RLock()
	names := make([]string, 0, len(writeGuards))
	for name := range writeGuards {
		names = append(names, name)
	}
	writeGuardsMu.RUnlock()
	sort.Strings(names)
	var missing []string
	for _, name := range names {
		domain, _ := guardedConceptDomain(name)
		if memqldsl.PackDomainDisabled(domain) {
			continue
		}
		if registry == nil {
			missing = append(missing, name)
			continue
		}
		if c, err := registry.Get(name); err != nil || c == nil {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("write guards registered for concepts that are not loaded: %s", strings.Join(missing, ", "))
	}
	return nil
}

type writeGuardRunKey struct{}

// inWriteGuard reports whether ctx is the context a write guard was given.
func inWriteGuard(ctx context.Context) bool {
	active, _ := ctx.Value(writeGuardRunKey{}).(bool)
	return active
}

// runWriteGuard runs the concept's guard over the write executeWrite is about
// to store. row is the payload that will be stored; Set changes it in place.
func (e *MemQLEngine) runWriteGuard(ctx context.Context, guard WriteGuard, conceptMeta *memorynodes.Concept,
	mutation MutationNode, actor string, prior, supplied, row map[string]any) error {
	w := &GuardedWrite{
		Concept:   conceptMeta.Name,
		ID:        strings.TrimSpace(mutation.ID),
		Mutation:  mutation.Name,
		Writer:    guardWriter(ctx, actor),
		Prior:     prior,
		Supplied:  supplied,
		Engine:    e,
		row:       row,
		locked:    engineOwnedFields(conceptMeta),
		hostnames: e.Hostnames(),
		organizationCapable: func(account, verb, resource string) bool {
			base, _, _ := strings.Cut(resource, "/")
			return e.OrganizationCapable(ctx, account, auth.VerbRead, auth.ResourceData) &&
				e.OrganizationCapable(ctx, account, auth.VerbRead, base) &&
				e.OrganizationCapable(ctx, account, verb, resource)
		},
	}
	if err := guard(context.WithValue(ctx, writeGuardRunKey{}, true), w); err != nil {
		return fmt.Errorf("%s: write refused by the concept's guard: %w", conceptMeta.Name, err)
	}
	return nil
}

// OrganizationCapable checks the writer of this call in the named account.
// A guard must derive the account from its authorized row. It can ask for
// an app or one of its actions. Data read, app read and the action must all
// be held in that account, with the writer's current grants and membership.
func (w *GuardedWrite) OrganizationCapable(account, verb, resource string) bool {
	if w == nil || w.organizationCapable == nil || strings.TrimSpace(account) == "" || !appResourceName.MatchString(resource) {
		return false
	}
	switch verb {
	case auth.VerbRead, auth.VerbCreate, auth.VerbUpdate, auth.VerbDelete, auth.VerbExecute:
		return w.organizationCapable(account, verb, resource)
	}
	return false
}

// ClaimHostname claims hostname in the instance's register (Hostnames.Claim)
// for the row this write stores, for a guard that keeps a hostname to one row
// across the instance: nil when the row holds it, a *HostnameTakenError when
// another row does. The claim is the one change a guard makes, and it is not
// a row: it stands even when the write fails after the guard, and the row's
// next write claims it again. A write that names no id cannot claim, because
// its row's id is not known until it is stored.
func (w *GuardedWrite) ClaimHostname(ctx context.Context, hostname string) error {
	if strings.TrimSpace(w.ID) == "" {
		return fmt.Errorf("%s: a row claims a hostname under its id, and this write names none", w.Concept)
	}
	return w.hostnames.Claim(ctx, hostname, rowIDOf(w.Concept, w.ID))
}

// rowIDOf is a row's full id ("v1:<domain>:<name>:<id>"), from its id as a
// write names it, bare or full.
func rowIDOf(concept, rowID string) string {
	rowID = strings.TrimSpace(rowID)
	if strings.HasPrefix(rowID, concept+":") {
		return rowID
	}
	return id.BuildNodeId(concept, rowID)
}

func guardWriter(ctx context.Context, actor string) Writer {
	w := Writer{ID: actor, System: auth.IsSystemActorId(actor)}
	if ac, ok := auth.AccessFromContext(ctx); ok && ac != nil {
		w.Role = string(ac.Role)
		if ac.Synthetic {
			w.System = true
		}
	}
	return w
}

// engineOwnedFields names the fields of a concept that the engine stamps or
// checks before a guard runs, which a guard's Set must not change after it.
func engineOwnedFields(conceptMeta *memorynodes.Concept) map[string]struct{} {
	locked := map[string]struct{}{}
	if decl := rowAuthzDeclFor(conceptMeta.Name); decl != nil && decl.Tier == langparser.RowAuthzOwned {
		if owner := strings.TrimSpace(decl.Owner); owner != "" && owner != langparser.RowAuthzSelfOwnedField {
			locked[owner] = struct{}{}
		}
	}
	if conceptMeta.BelongsTo.AccountScoped() {
		locked[accountField] = struct{}{}
		locked[accountListField] = struct{}{}
		if via := strings.TrimSpace(conceptMeta.BelongsTo.Via); via != "" {
			locked[via] = struct{}{}
		}
	}
	for _, rel := range conceptMeta.Relationships {
		if field := strings.TrimSpace(rel.Field); field != "" {
			locked[field] = struct{}{}
		}
	}
	return locked
}
