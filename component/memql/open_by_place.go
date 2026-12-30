package memql

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/MemQL/Engine/component/auth"
)

// open_by_place.go -- builtins that everybody with a place may call, where places decide.
//
// An app can have one builtin for several of its pages, each with a permission of its own. The
// one right that such a builtin states cannot say who may see which page, so its handler asks
// for the page's permission, and does so first. Nobody has a permission of an app that the
// instance does not have. For a page that takes none the handler asks auth.InstanceHas: nothing
// asks for the app before it.

var (
	openByPlaceMu sync.RWMutex
	openByPlace   = map[string]string{}
)

// RegisterOpenByPlace lets everybody with a place call a builtin that states a right to read,
// where places decide. construct is its whole name, "letters.pageSection", and why says what
// its handler asks for instead. Call it from an app's init. A node does not start with one
// that is not such a builtin (CheckOpenByPlace).
//
// It is about the call alone. The builtin goes on stating its right, which decides where places
// do not, and about everybody whom no place decides about. It lends no right to write.
func RegisterOpenByPlace(construct, why string) {
	if construct == "" || construct != strings.TrimSpace(construct) {
		panic(fmt.Sprintf("memql.RegisterOpenByPlace: %q must name a builtin, with no space around it", construct))
	}
	if strings.TrimSpace(why) == "" {
		panic(fmt.Sprintf("memql.RegisterOpenByPlace: %s: say what its handler asks for", construct))
	}
	openByPlaceMu.Lock()
	defer openByPlaceMu.Unlock()
	if _, twice := openByPlace[construct]; twice {
		panic(fmt.Sprintf("memql.RegisterOpenByPlace: %s is already registered", construct))
	}
	openByPlace[construct] = why
}

// UnregisterOpenByPlace removes a test's registration. Programs keep the registration for the
// life of the node.
func UnregisterOpenByPlace(construct string) {
	openByPlaceMu.Lock()
	defer openByPlaceMu.Unlock()
	delete(openByPlace, construct)
}

// OpenByPlace is every builtin that is registered, by its whole name, with why. It is a copy.
func OpenByPlace() map[string]string {
	openByPlaceMu.RLock()
	defer openByPlaceMu.RUnlock()
	return maps.Clone(openByPlace)
}

// isOpenByPlace reports whether the builtin of this whole name, which states this right, is
// open to whoever has a place.
func isOpenByPlace(construct string, states CapabilityRequirement) bool {
	if construct == "" || !readsAlone(states) {
		return false
	}
	openByPlaceMu.RLock()
	defer openByPlaceMu.RUnlock()
	_, open := openByPlace[construct]
	return open
}

func readsAlone(right CapabilityRequirement) bool {
	return right.complete() && strings.TrimSpace(right.Verb) == auth.VerbRead
}

// builtinKey is the whole name of a builtin, and "" for every other construct.
func builtinKey(fn *Function) string {
	if fn == nil || !fn.IsBuiltin() {
		return ""
	}
	return BuiltinConstructKey(fn)
}

// CheckOpenByPlace checks, once the engine has loaded its tree, that everything registered is
// a builtin that states a right to read. The error has every problem, sorted, one to a line. A
// node asks it as it starts.
func (e *MemQLEngine) CheckOpenByPlace() error {
	var problems []error
	for _, construct := range slices.Sorted(maps.Keys(OpenByPlace())) {
		var fn *Function
		if e.functions != nil {
			fn, _ = e.functions.Lookup(construct)
		}
		switch {
		case builtinKey(fn) != construct:
			problems = append(problems, errors.New(construct+" is open by place, and is no builtin"))
		case !readsAlone(fn.RequiresCapability):
			problems = append(problems, errors.New(construct+" is open by place, and asks for no right to read"))
		}
	}
	return errors.Join(problems...)
}
