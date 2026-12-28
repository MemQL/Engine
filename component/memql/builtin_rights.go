package memql

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// CheckBuiltinRights compares the builtins among these functions that ask for no right with a
// list by hand of why each needs none, by its whole name, "notes.noteRead". A builtin tells
// neither whom it is about nor what it writes, so one without @requiresCapability or
// @requiresRank answers everybody who may read data until its own code says otherwise. The
// one that is open by place (RegisterOpenByPlace) counts as one without a right. The
// error has every problem, sorted, one to a line. Functions without a builtin among them are an
// error too: nothing was compared.
//
// It is for the tests of whoever declares builtins: a repository gives it the functions that
// are its own (Function.Origin has the file of each) and its own list.
func CheckBuiltinRights(functions map[string]*Function, withoutARight map[string]string) error {
	asks := map[string]bool{} // by builtin: whether it asks for a right
	for _, fn := range functions {
		if fn.IsBuiltin() {
			right := fn.RequiresCapability
			name := BuiltinConstructKey(fn)
			asks[name] = !isOpenByPlace(name, right) && (strings.TrimSpace(fn.RequiresRank) != "" || right.complete())
		}
	}
	if len(asks) == 0 {
		return errors.New("there is no builtin among these functions: nothing was compared")
	}
	var problems []string
	for name, right := range asks {
		if _, listed := withoutARight[name]; !right && !listed {
			problems = append(problems, fmt.Sprintf("%s asks for no right: put @requiresCapability above it, or say on the list why it needs none", name))
		}
	}
	for name, why := range withoutARight {
		switch right, there := asks[name]; {
		case !there:
			problems = append(problems, fmt.Sprintf("%s is no builtin: take its line off the list", name))
		case right:
			problems = append(problems, fmt.Sprintf("%s asks for a right now: take its line off the list", name))
		case strings.TrimSpace(why) == "":
			problems = append(problems, fmt.Sprintf("%s has a line that does not say why it needs no right", name))
		}
	}
	slices.Sort(problems)
	var all []error
	for _, problem := range problems {
		all = append(all, errors.New(problem))
	}
	return errors.Join(all...)
}
