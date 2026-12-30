package memql

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"sync"
)

// goes_on.go -- what goes on in somebody's name after they are gone.
//
// Whoever is taken off the team loses all their access at once. What they made for the
// organization stays, and some of it still works through them: a website that is built from
// code which is read with their account elsewhere. Only the app that has it knows of it, so it
// says so here, and the Owner or a Manager is shown it before they confirm.

// GoesOn is one such thing, in words for the Owner and any Manager.
type GoesOn struct {
	App  string `json:"app"`
	Kind string `json:"kind"` // what it is, as "website"
	ID   string `json:"id"`
	Name string `json:"name"`
	Says string `json:"says"` // what goes on through this person, in a sentence
}

// ReadsWhatGoesOn answers, by the bare id of each of these people, what of an app goes on
// through them. The context is of whoever asks. They need not be somebody who is shown the rows,
// so the app reads them in the server's name, and names nothing that a Manager may not know.
// What it cannot read is an error, and never a shorter list. db is the database of the node that
// asks, for reading only: the function is registered once in a program, which can run several.
type ReadsWhatGoesOn func(ctx context.Context, db *sql.DB, people []string) (map[string][]GoesOn, error)

var (
	goesOnMu sync.RWMutex
	goesOn   = map[string]ReadsWhatGoesOn{}
)

// RegisterGoesOn says how to read what of an app goes on. Call it before the node starts.
func RegisterGoesOn(app string, reads ReadsWhatGoesOn) {
	goesOnMu.Lock()
	defer goesOnMu.Unlock()
	if _, twice := goesOn[app]; twice || app == "" || reads == nil {
		panic(fmt.Sprintf("memql.RegisterGoesOn: %q needs one way to read it, once", app))
	}
	goesOn[app] = reads
}

// UnregisterGoesOn removes a test's RegisterGoesOn.
func UnregisterGoesOn(app string) {
	goesOnMu.Lock()
	defer goesOnMu.Unlock()
	delete(goesOn, app)
}

// whatGoesOn asks every app about these people.
func (e *MemQLEngine) whatGoesOn(ctx context.Context, people []string) (map[string][]GoesOn, error) {
	goesOnMu.RLock()
	reads := make(map[string]ReadsWhatGoesOn, len(goesOn))
	for app, read := range goesOn {
		reads[app] = read
	}
	goesOnMu.RUnlock()
	all := map[string][]GoesOn{}
	if len(reads) == 0 {
		return all, nil
	}
	db := e.database()
	if db == nil {
		return nil, errNoDatabaseForCatalog
	}
	for app, read := range reads {
		theirs, err := read(ctx, db.DB, people)
		if err != nil {
			return nil, fmt.Errorf("what of %s goes on: %w", app, err)
		}
		for person, things := range theirs {
			for _, thing := range things {
				thing.App = app
				all[person] = append(all[person], thing)
			}
		}
	}
	for person := range all {
		slices.SortFunc(all[person], func(a, b GoesOn) int {
			return slices.Compare([]string{a.App, a.Kind, a.Name, a.ID}, []string{b.App, b.Kind, b.Name, b.ID})
		})
	}
	return all, nil
}
