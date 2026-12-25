package badge

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	memqlengine "github.com/MemQL/Engine/component/memql"
)

// answers is an engine that answers every write with one error.
type answers struct{ err error }

func (a answers) Execute(context.Context, string) (*memqlengine.ExecuteResult, error) {
	return nil, a.err
}

// A use that met another write of its badge is left out: that one is newer, or ended the badge.
// Every other failure is told.
func TestAUseThatMetAnotherWriteIsLeftOut(t *testing.T) {
	failure := errors.New("the store is away")
	for answer, want := range map[error]error{
		fmt.Errorf("write: %w", memqlengine.ErrRowVersionChanged): nil,
		failure: failure,
	} {
		store := &Store{Engine: answers{answer}}
		if err := store.TouchLastUsed(context.Background(), &Row{ID: "b1"}, time.Now()); !errors.Is(err, want) {
			t.Errorf("%v is answered with %v, want %v", answer, err, want)
		}
	}
}
