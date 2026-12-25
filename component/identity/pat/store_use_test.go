package pat

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	memqlengine "github.com/MemQL/Engine/component/memql"
)

// useFakeEngine answers the write of a use with an error of its own.
type useFakeEngine struct {
	patFakeEngine
	answer error
}

func (f *useFakeEngine) Execute(ctx context.Context, q string) (*memqlengine.ExecuteResult, error) {
	if strings.Contains(q, "bumpPATLastUsedAt(") {
		return nil, f.answer
	}
	return f.patFakeEngine.Execute(ctx, "patIdentityByKeyHash(") // the one token there is
}

// A use that met another write of its token is left out: that one is newer, or ended the token.
// Every other failure is told.
func TestAUseThatMetAnotherWriteIsLeftOut(t *testing.T) {
	failure := errors.New("the store is away")
	for answer, want := range map[error]error{
		fmt.Errorf("write: %w", memqlengine.ErrRowVersionChanged): nil,
		failure: failure,
	} {
		store := &Store{Engine: &useFakeEngine{patFakeEngine: patFakeEngine{active: true}, answer: answer}}
		if err := store.BumpLastUsed(context.Background(), "pat-1"); !errors.Is(err, want) {
			t.Errorf("%v is answered with %v, want %v", answer, err, want)
		}
	}
}
