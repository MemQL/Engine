package identity

import (
	"context"
	"testing"
	"time"
)

// What was begun goes on when its request is over, for whom it was begun, and not for
// ever.
func TestWhatWasBegunOutlivesItsRequest(t *testing.T) {
	type whoAsked struct{}
	request, over := context.WithCancel(context.WithValue(context.Background(), whoAsked{}, "a person"))
	ctx, cancel := ContextToItsEnd(request)
	defer cancel()
	over()
	if err := ctx.Err(); err != nil {
		t.Errorf("it ended with its request: %v", err)
	}
	if ctx.Value(whoAsked{}) != "a person" {
		t.Error("it no longer says who asked")
	}
	if deadline, limited := ctx.Deadline(); !limited || time.Until(deadline) > finishLimit {
		t.Errorf("it ends at %v (limited: %v), want within %v", deadline, limited, finishLimit)
	}
}
