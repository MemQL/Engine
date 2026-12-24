package memql

// handler_calls.go -- WHOSE REFUSAL A REFUSAL IS.
//
// A builtin's handler makes calls of its own, and one of those can be refused:
// it names no function, an argument is wrong, the person may not make it. The
// handler is at work by then and may have changed something. So whoever asked
// for the builtin was not refused, unless the handler says so itself. An error
// does not show the difference: the handler passes on what it got, as it came
// or in words of its own, and it matches the same errors either way. Only where
// a refusal arose tells the two apart.
//
// So while a handler works for an assistant, what each call of its own ends
// with is marked as that call's (callError). The handler is told the same as
// without the mark, in the same words and by errors.Is and errors.As. OwnError
// leaves out what is marked.
//
// Nothing is marked for anybody else, whose errors stay as they are.

import (
	"context"
	"errors"

	"github.com/MemQL/Engine/component/auth"
)

// handlerAtWork is on the context of a handler that works for an assistant, and
// so on that of every call the handler makes, in whosever name.
type handlerAtWork struct{}

// contextOfHandler is the context a builtin's handler runs under when the
// builtin runs under ctx.
func contextOfHandler(ctx context.Context) context.Context {
	if _, assistant := auth.AssistantSession(ctx); !assistant {
		return ctx
	}
	return context.WithValue(ctx, handlerAtWork{}, true)
}

// callError is what a call that such a handler made ended with.
type callError struct{ error }

func (e *callError) Unwrap() error { return e.error }

// endOfCall is what the call that ran under ctx ends with, for whoever made it.
func endOfCall(ctx context.Context, err error) error {
	if err == nil || ctx.Value(handlerAtWork{}) == nil {
		return err
	}
	return &callError{err}
}

// OwnError is err without what the calls of a builtin's handler ended with: what
// is left is what the call itself was refused for or failed with. It is nil when
// err says nothing else.
func OwnError(err error) error {
	parts, whole := ownParts(err)
	if whole {
		return err
	}
	return errors.Join(parts...)
}

// ownParts are the parts of err with nothing marked in them, each as large as it
// can be, and whether err as a whole is the only one.
func ownParts(err error) (parts []error, whole bool) {
	if _, marked := err.(*callError); marked {
		return nil, false
	}
	var under []error
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		under = []error{e.Unwrap()}
	case interface{ Unwrap() []error }:
		under = e.Unwrap()
	}
	whole = true
	for _, part := range under {
		its, all := ownParts(part)
		parts, whole = append(parts, its...), whole && all
	}
	if whole {
		return []error{err}, true
	}
	return parts, false
}
