package memql

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/auth"
)

// OwnError keeps what a call itself says of its end, and leaves out what a
// call of its handler's own ended with. The handler was told both.
func TestOwnErrorLeavesOutAHandlersCalls(t *testing.T) {
	refusal := fmt.Errorf("%w: a title is a text", ErrInvalidArgument)
	kind := NewStructuredError(ErrorCodeInvalidFieldType, "a title is a text")
	other := errors.New("the list was left open")
	of := func(err error) error { return &callError{err} }
	for name, c := range map[string]struct {
		err error
		own error // an error it still matches, or nil when it says nothing itself
	}{
		"a refusal":                       {refusal, ErrInvalidArgument},
		"one in other words":              {fmt.Errorf("the note: %w", refusal), ErrInvalidArgument},
		"one beside another":              {errors.Join(other, refusal), ErrInvalidArgument},
		"a call's":                        {of(refusal), nil},
		"a call's, in other words":        {fmt.Errorf("the note: %w", of(refusal)), nil},
		"a call's call's":                 {of(fmt.Errorf("the note: %w", of(refusal))), nil},
		"a call's, beside another":        {errors.Join(other, of(refusal)), other},
		"a refusal beside a call's":       {fmt.Errorf("%w: %w", ErrCapabilityNotHeld, of(refusal)), ErrCapabilityNotHeld},
		"one in the words of a call's":    {fmt.Errorf("%w: %v", ErrCapabilityNotHeld, of(refusal)), ErrCapabilityNotHeld},
		"one beside a call's, much later": {fmt.Errorf("the note: %w", errors.Join(of(refusal), fmt.Errorf("the note: %w", ErrCapabilityNotHeld))), ErrCapabilityNotHeld},
	} {
		t.Run(name, func(t *testing.T) {
			own := OwnError(c.err)
			require.Equal(t, c.own == nil, own == nil, "%v", own)
			require.ErrorIs(t, own, c.own)
			if !errors.Is(c.own, ErrInvalidArgument) {
				require.NotErrorIs(t, own, ErrInvalidArgument)
				require.Contains(t, c.err.Error(), "a title is a text")
			}
		})
	}

	require.NoError(t, OwnError(nil))
	require.Same(t, kind, OwnError(kind), "an error with nothing to leave out is returned as it is")
	var found *StructuredError
	require.ErrorAs(t, OwnError(errors.Join(of(refusal), fmt.Errorf("the note: %w", kind))), &found)
	require.Same(t, kind, found)
	require.False(t, errors.As(OwnError(of(kind)), &found))
}

// What a handler's calls end with is marked while the handler works for an
// assistant, in whosever name it makes them, and for nobody else.
func TestAHandlersCallsAreMarkedForAnAssistant(t *testing.T) {
	person := auth.ContextWithAccess(context.Background(), &auth.AccessContext{UserId: "v1:identity:user:u1", Role: auth.RoleWriter})
	assistant := auth.ContextWithAssistantSession(person, auth.AssistantCaller{UserID: "v1:identity:user:u1", SessionID: "s1", Label: "helper", Account: "a1"})
	refusal := fmt.Errorf("%w: a title is a text", ErrInvalidArgument)

	require.Equal(t, person, contextOfHandler(person))
	require.Same(t, refusal, endOfCall(contextOfHandler(person), refusal))
	require.Same(t, refusal, endOfCall(assistant, refusal), "the assistant's own call")

	handlers := contextOfHandler(assistant)
	instance, err := ContextAsInstance(handlers, "system:app:notices")
	require.NoError(t, err)
	for _, ctx := range []context.Context{handlers, instance} {
		require.NoError(t, endOfCall(ctx, nil))
		ended := endOfCall(ctx, refusal)
		require.ErrorIs(t, ended, ErrInvalidArgument, "the handler is told")
		require.EqualError(t, ended, refusal.Error())
		require.NoError(t, OwnError(ended))
	}
}
