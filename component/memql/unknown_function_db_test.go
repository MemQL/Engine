package memql

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/MemQL/Engine/component/auth"
)

// A CALL THAT NAMES NO FUNCTION CAN BE TOLD APART, whichever verb makes it, and
// in the words it always had.
func TestACallThatNamesNoFunctionIsTold(t *testing.T) {
	e := sessionAccountCast(t)
	ctx := signedIn(t, e, "primary-owner", auth.RoleOwner, "s1", nil)
	for _, call := range []string{"query nope()", "builtin nope()", "mutation nope()", "logic nope()", "nope()"} {
		_, err := e.Execute(ctx, call)
		assert.EqualError(t, err, `function "nope" not found`, call)
		assert.ErrorIs(t, err, ErrFunctionNotFound, call)
	}

	// One that exists and is called wrongly is another matter.
	_, err := e.Execute(ctx, "query accountById()")
	assert.ErrorContains(t, err, "accountId")
	assert.NotErrorIs(t, err, ErrFunctionNotFound)
}
