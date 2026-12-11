package memql

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// A runner missing one of its parts would start, tick, and either panic five
// seconds later or sit there doing nothing while the flag stayed off for good.
func TestAccountOwnershipRunnerRefusesToBeBuiltWithoutItsParts(t *testing.T) {
	provider := func() *bun.DB { return nil }
	_, err := NewAccountOwnershipRunner(nil, provider, nil)
	require.Error(t, err)
	_, err = NewAccountOwnershipRunner(&MemQLEngine{}, nil, nil)
	require.Error(t, err)
}
