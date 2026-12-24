package identity

import (
	"context"
	"database/sql"
	"testing"
)

func TestBootstrapGateFailsClosedWithoutDatabase(t *testing.T) {
	for _, store := range []*Store{nil, {}, {DirectDB: func() *sql.DB { return nil }}} {
		if release, err := store.AcquireBootstrapGate(context.Background()); err == nil || release != nil {
			t.Fatal("ownership proceeded without coordination")
		}
	}
}
