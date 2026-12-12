package app

import (
	"context"
	"fmt"
)

// StorageWriter publishes complete, immutable files under the declared prefixes.
type StorageWriter struct {
	scope *Storage
}

// ImmutableStorage opens the write side separately from the handle used by
// public readers. Both use the same instance volume and prefix rules.
func (w *Wiring) ImmutableStorage(prefixes ...string) (*StorageWriter, error) {
	scope, err := w.Storage(prefixes...)
	if err != nil {
		return nil, err
	}
	return &StorageWriter{scope: scope}, nil
}

func (w *StorageWriter) PutImmutable(ctx context.Context, key string, data []byte) error {
	if !w.scope.inScope(key) {
		return fmt.Errorf("app %s: file %q: %w", w.scope.app, key, ErrFileOutOfScope)
	}
	store, err := w.scope.store()
	if err != nil {
		return err
	}
	writer, ok := store.(interface {
		PutImmutable(context.Context, string, []byte) error
	})
	if !ok {
		return fmt.Errorf("app %s: file store does not implement immutable writes", w.scope.app)
	}
	return writer.PutImmutable(ctx, key, data)
}
