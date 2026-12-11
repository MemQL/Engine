package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/MemQL/Engine/component/filestore"
)

// ErrFileOutOfScope is what Storage returns for a key outside the prefixes its
// app declared.
var ErrFileOutOfScope = errors.New("the key is not under a prefix its app declared")

// Storage opens the instance's file store (component/filestore) under the key
// prefixes the app declares, such as "notices/". A prefix is a path inside the
// store that ends in a slash, and a key is read only when it is a path inside
// the store under one of them, so a key a handler takes from a row or a request
// reaches no other app's files.
//
// The store answers for its files: filestore.ErrNotFound for a key with no
// file, and filestore.ErrNotConfigured on an instance that names no store.
func (w *Wiring) Storage(prefixes ...string) (*Storage, error) {
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("app %s: Storage names the prefixes it reads", w.name)
	}
	for _, prefix := range prefixes {
		if !strings.HasSuffix(prefix, "/") || !filestore.ValidKey(strings.TrimSuffix(prefix, "/")) {
			return nil, fmt.Errorf("app %s: %q is not a prefix of keys: a prefix is a path inside the store that ends in a slash", w.name, prefix)
		}
	}
	return &Storage{app: w.name, prefixes: append([]string(nil), prefixes...), store: w.app.files.open}, nil
}

// Storage reads the instance's files under the prefixes its app declared, and
// no others. Open one with Wiring.Storage.
type Storage struct {
	app      string
	prefixes []string
	store    func() (filestore.Store, error)
}

// Read returns the whole file under key, up to filestore.DefaultReadLimit.
func (f *Storage) Read(ctx context.Context, key string) ([]byte, error) {
	return f.ReadWithLimit(ctx, key, filestore.DefaultReadLimit)
}

// ReadWithLimit returns the whole file under key, refusing a file over limit
// bytes. A key outside the declared prefixes is refused before the store is
// looked for.
func (f *Storage) ReadWithLimit(ctx context.Context, key string, limit int64) ([]byte, error) {
	if !f.inScope(key) {
		return nil, fmt.Errorf("app %s: file %q: %w", f.app, key, ErrFileOutOfScope)
	}
	store, err := f.store()
	if err != nil {
		return nil, fmt.Errorf("app %s: %w", f.app, err)
	}
	data, err := store.ReadWithLimit(ctx, key, limit)
	if err != nil {
		return nil, fmt.Errorf("app %s: %w", f.app, err)
	}
	return data, nil
}

func (f *Storage) inScope(key string) bool {
	if !filestore.ValidKey(key) {
		return false
	}
	for _, prefix := range f.prefixes {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// fileStore is a node's handle on the instance's file store. It opens the store
// the environment names at the first read and keeps it; a failure is not kept,
// so a store whose volume comes up late is opened by a later read.
type fileStore struct {
	mu    sync.Mutex
	store filestore.Store
}

func (s *fileStore) open() (filestore.Store, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		store, err := filestore.FromEnv()
		if err != nil {
			return nil, err
		}
		s.store = store
	}
	return s.store, nil
}
