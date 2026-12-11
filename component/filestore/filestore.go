// Package filestore is the instance's file store: the bytes a row names by key,
// such as the files of a published bundle. An app reads it through its wiring,
// under the key prefixes it declares (app.Wiring.Storage).
//
// The store is a directory the instance names (MEMQL_FILE_STORAGE_DIR), on a
// volume each node that reads it mounts. A key is a slash-separated path inside
// it, as fs.ValidPath spells one.
package filestore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// EnvDir names the directory of the instance's file store, an absolute path.
const EnvDir = "MEMQL_FILE_STORAGE_DIR"

// DefaultReadLimit is the most a read returns when its caller names no limit.
// A file over a read's limit is refused, never cut short.
const DefaultReadLimit int64 = 100 << 20

var (
	// ErrNotFound is a key with no file under it. A store that cannot be read
	// at all, such as one whose directory is gone, answers another error: that
	// is an outage, not one missing file.
	ErrNotFound = errors.New("filestore: no file under this key")
	// ErrInvalidKey is a key that is not a path inside the store.
	ErrInvalidKey = errors.New("filestore: a key is a slash-separated path inside the store")
	// ErrNotConfigured is an instance that names no file store.
	ErrNotConfigured = errors.New("filestore: the instance has no file store: " + EnvDir + " is not set")
)

// Store reads the instance's files.
type Store interface {
	// ReadWithLimit returns the whole file under key: ErrNotFound when there
	// is none, ErrInvalidKey for a key that is not a path inside the store,
	// and an error for a file over limit bytes.
	ReadWithLimit(ctx context.Context, key string, limit int64) ([]byte, error)
}

// FromEnv opens the store the environment names, or answers ErrNotConfigured.
func FromEnv() (Store, error) {
	dir := strings.TrimSpace(os.Getenv(EnvDir))
	if dir == "" {
		return nil, ErrNotConfigured
	}
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("filestore: %s is %q: the file store's directory is an absolute path", EnvDir, dir)
	}
	return OpenDir(dir)
}

// ValidKey reports whether key is a path inside a store: slash-separated, with
// no empty, "." or ".." element, no slash at either end, no space at either
// end, and no backslash or line break.
func ValidKey(key string) bool {
	return key != "." && fs.ValidPath(key) && key == strings.TrimSpace(key) && !strings.ContainsAny(key, "\\\x00\r\n")
}

// Dir is a file store in a local directory.
type Dir struct {
	dir string
}

// OpenDir opens the store in dir, which must exist. Each read opens the
// directory again, so a store whose directory is gone fails every read instead
// of serving what an open handle still sees.
func OpenDir(dir string) (*Dir, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("filestore: open the store: %w", err)
	}
	_ = root.Close()
	return &Dir{dir: dir}, nil
}

// ReadWithLimit returns the whole file under key. The file is opened inside
// the store's directory, so neither the key nor a link on the way can reach a
// file outside it.
func (d *Dir) ReadWithLimit(ctx context.Context, key string, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !ValidKey(key) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidKey, key)
	}
	if limit <= 0 || limit == math.MaxInt64 {
		return nil, fmt.Errorf("filestore: a read limit is positive and below %d", int64(math.MaxInt64))
	}
	root, err := os.OpenRoot(d.dir)
	if err != nil {
		return nil, fmt.Errorf("filestore: open the store: %w", err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(key)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, key)
		}
		return nil, fmt.Errorf("filestore: open %s: %w", key, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("filestore: %s: %w", key, err)
	}
	if !info.Mode().IsRegular() {
		// A key that names a directory names no file.
		return nil, fmt.Errorf("%w: %s", ErrNotFound, key)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("filestore: %s is %d bytes, over the read limit of %d", key, info.Size(), limit)
	}
	// One byte past the limit tells a file at the limit from one that grew
	// past it since it was measured.
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("filestore: read %s: %w", key, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("filestore: %s is over the read limit of %d", key, limit)
	}
	if int64(len(data)) != info.Size() {
		return nil, fmt.Errorf("filestore: %s changed while it was read", key)
	}
	return data, nil
}
