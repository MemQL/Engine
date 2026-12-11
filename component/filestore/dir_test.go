package filestore

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// storeWith writes files into a new directory and opens a store on it.
func storeWith(t *testing.T, files map[string]string) (*Dir, string) {
	t.Helper()
	root := t.TempDir()
	for key, content := range files {
		path := filepath.Join(root, filepath.FromSlash(key))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	d, err := OpenDir(root)
	if err != nil {
		t.Fatal(err)
	}
	return d, root
}

func TestADirectoryStoreReadsTheFileAKeyNames(t *testing.T) {
	d, _ := storeWith(t, map[string]string{
		"board/v1/index.html":     "<html>v1",
		"board/v2/index.html":     "<html>v2",
		"board/v2/assets/app.css": "body{}",
	})
	for key, want := range map[string]string{
		"board/v1/index.html":     "<html>v1",
		"board/v2/index.html":     "<html>v2",
		"board/v2/assets/app.css": "body{}",
	} {
		got, err := d.ReadWithLimit(context.Background(), key, DefaultReadLimit)
		if err != nil || string(got) != want {
			t.Errorf("%s: got %q, %v; want %q", key, got, err, want)
		}
	}
}

// An empty file is a file: an empty page is a broken upload, a missing one is
// not there, and a reader must be able to tell them apart.
func TestAnEmptyFileIsNotAMissingOne(t *testing.T) {
	d, _ := storeWith(t, map[string]string{"board/v1/empty.txt": ""})
	got, err := d.ReadWithLimit(context.Background(), "board/v1/empty.txt", DefaultReadLimit)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("an empty file read as %v, %v; want no bytes and no error", got, err)
	}
	if _, err := d.ReadWithLimit(context.Background(), "board/v1/missing.txt", DefaultReadLimit); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a missing file answered %v, want ErrNotFound", err)
	}
}

func TestAKeyThatNamesNoFileIsNotFound(t *testing.T) {
	d, _ := storeWith(t, map[string]string{"board/v1/index.html": "<html>"})
	for _, key := range []string{"board/v1/missing.html", "elsewhere/index.html", "board/v1", "board"} {
		if _, err := d.ReadWithLimit(context.Background(), key, DefaultReadLimit); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s answered %v, want ErrNotFound", key, err)
		}
	}
}

// A store whose directory is gone has lost every file at once. That is an
// outage, and answering ErrNotFound for it would hide it behind what looks like
// one missing file.
func TestAMissingStoreIsNotAMissingFile(t *testing.T) {
	d, root := storeWith(t, map[string]string{"board/v1/index.html": "<html>"})
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	_, err := d.ReadWithLimit(context.Background(), "board/v1/index.html", DefaultReadLimit)
	if err == nil {
		t.Fatal("a store with no directory read a file")
	}
	if errors.Is(err, ErrNotFound) {
		t.Fatalf("a store with no directory answered ErrNotFound (%v), as if one file were missing", err)
	}
}

// A key is a path inside the store, as fs.ValidPath spells one. A key that
// would leave the store, or that two systems could read differently, is
// refused before anything is opened.
func TestAKeyNamesAFileInsideTheStore(t *testing.T) {
	parent := t.TempDir()
	if err := os.WriteFile(filepath.Join(parent, "outside.txt"), []byte("outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, "store")
	if err := os.MkdirAll(filepath.Join(root, "board"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(parent, "outside.txt"), filepath.Join(root, "board", "link.txt")); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"", ".", "/outside.txt", "../outside.txt", "board/../../outside.txt", "board/./x",
		"board//x", "board/", " board/x", "board/x ", `board\x`, "board/x\x00", "board/x\n", "board/x\r",
	} {
		if _, err := d.ReadWithLimit(context.Background(), key, DefaultReadLimit); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%q answered %v, want ErrInvalidKey", key, err)
		}
	}
	got, err := d.ReadWithLimit(context.Background(), "board/link.txt", DefaultReadLimit)
	if err == nil || bytes.Contains(got, []byte("outside")) {
		t.Fatalf("a link out of the store read %q, %v", got, err)
	}
	if !ValidKey("board/v1/index.html") || ValidKey("board/../x") {
		t.Fatal("ValidKey disagrees with the store")
	}
}

func TestReadLimitBoundaries(t *testing.T) {
	d, _ := storeWith(t, map[string]string{"f/below": "abc", "f/exact": "abcd", "f/over": "abcde"})
	for _, tc := range []struct {
		key       string
		wantError bool
	}{
		{"f/below", false},
		{"f/exact", false},
		{"f/over", true},
	} {
		got, err := d.ReadWithLimit(context.Background(), tc.key, 4)
		if tc.wantError {
			if err == nil || got != nil {
				t.Errorf("%s: an oversized file returned %d bytes, %v", tc.key, len(got), err)
			}
		} else if err != nil {
			t.Errorf("%s: %v", tc.key, err)
		}
	}
	for _, limit := range []int64{-1, 0, math.MaxInt64} {
		if _, err := d.ReadWithLimit(context.Background(), "f/below", limit); err == nil {
			t.Errorf("accepted the read limit %d", limit)
		}
	}
}

func TestACancelledReadReadsNothing(t *testing.T) {
	d, _ := storeWith(t, map[string]string{"board/v1/index.html": "<html>"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := d.ReadWithLimit(ctx, "board/v1/index.html", DefaultReadLimit); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatalf("a cancelled read answered %q, %v", got, err)
	}
}

func TestTheEnvironmentNamesTheStore(t *testing.T) {
	t.Setenv(EnvDir, "")
	if _, err := FromEnv(); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("no directory set answered %v, want ErrNotConfigured", err)
	}
	t.Setenv(EnvDir, "relative/files")
	if _, err := FromEnv(); err == nil || errors.Is(err, ErrNotConfigured) || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("a relative directory answered %v, want a refusal that asks for an absolute path", err)
	}
	_, root := storeWith(t, map[string]string{"board/v1/index.html": "<html>env"})
	t.Setenv(EnvDir, root)
	s, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.ReadWithLimit(context.Background(), "board/v1/index.html", DefaultReadLimit); err != nil || string(got) != "<html>env" {
		t.Fatalf("the store the environment names read %q, %v", got, err)
	}
}
