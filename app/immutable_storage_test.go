package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/MemQL/Engine/component/filestore"
	"github.com/stretchr/testify/require"
)

func TestScopedImmutableFilePublication(t *testing.T) {
	instanceFiles(t, nil)
	w := noticesWiring()
	writer, err := w.ImmutableStorage("notices/")
	require.NoError(t, err)
	reader, err := w.Storage("notices/")
	require.NoError(t, err)
	ctx := context.Background()
	key := "notices/board/version"
	const count = 8
	var wg sync.WaitGroup
	results := make([]error, count)
	values := make([][]byte, count)
	for i := range count {
		values[i] = bytes.Repeat([]byte{byte('a' + i)}, 4096)
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = writer.PutImmutable(ctx, key, values[i])
		}()
	}
	wg.Wait()
	got, err := reader.Read(ctx, key)
	require.NoError(t, err)
	winners := 0
	for i, err := range results {
		if err == nil {
			winners++
			require.Equal(t, values[i], got)
		} else {
			require.ErrorIs(t, err, filestore.ErrKeyConflict)
		}
	}
	require.Equal(t, 1, winners)
	require.NoError(t, writer.PutImmutable(ctx, key, got))
	require.ErrorIs(t, writer.PutImmutable(ctx, "gallery/file", got), ErrFileOutOfScope)
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, writer.PutImmutable(ctx, "notices/unused", nil), context.Canceled)
	_, err = reader.Read(context.Background(), "notices/unused")
	require.ErrorIs(t, err, filestore.ErrNotFound)
}

func TestImmutableFileRefusesLinkedDirectoriesAndFiles(t *testing.T) {
	instanceFiles(t, map[string]string{"gallery/private": "original"})
	root := os.Getenv(filestore.EnvDir)
	require.NoError(t, os.Mkdir(filepath.Join(root, "notices"), 0755))
	require.NoError(t, os.Symlink("../gallery", filepath.Join(root, "notices", "linked")))
	require.NoError(t, os.Symlink("../gallery/private", filepath.Join(root, "notices", "file")))
	writer, err := noticesWiring().ImmutableStorage("notices/")
	require.NoError(t, err)
	require.Error(t, writer.PutImmutable(context.Background(), "notices/linked/new", []byte("new")))
	require.Error(t, writer.PutImmutable(context.Background(), "notices/file", []byte("original")))
	_, err = os.Stat(filepath.Join(root, "gallery", "new"))
	require.True(t, errors.Is(err, os.ErrNotExist))
}
