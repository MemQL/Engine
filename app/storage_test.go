package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/MemQL/Engine/component/filestore"
)

// instanceFiles points the instance's file store at a new directory holding
// these files.
func instanceFiles(t *testing.T, files map[string]string) {
	t.Helper()
	root := t.TempDir()
	for key, content := range files {
		path := filepath.Join(root, filepath.FromSlash(key))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	}
	t.Setenv(filestore.EnvDir, root)
}

func noticesWiring() *Wiring {
	return &Wiring{app: &App{Logger: discardLogger()}, name: "notices"}
}

func TestStorageReachesOnlyThePrefixesItsAppDeclared(t *testing.T) {
	instanceFiles(t, map[string]string{
		"notices/board/index.html": "<html>notices",
		"gallery/index.html":       "<html>gallery",
		"noticesx/index.html":      "<html>next door",
	})
	f, err := noticesWiring().Storage("notices/")
	require.NoError(t, err)

	got, err := f.Read(context.Background(), "notices/board/index.html")
	require.NoError(t, err)
	require.Equal(t, "<html>notices", string(got))

	for _, key := range []string{
		"gallery/index.html", "noticesx/index.html", "notices", "notices/",
		"notices/../gallery/index.html", "/notices/board/index.html", "", "notices/board//index.html",
	} {
		got, err := f.Read(context.Background(), key)
		require.ErrorIs(t, err, ErrFileOutOfScope, "%q", key)
		require.Nil(t, got, "%q", key)
	}
}

func TestAnAppNamesItsStorageNarrowly(t *testing.T) {
	w := noticesWiring()
	for _, prefixes := range [][]string{
		nil, {""}, {"/"}, {"notices"}, {"/notices/"}, {"../notices/"}, {"notices//"},
		{" notices/"}, {"notices/./"}, {`notices\`}, {"notices/", "gallery"},
	} {
		_, err := w.Storage(prefixes...)
		require.Error(t, err, "%q", prefixes)
	}
	f, err := w.Storage("notices/", "board/assets/")
	require.NoError(t, err)
	require.Equal(t, "notices", f.app)
	require.Equal(t, []string{"notices/", "board/assets/"}, f.prefixes)
}

// With no file store configured, a read in scope says so, and a read out of
// scope is refused before storage is looked for.
func TestStorageWithoutAStoreSaysSo(t *testing.T) {
	t.Setenv(filestore.EnvDir, "")
	f, err := noticesWiring().Storage("notices/")
	require.NoError(t, err)
	_, err = f.Read(context.Background(), "notices/board/index.html")
	require.ErrorIs(t, err, filestore.ErrNotConfigured)
	_, err = f.Read(context.Background(), "gallery/index.html")
	require.ErrorIs(t, err, ErrFileOutOfScope)
}

func TestAMissingFileInScopeIsNotFound(t *testing.T) {
	instanceFiles(t, map[string]string{"notices/big.txt": "abcde"})
	f, err := noticesWiring().Storage("notices/")
	require.NoError(t, err)

	_, err = f.Read(context.Background(), "notices/missing.txt")
	require.ErrorIs(t, err, filestore.ErrNotFound)

	got, err := f.ReadWithLimit(context.Background(), "notices/big.txt", 4)
	require.Error(t, err, "a file over the limit is refused")
	require.NotErrorIs(t, err, filestore.ErrNotFound)
	require.Nil(t, got)
	got, err = f.ReadWithLimit(context.Background(), "notices/big.txt", 5)
	require.NoError(t, err)
	require.Equal(t, "abcde", string(got))
}
