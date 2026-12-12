package filestore

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

// ErrKeyConflict means another value was already published at the key.
var ErrKeyConflict = errors.New("filestore: the key already holds different content")

// PutImmutable installs a complete value once. Independent nodes can safely
// retry the same value or race to publish different values on a shared volume.
func (d *Dir) PutImmutable(ctx context.Context, key string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ValidKey(key) {
		return ErrInvalidKey
	}
	dir, err := d.openParent(key)
	if err != nil {
		return err
	}
	defer dir.Close()
	name := path.Base(key)
	tmp := ".pending-" + rand.Text()
	f, err := dir.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0640)
	if err != nil {
		return err
	}
	defer dir.Remove(tmp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := dir.Link(tmp, name); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := comparePublished(dir, name, data); err != nil {
			return err
		}
	}
	parent, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

// Open one directory at a time. A link into a sibling prefix is inside the
// instance volume but outside the authority of the application writer.
func (d *Dir) openParent(key string) (*os.Root, error) {
	dir, err := os.OpenRoot(d.dir)
	if err != nil {
		return nil, err
	}
	parent := path.Dir(key)
	if parent == "." {
		return dir, nil
	}
	for part := range strings.SplitSeq(parent, "/") {
		next, err := openChildDir(dir, part)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

func openChildDir(parent *os.Root, name string) (*os.Root, error) {
	if err := parent.Mkdir(name, 0750); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	info, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("filestore: %s is not a directory", name)
	}
	child, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	got, err := child.Stat(".")
	if err != nil || !os.SameFile(info, got) {
		child.Close()
		return nil, fmt.Errorf("filestore: directory changed while opening %s", name)
	}
	return child, nil
}

func comparePublished(dir *os.Root, name string, data []byte) error {
	info, err := dir.Lstat(name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != int64(len(data)) {
		return ErrKeyConflict
	}
	f, err := dir.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	got, err := f.Stat()
	if err != nil || !os.SameFile(info, got) {
		return ErrKeyConflict
	}
	buf := make([]byte, 32*1024)
	for len(data) > 0 {
		n := min(len(data), len(buf))
		if _, err := io.ReadFull(f, buf[:n]); err != nil {
			return err
		}
		if !bytes.Equal(buf[:n], data[:n]) {
			return ErrKeyConflict
		}
		data = data[n:]
	}
	return nil
}
