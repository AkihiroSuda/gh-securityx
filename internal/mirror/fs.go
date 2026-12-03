package mirror

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/AkihiroSuda/gh-securityx/internal/views"
)

const (
	dirMode  fs.FileMode = 0o700
	fileMode fs.FileMode = 0o600
)

// testHookAfterWrite, when set, runs after every file the mirror writes
// (fault-injection tests).
var testHookAfterWrite func(path string)

// WriteFileAtomic writes data to path through a temporary file and
// rename(2), creating parent directories with mode 0700. When path already
// holds exactly data, nothing is written and changed is false.
func WriteFileAtomic(path string, data []byte) (changed bool, err error) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return false, err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(fileMode); err != nil && runtime.GOOS != "windows" {
		_ = f.Close()
		return false, err
	}
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return false, err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return false, err
	}
	if err = f.Close(); err != nil {
		return false, err
	}
	if err = os.Rename(tmp, path); err != nil {
		return false, err
	}
	if testHookAfterWrite != nil {
		testHookAfterWrite(path)
	}
	return true, nil
}

var tempFileRE = regexp.MustCompile(`^\..+\.tmp-[0-9]+$`)

// removeTempFiles deletes temporary files that an interrupted
// WriteFileAtomic left behind. Generated views are skipped.
func (m *Mirror) removeTempFiles() error {
	return filepath.WalkDir(m.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if rel, err := filepath.Rel(m.Root, p); err == nil && isViewDir(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if tempFileRE.MatchString(d.Name()) {
			return os.Remove(p)
		}
		return nil
	})
}

// isViewDir reports whether rel (relative to the root) is a generated view
// directory: .views.tmp, .views.old, HOST/_all or HOST/OWNER/REPO/<facet>.
func isViewDir(rel string) bool {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	switch len(parts) {
	case 1:
		return parts[0] == viewsTmpDir || parts[0] == viewsOldDir
	case 2:
		return parts[1] == AllDir
	case 4:
		return slices.Contains(views.FacetDirs, parts[3])
	}
	return false
}

// ErrNoMirror is returned when the mirror root doesn't exist and may not be
// created.
var ErrNoMirror = errors.New("no mirror found")

// ensureRoot creates root with mode 0700. For an existing root that other
// users can access, it calls warn but carries on.
func ensureRoot(root string, create bool, warn func(string)) error {
	st, err := os.Stat(root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if !create {
			return fmt.Errorf("%w at %s; run `gh securityx sync` first", ErrNoMirror, root)
		}
		if err := os.MkdirAll(root, dirMode); err != nil {
			return err
		}
		return os.Chmod(root, dirMode)
	case err != nil:
		return err
	case !st.IsDir():
		return fmt.Errorf("%s is not a directory", root)
	}
	if runtime.GOOS != "windows" && warn != nil && st.Mode().Perm()&0o077 != 0 {
		warn(fmt.Sprintf("%s has mode %04o, so other users may be able to read unpublished advisories; consider `chmod 700 %s`", root, st.Mode().Perm(), root))
	}
	return nil
}
