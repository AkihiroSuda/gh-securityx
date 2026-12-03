package views

import (
	"os"

	"golang.org/x/sys/windows"
)

// symlinkDir creates a directory symlink. os.Symlink cannot be used here:
// on Windows it decides between a file and a directory symlink by resolving
// target against link's directory, and the views are assembled in a temporary
// directory where the relative target does not resolve yet. A file symlink
// that points at a directory cannot be traversed ("Access is denied").
func symlinkDir(target, link string) error {
	t, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return &os.LinkError{Op: "symlink", Old: target, New: link, Err: err}
	}
	l, err := windows.UTF16PtrFromString(link)
	if err != nil {
		return &os.LinkError{Op: "symlink", Old: target, New: link, Err: err}
	}
	// SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE (0x2) lets Developer Mode
	// users create symlinks without elevation, as os.Symlink does.
	const allowUnprivilegedCreate = 0x2
	flags := uint32(windows.SYMBOLIC_LINK_FLAG_DIRECTORY | allowUnprivilegedCreate)
	if err := windows.CreateSymbolicLink(l, t, flags); err != nil {
		return &os.LinkError{Op: "symlink", Old: target, New: link, Err: err}
	}
	return nil
}
