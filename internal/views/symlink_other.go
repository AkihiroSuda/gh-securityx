//go:build !windows

package views

import "os"

// symlinkDir creates a symlink to the directory target.
func symlinkDir(target, link string) error {
	return os.Symlink(target, link)
}
