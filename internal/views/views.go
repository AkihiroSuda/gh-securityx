// Package views builds the generated views of the mirror: directories of
// relative symlinks (or copies, or INDEX.tsv files) that group advisories by
// state, severity, CVE, person, year, missing fields and staleness.
package views

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/AkihiroSuda/gh-securityx/internal/ghsa"
)

// Link modes.
const (
	ModeSymlink = "symlink"
	ModeCopy    = "copy"
	ModeIndex   = "index"
)

// Modes lists the valid link modes.
var Modes = []string{ModeSymlink, ModeCopy, ModeIndex}

// FacetDirs are the facet directory names. Every one of them is generated and replaced
// wholesale on each rebuild.
var FacetDirs = []string{"by-state", "by-severity", "by-cve", "by-person", "by-year", "needs", "stale"}

// None is the folder for a missing facet value.
const None = "_none"

// AllDir is the cross-repository view directory under each host.
const AllDir = "_all"

const (
	tmpDir    = ".views.tmp"
	oldDir    = ".views.old"
	indexFile = "INDEX.tsv"
)

// DefaultStaleDays is the default age of a stale triage advisory.
const DefaultStaleDays = 30

// Link is one view entry: a link named Name in Dir (slash-separated,
// relative to the repository or _all directory).
type Link struct {
	Dir  string
	Name string
}

// Slug lowercases s and replaces every character outside [a-z0-9._-]
// with "-". An empty value becomes "_none".
func Slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	res := strings.Trim(b.String(), "-")
	switch res {
	case "":
		return None
	case ".", "..":
		return "_" + res
	}
	return res
}

// Facets returns the view links of an advisory.
func Facets(a *ghsa.Advisory, now time.Time, staleDays int) []Link {
	id := a.GHSAID
	var res []Link
	add := func(name string, dirs ...string) {
		res = append(res, Link{Dir: path.Join(dirs...), Name: name})
	}
	add(id, "by-state", Slug(a.State))
	add(id, "by-severity", Slug(a.SeverityString()))
	if cve := a.CVEString(); cve != "" {
		add(cveName(cve), "by-cve")
	}
	for _, p := range a.People() {
		add(id, "by-person", Slug(p.Login), Slug(p.Role))
	}
	if !a.CreatedAt.IsZero() {
		t := a.CreatedAt.UTC()
		add(id, "by-year", fmt.Sprintf("%04d", t.Year()), fmt.Sprintf("%02d", int(t.Month())))
	}
	for _, n := range Needs(a) {
		add(id, "needs", n)
	}
	if staleDays <= 0 {
		staleDays = DefaultStaleDays
	}
	if IsStale(a, now, staleDays) {
		add(id, "stale", fmt.Sprintf("triage-%dd", staleDays))
	}
	return res
}

// IsStale reports whether a is in triage for longer than days.
func IsStale(a *ghsa.Advisory, now time.Time, days int) bool {
	return a.State == ghsa.StateTriage && !a.CreatedAt.IsZero() &&
		now.Sub(a.CreatedAt) > time.Duration(days)*24*time.Hour
}

// Needs returns the needs/ folders of an advisory.
func Needs(a *ghsa.Advisory) []string {
	var res []string
	if (a.State == ghsa.StateDraft || a.State == ghsa.StatePublished) && a.CVEString() == "" {
		res = append(res, "cve")
	}
	if len(a.CWEIDs) == 0 {
		res = append(res, "cwe")
	}
	pkgMissing := len(a.Vulnerabilities) == 0
	patchMissing := false
	for _, v := range a.Vulnerabilities {
		if v.Package == nil || v.Package.Name == "" {
			pkgMissing = true
		}
		if v.PatchedVersions == nil || strings.TrimSpace(*v.PatchedVersions) == "" {
			patchMissing = true
		}
	}
	if pkgMissing {
		res = append(res, "package")
	}
	if patchMissing {
		res = append(res, "patch")
	}
	if a.SeverityString() == "" {
		res = append(res, "severity")
	}
	sort.Strings(res)
	return res
}

func cveName(cve string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(cve)) {
		switch {
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	switch s := b.String(); s {
	case "":
		return None
	case ".", "..":
		return "_" + s
	default:
		return s
	}
}

// Item is an advisory to place in the views.
type Item struct {
	// Base is the slash-separated path, relative to the mirror root, of the
	// repository directory: HOST/OWNER/REPO.
	Base     string
	Host     string
	Advisory *ghsa.Advisory
	// Dir is the absolute path of the advisory's real directory.
	Dir string
}

// Options controls Build.
type Options struct {
	Mode      string
	Now       time.Time
	StaleDays int
	// Warn receives warnings, such as a fallback to index mode.
	Warn func(string)
}

type plannedLink struct {
	name   string
	target string // absolute path of the advisory directory
	item   *Item
}

// Build regenerates every view under root. Views are assembled in
// <root>/.views.tmp and then moved into place with rename(2), one facet
// directory at a time. It returns the mode actually used.
func Build(root string, items []Item, opts Options) (string, error) {
	mode := opts.Mode
	if mode == "" {
		mode = ModeSymlink
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	tmp := filepath.Join(root, tmpDir)
	old := filepath.Join(root, oldDir)
	if err := cleanup(root); err != nil {
		return "", err
	}

	sorted := append([]Item(nil), items...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Base != sorted[j].Base {
			return sorted[i].Base < sorted[j].Base
		}
		return sorted[i].Advisory.GHSAID < sorted[j].Advisory.GHSAID
	})

	// leaf directory (slash path relative to root) -> links
	plan := map[string][]plannedLink{}
	taken := map[string]map[string]string{}
	register := func(base string, l Link, it *Item) {
		leaf := path.Join(base, l.Dir)
		if taken[leaf] == nil {
			taken[leaf] = map[string]string{}
		}
		name := l.Name
		if prev, ok := taken[leaf][name]; ok {
			if prev == it.Dir {
				return
			}
			name = name + "_" + it.Advisory.GHSAID
		}
		taken[leaf][name] = it.Dir
		plan[leaf] = append(plan[leaf], plannedLink{name: name, target: it.Dir, item: it})
	}
	for i := range sorted {
		it := &sorted[i]
		for _, l := range Facets(it.Advisory, opts.Now, opts.StaleDays) {
			register(it.Base, l, it)
			register(path.Join(it.Host, AllDir), l, it)
		}
	}

	leaves := make([]string, 0, len(plan))
	for leaf := range plan {
		leaves = append(leaves, leaf)
	}
	sort.Strings(leaves)

	materialize := func(mode string) error {
		if err := os.RemoveAll(tmp); err != nil {
			return err
		}
		for _, leaf := range leaves {
			if err := writeLeaf(root, tmp, leaf, plan[leaf], mode); err != nil {
				return err
			}
		}
		return nil
	}
	if err := materialize(mode); err != nil {
		if mode == ModeSymlink && runtime.GOOS == "windows" {
			if opts.Warn != nil {
				opts.Warn(fmt.Sprintf("creating symlinks failed (%v); falling back to --link-mode index. Enable Developer Mode to use symlinks.", err))
			}
			mode = ModeIndex
			if err := materialize(mode); err != nil {
				return "", err
			}
		} else {
			return "", err
		}
	}

	if err := swap(root, tmp, old); err != nil {
		return "", err
	}
	return mode, cleanup(root)
}

func cleanup(root string) error {
	for _, d := range []string{tmpDir, oldDir} {
		if err := os.RemoveAll(filepath.Join(root, d)); err != nil {
			return err
		}
	}
	return nil
}

func writeLeaf(root, tmp, leaf string, links []plannedLink, mode string) error {
	finalDir := filepath.Join(root, filepath.FromSlash(leaf))
	dir := filepath.Join(tmp, filepath.FromSlash(leaf))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	switch mode {
	case ModeSymlink:
		for _, l := range links {
			rel, err := filepath.Rel(finalDir, l.target)
			if err != nil {
				return err
			}
			if err := os.Symlink(rel, filepath.Join(dir, l.name)); err != nil {
				return err
			}
		}
	case ModeCopy:
		for _, l := range links {
			if err := copyDir(l.target, filepath.Join(dir, l.name)); err != nil {
				return err
			}
		}
	case ModeIndex:
		var b strings.Builder
		b.WriteString("name\tpath\tstate\tseverity\tsummary\n")
		for _, l := range links {
			rel, err := filepath.Rel(finalDir, l.target)
			if err != nil {
				return err
			}
			a := l.item.Advisory
			fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\n", l.name, filepath.ToSlash(rel), a.State, a.SeverityString(), tsvField(a.Summary))
		}
		if err := os.WriteFile(filepath.Join(dir, indexFile), []byte(b.String()), 0o600); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown link mode %q", mode)
	}
	return nil
}

func tsvField(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func copyDir(src, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	ents, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if err := copyFile(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// viewBases lists every directory (relative to root) that holds views now
// or will after the swap: HOST/_all and HOST/OWNER/REPO.
func viewBases(root, tmp string) ([]string, error) {
	set := map[string]bool{}
	for _, r := range []string{root, tmp} {
		hosts, err := dirNames(r)
		if err != nil {
			return nil, err
		}
		for _, h := range hosts {
			owners, err := dirNames(filepath.Join(r, h))
			if err != nil {
				return nil, err
			}
			for _, o := range owners {
				if o == AllDir {
					set[path.Join(h, o)] = true
					continue
				}
				repos, err := dirNames(filepath.Join(r, h, o))
				if err != nil {
					return nil, err
				}
				for _, rp := range repos {
					set[path.Join(h, o, rp)] = true
				}
			}
		}
	}
	res := make([]string, 0, len(set))
	for b := range set {
		res = append(res, b)
	}
	sort.Strings(res)
	return res, nil
}

func dirNames(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var res []string
	for _, e := range ents {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			res = append(res, e.Name())
		}
	}
	return res, nil
}

// swap moves each facet directory of each base out of the way and the newly
// built one into place.
func swap(root, tmp, old string) error {
	bases, err := viewBases(root, tmp)
	if err != nil {
		return err
	}
	for _, base := range bases {
		for _, facet := range FacetDirs {
			rel := filepath.Join(filepath.FromSlash(base), facet)
			final := filepath.Join(root, rel)
			next := filepath.Join(tmp, rel)
			if _, err := os.Lstat(final); err == nil {
				dst := filepath.Join(old, rel)
				if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
					return err
				}
				if err := os.Rename(final, dst); err != nil {
					return err
				}
			}
			if _, err := os.Lstat(next); err == nil {
				if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
					return err
				}
				if err := os.Rename(next, final); err != nil {
					return err
				}
			}
		}
		// Remove an _all directory that no longer has any views.
		if path.Base(base) == AllDir {
			_ = os.Remove(filepath.Join(root, filepath.FromSlash(base)))
		}
	}
	return nil
}
