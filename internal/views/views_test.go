package views

import (
	"flag"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/AkihiroSuda/gh-securityx/internal/fixtures"
	"github.com/AkihiroSuda/gh-securityx/internal/ghsa"
)

var update = flag.Bool("update", false, "update golden files")

var testRepos = [][2]string{{"octo-org", "alpha"}, {"octo-org", "beta"}, {"solo", "gamma"}}

const perRepo = 12

// writeSyntheticMirror writes 36 synthetic advisories and returns the view
// items.
func writeSyntheticMirror(t *testing.T, root string) []Item {
	t.Helper()
	var items []Item
	for _, r := range testRepos {
		for i := 0; i < perRepo; i++ {
			raw := fixtures.MustJSON(fixtures.Advisory("github.com", r[0], r[1], i))
			a, err := ghsa.ParseAdvisory(raw)
			if err != nil {
				t.Fatal(err)
			}
			base := path.Join("github.com", r[0], r[1])
			dir := filepath.Join(root, filepath.FromSlash(base), "advisories", a.GHSAID)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "advisory.json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			items = append(items, Item{Base: base, Host: "github.com", Advisory: a, Dir: dir})
		}
	}
	if len(items) < 30 {
		t.Fatalf("need at least 30 advisories, have %d", len(items))
	}
	return items
}

// dumpTree lists every view entry under root, skipping advisories/.
func dumpTree(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() && (d.Name() == "advisories" || d.Name() == "_gone") {
			return filepath.SkipDir
		}
		if rel == "." {
			return nil
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if filepath.IsAbs(target) {
				t.Errorf("%s: absolute symlink target %s", rel, target)
			}
			st, err := os.Stat(p)
			if err != nil {
				t.Errorf("%s: dangling symlink: %v", rel, err)
			} else if !st.IsDir() {
				t.Errorf("%s: does not resolve to a directory", rel)
			} else if _, err := os.Stat(filepath.Join(p, "advisory.json")); err != nil {
				t.Errorf("%s: target has no advisory.json", rel)
			}
			lines = append(lines, rel+" -> "+filepath.ToSlash(target))
		case d.IsDir():
			lines = append(lines, rel+"/")
		default:
			lines = append(lines, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n"
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	golden := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run `go test ./internal/views -update`)", err)
	}
	// Tolerate a checkout that converted the golden file to CRLF.
	want = []byte(strings.ReplaceAll(string(want), "\r\n", "\n"))
	if got != string(want) {
		t.Fatalf("view tree differs from %s (run `go test ./internal/views -update` to accept):\n%s", golden, diff(string(want), got))
	}
}

func diff(a, b string) string {
	al := strings.Split(a, "\n")
	bl := strings.Split(b, "\n")
	as := map[string]bool{}
	bs := map[string]bool{}
	for _, l := range al {
		as[l] = true
	}
	for _, l := range bl {
		bs[l] = true
	}
	var out []string
	for _, l := range al {
		if !bs[l] {
			out = append(out, "- "+l)
		}
	}
	for _, l := range bl {
		if !as[l] {
			out = append(out, "+ "+l)
		}
	}
	if len(out) > 40 {
		out = append(out[:40], "...")
	}
	return strings.Join(out, "\n")
}

var testNow = time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)

func TestBuildSymlinkGolden(t *testing.T) {
	root := t.TempDir()
	items := writeSyntheticMirror(t, root)
	mode, err := Build(root, items, Options{Mode: ModeSymlink, Now: testNow})
	if err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if mode != ModeSymlink {
		t.Skipf("fell back to %s mode", mode)
	}
	got := dumpTree(t, root)
	checkGolden(t, "symlink.golden", got)

	// Spot-check the link depths documented in PLAN.md.
	for _, want := range []string{
		"github.com/octo-org/alpha/by-state/triage/" + items[0].Advisory.GHSAID + " -> ../../advisories/" + items[0].Advisory.GHSAID,
		"github.com/octo-org/alpha/by-year/2026/06/" + items[0].Advisory.GHSAID + " -> ../../../advisories/" + items[0].Advisory.GHSAID,
		"github.com/_all/by-state/triage/" + items[0].Advisory.GHSAID + " -> ../../../octo-org/alpha/advisories/" + items[0].Advisory.GHSAID,
	} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("missing %q", want)
		}
	}

	// A rebuild is idempotent.
	if _, err := Build(root, items, Options{Mode: ModeSymlink, Now: testNow}); err != nil {
		t.Fatal(err)
	}
	if again := dumpTree(t, root); again != got {
		t.Fatalf("rebuild changed the tree:\n%s", diff(got, again))
	}

	// Removing a repository's advisories removes its views.
	var rest []Item
	for _, it := range items {
		if !strings.HasPrefix(it.Base, "solo/") && it.Base != "github.com/solo/gamma" {
			rest = append(rest, it)
		}
	}
	if _, err := Build(root, rest, Options{Mode: ModeSymlink, Now: testNow}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "github.com", "solo", "gamma", "by-state")); err == nil {
		t.Fatal("stale views of solo/gamma were not removed")
	}
	if entries, _ := os.ReadDir(root); len(entries) != 1 {
		t.Fatalf("leftover temporary directories: %v", entries)
	}
}

func TestBuildIndexMode(t *testing.T) {
	root := t.TempDir()
	items := writeSyntheticMirror(t, root)
	if _, err := Build(root, items, Options{Mode: ModeIndex, Now: testNow}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, "github.com", "octo-org", "alpha", "by-state", "triage", "INDEX.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if lines[0] != "name\tpath\tstate\tseverity\tsummary" || len(lines) < 2 {
		t.Fatalf("unexpected INDEX.tsv:\n%s", b)
	}
	f := strings.Split(lines[1], "\t")
	if f[1] != "../../advisories/"+f[0] {
		t.Fatalf("unexpected path %q", f[1])
	}
	checkGolden(t, "index.golden", dumpTree(t, root))
}

func TestBuildCopyMode(t *testing.T) {
	root := t.TempDir()
	items := writeSyntheticMirror(t, root)
	if _, err := Build(root, items, Options{Mode: ModeCopy, Now: testNow}); err != nil {
		t.Fatal(err)
	}
	id := items[0].Advisory.GHSAID
	p := filepath.Join(root, "github.com", "octo-org", "alpha", "by-state", "triage", id, "advisory.json")
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("expected a copied file at %s: %v", p, err)
	}
}

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{
		"":                      "_none",
		"High":                  "high",
		"Dave.Example":          "dave.example",
		"a b/c":                 "a-b-c",
		"..":                    "_..",
		"remediation_developer": "remediation_developer",
	} {
		if got := Slug(in); got != want {
			t.Errorf("Slug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCVENameIsSafe(t *testing.T) {
	for in, want := range map[string]string{"..": "_..", ".": "_.", "../../x": "..-..-X", "": "_none", "cve-2026-1": "CVE-2026-1"} {
		if got := cveName(in); got != want {
			t.Errorf("cveName(%q) = %q, want %q", in, got, want)
		}
	}
}
