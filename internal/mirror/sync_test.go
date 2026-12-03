package mirror

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/AkihiroSuda/gh-securityx/internal/api"
	"github.com/AkihiroSuda/gh-securityx/internal/fixtures"
	"github.com/AkihiroSuda/gh-securityx/internal/views"
)

type env struct {
	srv  *fixtures.Server
	root string
	m    *Mirror
	now  time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	srv := fixtures.NewServer()
	t.Cleanup(srv.Close)
	srv.PageSize = 7 // exercise pagination
	for i := 0; i < 16; i++ {
		srv.AddAdvisory("octo-org", "alpha", fixtures.Advisory("github.com", "octo-org", "alpha", i))
	}
	for i := 0; i < 5; i++ {
		srv.AddAdvisory("octo-org", "beta", fixtures.Advisory("github.com", "octo-org", "beta", i))
	}
	first := srv.Advisory(fixtures.Advisory("github.com", "octo-org", "alpha", 0)["ghsa_id"].(string))
	id := first["ghsa_id"].(string)
	for j := int64(1); j <= 9; j++ {
		srv.AddComment(id, fixtures.Comment("github.com", "octo-org", "alpha", id, j, "alice", fixtures.Base.Add(time.Duration(j)*time.Hour), "synthetic comment"))
	}
	root := filepath.Join(t.TempDir(), "mirror")
	m, err := Open(root, OpenOptions{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	return &env{srv: srv, root: root, m: m, now: fixtures.Base.Add(30 * 24 * time.Hour)}
}

func (e *env) opts(targets ...Target) SyncOptions {
	if len(targets) == 0 {
		targets = []Target{{Host: "github.com", Owner: "octo-org", Repo: "alpha"}, {Host: "github.com", Owner: "octo-org", Repo: "beta"}}
	}
	return SyncOptions{
		Targets: targets,
		Client: func(string) (*api.Client, error) {
			return api.New(api.Options{Host: "127.0.0.1", BaseURL: e.srv.URL, AuthToken: "t"})
		},
		Now:         func() time.Time { return e.now },
		Concurrency: 3,
		LinkMode:    linkModeForTest(),
	}
}

func linkModeForTest() string {
	if runtime.GOOS == "windows" {
		return views.ModeIndex
	}
	return views.ModeSymlink
}

func (e *env) sync(t *testing.T, o SyncOptions) *SyncResult {
	t.Helper()
	res, err := e.m.Sync(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func countChanges(res *SyncResult) map[string]int {
	m := map[string]int{}
	for _, c := range res.Changes {
		m[c.Change]++
	}
	return m
}

type fileInfo struct {
	content string
	mtime   time.Time
}

// snapshot captures every file and symlink under root, except state.json.
func snapshot(t *testing.T, root string, withMtime bool) map[string]fileInfo {
	t.Helper()
	res := map[string]fileInfo{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if rel == StateFile || d.IsDir() {
			return nil
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		fi := fileInfo{}
		if withMtime {
			fi.mtime = info.ModTime()
		}
		if d.Type()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			fi.content = "-> " + filepath.ToSlash(target)
		} else {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			fi.content = string(b)
		}
		res[rel] = fi
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func diffSnapshots(a, b map[string]fileInfo) []string {
	var out []string
	for k, v := range a {
		w, ok := b[k]
		switch {
		case !ok:
			out = append(out, "removed "+k)
		case v.content != w.content:
			out = append(out, "content "+k)
		case !v.mtime.Equal(w.mtime):
			out = append(out, "mtime "+k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, "added "+k)
		}
	}
	sort.Strings(out)
	return out
}

func TestSyncIncremental(t *testing.T) {
	e := newEnv(t)
	o := e.opts()

	// First run: everything is new.
	res := e.sync(t, o)
	if got := countChanges(res); got[ChangeNew] != 21 || got[ChangeUpdated] != 0 {
		t.Fatalf("first run: %v", got)
	}
	if !res.ViewsRebuilt {
		t.Fatal("views were not built")
	}
	entries, err := e.m.LoadAll(nil, false)
	if err != nil || len(entries) != 21 {
		t.Fatalf("entries=%d err=%v", len(entries), err)
	}
	for _, en := range entries {
		for _, f := range []string{AdvisoryJSON, AdvisoryMD, CommentsJSON, CommentsMD, MetaJSON} {
			st, err := os.Stat(filepath.Join(en.Dir, f))
			if err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
				t.Fatalf("%s: mode %o", f, st.Mode().Perm())
			}
		}
	}
	if st, err := os.Stat(e.root); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o700) {
		t.Fatalf("root mode: %v %v", st.Mode(), err)
	}
	id0 := fixtures.Advisory("github.com", "octo-org", "alpha", 0)["ghsa_id"].(string)
	cs, _ := os.ReadFile(filepath.Join(e.m.AdvisoryDir(NewRepoKey("github.com", "octo-org", "alpha"), id0), CommentsMD))
	if strings.Count(string(cs), "synthetic comment") != 9 {
		t.Fatalf("comments.md:\n%s", cs)
	}
	e.srv.Requests()

	// Second run, nothing changed upstream: only conditional requests,
	// nothing written.
	before := snapshot(t, e.root, true)
	e.now = e.now.Add(time.Minute)
	res = e.sync(t, o)
	if len(res.Changes) != 0 || res.ViewsRebuilt {
		t.Fatalf("second run: changes=%v views=%v", res.Changes, res.ViewsRebuilt)
	}
	reqs := e.srv.Requests()
	if len(reqs) != 2 {
		t.Fatalf("expected 2 requests, got %+v", reqs)
	}
	for _, r := range reqs {
		if !r.Conditional || r.Status != http.StatusNotModified || r.Method != http.MethodGet {
			t.Fatalf("unexpected request %+v", r)
		}
	}
	if d := diffSnapshots(before, snapshot(t, e.root, true)); len(d) != 0 {
		t.Fatalf("second run wrote files: %v", d)
	}

	// An upstream update and a new comment.
	a := e.srv.Advisory(id0)
	a["summary"] = "Synthetic issue 0, revised"
	a["updated_at"] = e.now.Format(time.RFC3339)
	e.srv.AddComment(id0, fixtures.Comment("github.com", "octo-org", "alpha", id0, 100, "bob", e.now, "new synthetic comment"))
	id1 := fixtures.Advisory("github.com", "octo-org", "alpha", 1)["ghsa_id"].(string)
	e.srv.AddComment(id1, fixtures.Comment("github.com", "octo-org", "alpha", id1, 200, "carol", e.now, "comment only"))
	res = e.sync(t, o)
	got := countChanges(res)
	if got[ChangeUpdated] != 1 || got[ChangeComments] != 1 || len(res.Changes) != 2 {
		t.Fatalf("third run: %+v", res.Changes)
	}
	md, _ := os.ReadFile(filepath.Join(e.m.AdvisoryDir(NewRepoKey("github.com", "octo-org", "alpha"), id0), AdvisoryMD))
	if !strings.Contains(string(md), "revised") {
		t.Fatal("advisory.md not updated")
	}
	cs, _ = os.ReadFile(filepath.Join(e.m.AdvisoryDir(NewRepoKey("github.com", "octo-org", "alpha"), id0), CommentsMD))
	if strings.Count(string(cs), "synthetic comment") != 10 {
		t.Fatalf("comments not merged:\n%s", cs)
	}
	// Incremental comment fetch uses `since`.
	var sawSince bool
	for _, r := range e.srv.Requests() {
		if strings.HasSuffix(r.Path, "/comments") && strings.Contains(r.Query, "since=") {
			sawSince = true
		}
	}
	if !sawSince {
		t.Fatal("comments were not fetched incrementally")
	}

	// Comment polling after --comments-max-age.
	e.now = e.now.Add(25 * time.Hour)
	e.sync(t, o)
	polled := 0
	for _, r := range e.srv.Requests() {
		if strings.HasSuffix(r.Path, "/comments") {
			polled++
		}
	}
	// Non-closed advisories: 16 in alpha and 5 in beta, minus closed and
	// withdrawn ones (i%5 == 3 or 4).
	if polled != 13 {
		t.Fatalf("expected 13 comment polls, got %d", polled)
	}

	// An advisory disappears: moved to _gone/.
	e.srv.RemoveAdvisory("octo-org", "alpha", id1)
	res = e.sync(t, o)
	if got := countChanges(res); got[ChangeGone] != 1 {
		t.Fatalf("gone run: %+v", res.Changes)
	}
	goneDir := e.m.GoneAdvisoryDir(NewRepoKey("github.com", "octo-org", "alpha"), id1)
	meta, err := ReadMeta(goneDir)
	if err != nil || meta.GoneAt == nil {
		t.Fatalf("gone meta: %+v %v", meta, err)
	}
	if _, err := os.Stat(e.m.AdvisoryDir(NewRepoKey("github.com", "octo-org", "alpha"), id1)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("gone advisory still in advisories/")
	}

	// It comes back.
	e.srv.AddAdvisory("octo-org", "alpha", fixtures.Advisory("github.com", "octo-org", "alpha", 1))
	res = e.sync(t, o)
	if got := countChanges(res); got[ChangeNew] != 1 {
		t.Fatalf("reappear run: %+v", res.Changes)
	}
	if _, err := os.Stat(goneDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("_gone entry not removed")
	}
	cs, _ = os.ReadFile(filepath.Join(e.m.AdvisoryDir(NewRepoKey("github.com", "octo-org", "alpha"), id1), CommentsMD))
	if !strings.Contains(string(cs), "comment only") {
		t.Fatal("comments lost after reappearing")
	}

	// --prune deletes.
	e.srv.RemoveAdvisory("octo-org", "alpha", id1)
	po := e.opts()
	po.Prune = true
	e.sync(t, po)
	if _, err := os.Stat(goneDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("pruned advisory in _gone/")
	}
	if _, err := os.Stat(e.m.AdvisoryDir(NewRepoKey("github.com", "octo-org", "alpha"), id1)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("pruned advisory still present")
	}
}

func TestSyncDryRunWritesNothing(t *testing.T) {
	e := newEnv(t)
	o := e.opts()
	o.DryRun = true
	res := e.sync(t, o)
	if len(res.Changes) != 21 {
		t.Fatalf("changes = %d", len(res.Changes))
	}
	ents, _ := os.ReadDir(e.root)
	if len(ents) != 0 {
		t.Fatalf("dry run wrote %v", ents)
	}
}

func TestSyncOrgAndStateFilter(t *testing.T) {
	e := newEnv(t)
	o := e.opts(Target{Host: "github.com", Owner: "octo-org"})
	o.States = []string{"triage", "draft"}
	res := e.sync(t, o)
	for _, c := range res.Changes {
		if c.State != "triage" && c.State != "draft" {
			t.Fatalf("unexpected state %s", c.State)
		}
	}
	// alpha: i%5 in {0,1} -> 7; beta: 2
	if len(res.Changes) != 9 {
		t.Fatalf("changes = %d", len(res.Changes))
	}
	for _, r := range e.srv.Requests() {
		if strings.HasSuffix(r.Path, "/security-advisories") && r.Path != "/orgs/octo-org/security-advisories" {
			t.Fatalf("unexpected request %+v", r)
		}
	}
}

func TestOpenWarnsAboutSharedDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	var warnings []string
	if _, err := Open(root, OpenOptions{Create: true, Warn: func(s string) { warnings = append(warnings, s) }}); err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "0755") {
		t.Fatalf("warnings = %v", warnings)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	warnings = nil
	if _, err := Open(root, OpenOptions{Warn: func(s string) { warnings = append(warnings, s) }}); err != nil || len(warnings) != 0 {
		t.Fatalf("err = %v, warnings = %v", err, warnings)
	}
	if _, err := Open(filepath.Join(root, "missing"), OpenOptions{}); !errors.Is(err, ErrNoMirror) {
		t.Fatalf("err = %v", err)
	}
}

func TestSyncRejectsPathTraversalFromHTMLURL(t *testing.T) {
	e := newEnv(t)
	a := fixtures.Advisory("github.com", "octo-org", "alpha", 99)
	a["html_url"] = "https://github.com/../../security/advisories/" + a["ghsa_id"].(string)
	e.srv.AddAdvisory("octo-org", "evil", a)
	_, err := e.m.Sync(context.Background(), e.opts(Target{Host: "github.com", Owner: "octo-org"}))
	if err == nil {
		t.Fatal("expected an error")
	}
	parent := filepath.Dir(e.root)
	ents, _ := os.ReadDir(parent)
	for _, en := range ents {
		if en.Name() != filepath.Base(e.root) {
			t.Fatalf("sync wrote outside the mirror: %s", filepath.Join(parent, en.Name()))
		}
	}
	for _, bad := range []Target{{Host: "github.com", Owner: "..", Repo: "x"}, {Host: "..", Owner: "o", Repo: "r"}, {Host: "github.com", Owner: "o", Repo: ".."}} {
		if _, err := e.m.Sync(context.Background(), e.opts(bad)); err == nil {
			t.Fatalf("target %+v accepted", bad)
		}
	}
}

func TestSyncWritesAgentsFile(t *testing.T) {
	e := newEnv(t)
	e.sync(t, e.opts())
	p := filepath.Join(e.root, AgentsFile)
	b, err := os.ReadFile(p)
	if err != nil || string(b) != agentsMD || !strings.HasPrefix(agentsMD, generatedMarker) {
		t.Fatalf("AGENTS.md: %v\n%s", err, b)
	}
	if st, _ := os.Stat(p); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}

	// A generated file is restored.
	if err := os.WriteFile(p, []byte(generatedMarker+" -->\nstale"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.sync(t, e.opts())
	if b, _ := os.ReadFile(p); string(b) != agentsMD {
		t.Fatal("generated AGENTS.md not restored")
	}

	// An edited one (marker removed) is kept.
	custom := "# My own instructions\n"
	if err := os.WriteFile(p, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	e.sync(t, e.opts())
	if b, _ := os.ReadFile(p); string(b) != custom {
		t.Fatal("edited AGENTS.md overwritten")
	}

	// A dry run writes nothing.
	d := newEnv(t)
	o := d.opts()
	o.DryRun = true
	d.sync(t, o)
	if _, err := os.Stat(filepath.Join(d.root, AgentsFile)); err == nil {
		t.Fatal("dry run wrote AGENTS.md")
	}
}
