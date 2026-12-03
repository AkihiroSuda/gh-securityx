package cmd

import (
	"context"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cli/go-gh/v2/pkg/repository"

	"github.com/AkihiroSuda/gh-securityx/internal/api"
	"github.com/AkihiroSuda/gh-securityx/internal/fixtures"
	"github.com/AkihiroSuda/gh-securityx/internal/output"
)

var durationRE = regexp.MustCompile(`\([0-9.]+(ms|s|m)\)`)

var update = flag.Bool("update", false, "update golden files")

type testEnv struct {
	srv     *fixtures.Server
	root    string
	browsed []string
	ids     []string
}

var testNow = fixtures.Base.Add(30 * 24 * time.Hour)

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	for _, k := range []string{"GH_MDWIDTH", "GLAMOUR_STYLE", "GH_DEBUG", "GH_REPO", "GH_HOST", "NO_COLOR", "CLICOLOR_FORCE", "GH_FORCE_TTY"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	srv := fixtures.NewServer()
	t.Cleanup(srv.Close)
	e := &testEnv{srv: srv, root: filepath.Join(t.TempDir(), "mirror")}
	t.Setenv("GH_SECURITYX_DIR", e.root)
	for i := 0; i < 8; i++ {
		a := fixtures.Advisory("github.com", "octo", "demo", i)
		srv.AddAdvisory("octo", "demo", a)
		e.ids = append(e.ids, a["ghsa_id"].(string))
	}
	for j := int64(1); j <= 2; j++ {
		srv.AddComment(e.ids[0], fixtures.Comment("github.com", "octo", "demo", e.ids[0], j, "bob", fixtures.Base.Add(time.Duration(j)*time.Hour), "Synthetic **comment** number "+string(rune('0'+j))+"."))
	}
	return e
}

func (e *testEnv) factory(tty bool) (*Factory, *strings.Builder, *strings.Builder) {
	ios, out, errOut := output.Test(tty)
	ios.Now = func() time.Time { return testNow }
	ios.Width = 100
	f := &Factory{
		IO: ios,
		Client: func(string) (*api.Client, error) {
			return api.New(api.Options{Host: "127.0.0.1", BaseURL: e.srv.URL, AuthToken: "t"})
		},
		CurrentRepo: func() (repository.Repository, error) {
			return repository.Repository{Host: "github.com", Owner: "octo", Name: "demo"}, nil
		},
		DefaultHost: func() string { return "github.com" },
		Browse: func(u string) error {
			e.browsed = append(e.browsed, u)
			return nil
		},
		Login: func(string) string { return "alice" },
	}
	so := &strings.Builder{}
	se := &strings.Builder{}
	f.IO.Out = teeWriter{out, so}
	f.IO.ErrOut = teeWriter{errOut, se}
	return f, so, se
}

type teeWriter struct {
	a interface{ Write([]byte) (int, error) }
	b *strings.Builder
}

func (w teeWriter) Write(p []byte) (int, error) {
	_, _ = w.a.Write(p)
	return w.b.Write(p)
}

func (e *testEnv) run(t *testing.T, tty bool, args ...string) (string, string, int) {
	t.Helper()
	f, out, errOut := e.factory(tty)
	code := Run(context.Background(), f, args)
	norm := func(s string) string {
		s = strings.ReplaceAll(s, e.srv.URL, "<API>")
		s = durationRE.ReplaceAllString(s, "(<DURATION>)")
		s = strings.ReplaceAll(s, e.root, "<ROOT>")
		return strings.ReplaceAll(s, filepath.ToSlash(e.root), "<ROOT>")
	}
	return norm(out.String()), norm(errOut.String()), code
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run `go test ./cmd -update`)", err)
	}
	if string(want) != got {
		t.Fatalf("output differs from %s (run `go test ./cmd -update` to accept)\n--- got:\n%s\n--- want:\n%s", p, got, want)
	}
}

func TestGolden(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("golden outputs use POSIX paths")
	}
	e := newTestEnv(t)
	cases := []struct {
		name string
		tty  bool
		args []string
		code int
	}{
		{"help-root", true, []string{"--help"}, 0},
		{"help-sync", true, []string{"sync", "--help"}, 0},
		{"help-list", true, []string{"list", "--help"}, 0},
		{"help-view", true, []string{"view", "--help"}, 0},
		{"help-status", true, []string{"status", "--help"}, 0},

		{"list-tty", true, []string{"list"}, 0},
		{"list-notty", false, []string{"list"}, 0},
		{"list-limit-state", true, []string{"list", "-L", "2", "-s", "triage,draft"}, 0},
		{"list-severity-search", false, []string{"list", "--severity", "critical,none", "-S", "ISSUE 5"}, 0},
		{"list-json", false, []string{"list", "-L", "2", "--json", "ghsa_id,state,severity,comment_count,repo"}, 0},
		{"list-jq", false, []string{"list", "--json", "ghsa_id,state", "--jq", `.[] | select(.state == "published") | .ghsa_id`}, 0},
		{"list-template", false, []string{"list", "--json", "ghsa_id,summary", "--template", `{{range .}}{{tablerow .ghsa_id .summary}}{{end}}`}, 0},
		{"list-json-no-fields", false, []string{"list", "--json"}, 1},
		{"list-bad-field", false, []string{"list", "--json", "nope"}, 1},
		{"list-jq-without-json", false, []string{"list", "--jq", "."}, 1},
		{"list-bad-state", false, []string{"list", "-s", "open"}, 1},
		{"list-empty", true, []string{"list", "-S", "no such text"}, 0},

		{"view-tty", true, []string{"view", e.ids[0]}, 0},
		{"view-tty-comments", true, []string{"view", e.ids[0], "-c"}, 0},
		{"view-notty", false, []string{"view", e.ids[0]}, 0},
		{"view-notty-comments", false, []string{"view", "https://github.com/octo/demo/security/advisories/" + e.ids[0], "--comments"}, 0},
		{"view-json", false, []string{"view", e.ids[0], "--json", "ghsa_id,comments,comment_count"}, 0},
		{"view-not-found", false, []string{"view", "GHSA-2222-3333-4444"}, 1},
		{"view-bad-arg", false, []string{"view", "123"}, 1},

		{"offline-before-sync", false, []string{"list", "--offline"}, 1},
		{"sync-dry-run", true, []string{"sync", "--dry-run"}, 0},
		{"sync-tty", true, []string{"sync"}, 0},
		{"sync-again-json", false, []string{"sync", "--json", "ghsa_id,change"}, 0},
		{"list-offline-tty", true, []string{"list", "--offline"}, 0},
		{"list-offline-json", false, []string{"list", "--offline", "-L", "1", "--json", "ghsa_id,local_path"}, 0},
		{"view-offline-notty-comments", false, []string{"view", e.ids[0], "--offline", "-c"}, 0},
		{"status-tty", true, []string{"status"}, 0},
		{"status-notty", false, []string{"status", "--stale", "60d"}, 0},
	}
	for _, c := range cases {
		out, errOut, code := e.run(t, c.tty, c.args...)
		if code != c.code {
			t.Errorf("%s: exit code %d, want %d\nstdout:\n%s\nstderr:\n%s", c.name, code, c.code, out, errOut)
			continue
		}
		golden(t, c.name, "$ gh securityx "+strings.Join(c.args, " ")+"\n"+out+"--- stderr\n"+errOut)
	}
}

func TestWeb(t *testing.T) {
	e := newTestEnv(t)
	if _, _, code := e.run(t, false, "list", "-w"); code != 0 {
		t.Fatal(code)
	}
	if _, _, code := e.run(t, false, "view", "-w", e.ids[1], "-R", "octo/other"); code != 0 {
		t.Fatal(code)
	}
	want := []string{
		"https://github.com/octo/demo/security/advisories",
		"https://github.com/octo/other/security/advisories/" + e.ids[1],
	}
	if strings.Join(e.browsed, "\n") != strings.Join(want, "\n") {
		t.Fatalf("browsed %v", e.browsed)
	}
	for _, r := range e.srv.Requests() {
		t.Errorf("--web made an API request: %+v", r)
	}
}

func TestOnlyGETRequests(t *testing.T) {
	e := newTestEnv(t)
	for _, args := range [][]string{{"sync"}, {"list"}, {"view", e.ids[0], "-c"}, {"sync", "--full"}} {
		if _, errOut, code := e.run(t, false, args...); code != 0 {
			t.Fatalf("%v: %d %s", args, code, errOut)
		}
	}
	reqs := e.srv.Requests()
	if len(reqs) == 0 {
		t.Fatal("no requests")
	}
	for _, r := range reqs {
		if r.Method != http.MethodGet {
			t.Fatalf("non-GET request %+v", r)
		}
	}
}

func TestAuthExitCode(t *testing.T) {
	e := newTestEnv(t)
	f, _, errOut := e.factory(false)
	f.Client = func(host string) (*api.Client, error) {
		return nil, &api.AuthError{Host: host}
	}
	if code := Run(context.Background(), f, []string{"list"}); code != ExitAuth {
		t.Fatalf("exit code %d", code)
	}
	if !strings.Contains(errOut.String(), "gh auth login") {
		t.Fatalf("stderr: %s", errOut.String())
	}
}

func TestCancelledExitCode(t *testing.T) {
	e := newTestEnv(t)
	f, _, _ := e.factory(false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(ctx, f, []string{"list"}); code != ExitCancelled {
		t.Fatalf("exit code %d", code)
	}
}
