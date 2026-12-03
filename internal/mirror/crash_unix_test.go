//go:build !windows

package mirror

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/AkihiroSuda/gh-securityx/internal/api"
	"github.com/AkihiroSuda/gh-securityx/internal/views"
)

const (
	crashEnvRoot  = "GH_SECURITYX_TEST_CRASH_ROOT"
	crashEnvURL   = "GH_SECURITYX_TEST_CRASH_URL"
	crashEnvAfter = "GH_SECURITYX_TEST_CRASH_AFTER"
	crashEnvNow   = "GH_SECURITYX_TEST_CRASH_NOW"
)

func TestMain(m *testing.M) {
	if root := os.Getenv(crashEnvRoot); root != "" {
		os.Exit(crashChild(root))
	}
	os.Exit(m.Run())
}

// crashChild runs a sync that SIGKILLs itself after N file writes.
func crashChild(root string) int {
	after, _ := strconv.Atoi(os.Getenv(crashEnvAfter))
	now, _ := time.Parse(time.RFC3339, os.Getenv(crashEnvNow))
	var writes atomic.Int64
	testHookAfterWrite = func(string) {
		if writes.Add(1) == int64(after) {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {}
		}
	}
	m, err := Open(root, OpenOptions{Create: true})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if _, err := m.Sync(context.Background(), crashOpts(os.Getenv(crashEnvURL), now)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func crashOpts(url string, now time.Time) SyncOptions {
	return SyncOptions{
		Targets: []Target{{Host: "github.com", Owner: "octo-org", Repo: "alpha"}, {Host: "github.com", Owner: "octo-org", Repo: "beta"}},
		Client: func(string) (*api.Client, error) {
			return api.New(api.Options{Host: "127.0.0.1", BaseURL: url, AuthToken: "t"})
		},
		Now:         func() time.Time { return now },
		Concurrency: 4,
		LinkMode:    views.ModeSymlink,
	}
}

// TestSyncSurvivesSIGKILL kills a sync at various points and checks that
// running it again ends in the same state as an uninterrupted sync.
func TestSyncSurvivesSIGKILL(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns processes")
	}
	e := newEnv(t)

	// Reference: an uninterrupted sync.
	refRoot := filepath.Join(t.TempDir(), "ref")
	ref, err := Open(refRoot, OpenOptions{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ref.Sync(context.Background(), crashOpts(e.srv.URL, e.now)); err != nil {
		t.Fatal(err)
	}
	want := snapshot(t, refRoot, false)
	wantState, _ := os.ReadFile(filepath.Join(refRoot, StateFile))

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, after := range []int{1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 101, 104, 105, 106, 107, 1000} {
		t.Run(strconv.Itoa(after), func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "m")
			cmd := exec.Command(exe, "-test.run=^$")
			cmd.Env = append(os.Environ(),
				crashEnvRoot+"="+root,
				crashEnvURL+"="+e.srv.URL,
				crashEnvAfter+"="+strconv.Itoa(after),
				crashEnvNow+"="+e.now.Format(time.RFC3339),
			)
			out, err := cmd.CombinedOutput()
			killed := false
			if err != nil {
				var ee *exec.ExitError
				ok := errors.As(err, &ee)
				var ws syscall.WaitStatus
				wok := false
				if ok {
					ws, wok = ee.Sys().(syscall.WaitStatus)
				}
				if !ok || !wok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
					t.Fatalf("child failed: %v\n%s", err, out)
				}
				killed = true
			}
			m, err := Open(root, OpenOptions{Create: true})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.Sync(context.Background(), crashOpts(e.srv.URL, e.now)); err != nil {
				t.Fatal(err)
			}
			if d := diffSnapshots(want, snapshot(t, root, false)); len(d) != 0 {
				t.Fatalf("killed=%v: state differs from an uninterrupted sync: %v", killed, d)
			}
			gotState, _ := os.ReadFile(filepath.Join(root, StateFile))
			if string(gotState) != string(wantState) {
				t.Fatalf("state.json differs:\n%s\nwant:\n%s", gotState, wantState)
			}
			for _, d := range []string{viewsTmpDir, viewsOldDir} {
				if _, err := os.Stat(filepath.Join(root, d)); err == nil {
					t.Fatalf("%s left behind", d)
				}
			}
		})
	}
}
