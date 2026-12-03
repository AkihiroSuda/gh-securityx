package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cli/go-gh/v2/pkg/repository"
	"github.com/spf13/cobra"

	"github.com/AkihiroSuda/gh-securityx/internal/ghsa"
	"github.com/AkihiroSuda/gh-securityx/internal/mirror"
)

// advisoryFields are the JSON fields of an advisory: the REST API's keys
// plus computed ones.
var advisoryFields = []string{
	"ghsa_id", "cve_id", "url", "html_url", "summary", "description", "severity",
	"author", "publisher", "identifiers", "state", "created_at", "updated_at",
	"published_at", "closed_at", "withdrawn_at", "submission", "vulnerabilities",
	"cvss", "cvss_severities", "cwes", "cwe_ids", "credits", "credits_detailed",
	"collaborating_users", "collaborating_teams", "private_fork",
	// computed
	"repo", "comment_count", "local_path",
}

// advisoryObject turns an advisory into the JSON object that --json selects
// from.
func advisoryObject(a *ghsa.Advisory, repo, localPath string) map[string]any {
	obj := map[string]any{}
	_ = json.Unmarshal(a.Raw, &obj)
	delete(obj, "comments")
	obj["repo"] = repo
	if n := a.CommentCount(); n >= 0 {
		obj["comment_count"] = n
	} else {
		obj["comment_count"] = nil
	}
	if localPath != "" {
		obj["local_path"] = localPath
	} else {
		obj["local_path"] = nil
	}
	return obj
}

func commentObjects(cs []*ghsa.Comment) []any {
	res := make([]any, 0, len(cs))
	for _, c := range cs {
		var m map[string]any
		_ = json.Unmarshal(c.Raw, &m)
		res = append(res, m)
	}
	return res
}

// mirrorFlags holds --dir.
type mirrorFlags struct {
	dir string
}

func (m *mirrorFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&m.dir, "dir", "", "Mirror root (default: $GH_SECURITYX_DIR, $XDG_DATA_HOME/gh-securityx or ~/.local/share/gh-securityx)")
}

func (m *mirrorFlags) open(f *Factory, create bool) (*mirror.Mirror, error) {
	root, err := mirror.ResolveRoot(m.dir)
	if err != nil {
		return nil, err
	}
	return mirror.Open(root, mirror.OpenOptions{Create: create, Warn: func(s string) {
		fmt.Fprintf(f.IO.ErrOut, "%s %s\n", f.IO.Colors().WarningIcon(), s)
	}})
}

// localPath returns the mirror directory of an advisory when it exists,
// without opening or creating the mirror.
func (m *mirrorFlags) localPath(host, owner, repo, id string) string {
	root, err := mirror.ResolveRoot(m.dir)
	if err != nil {
		return ""
	}
	mm := &mirror.Mirror{Root: root}
	d := mm.AdvisoryDir(mirror.NewRepoKey(host, owner, repo), id)
	if st, err := os.Stat(d); err == nil && st.IsDir() {
		return d
	}
	return ""
}

// parseStates validates -s values (repeatable or comma-separated).
func parseStates(values []string) ([]string, error) {
	var res []string
	for _, v := range values {
		for _, s := range strings.Split(v, ",") {
			s = strings.ToLower(strings.TrimSpace(s))
			if s == "" {
				continue
			}
			if s != "all" && !slices.Contains(ghsa.AllStates, s) {
				return nil, fmt.Errorf("invalid state %q: valid states are %s, all", s, strings.Join(ghsa.AllStates, ", "))
			}
			if s == "all" {
				return nil, nil
			}
			if !slices.Contains(res, s) {
				res = append(res, s)
			}
		}
	}
	return res, nil
}

func parseSeverities(values []string) ([]string, error) {
	var res []string
	for _, v := range values {
		for _, s := range strings.Split(v, ",") {
			s = strings.ToLower(strings.TrimSpace(s))
			if s == "" {
				continue
			}
			if s != "none" && !slices.Contains(ghsa.Severities, s) {
				return nil, fmt.Errorf("invalid severity %q: valid severities are %s, none", s, strings.Join(ghsa.Severities, ", "))
			}
			res = append(res, s)
		}
	}
	return res, nil
}

// resolveRepo returns the -R repository, or the current one.
func resolveRepo(f *Factory, flag string) (repository.Repository, error) {
	if flag != "" {
		return repository.Parse(flag)
	}
	r, err := f.CurrentRepo()
	if err != nil {
		return r, fmt.Errorf("could not determine the repository; use -R OWNER/REPO: %w", err)
	}
	return r, nil
}

// parseOrg accepts ORG or HOST/ORG.
func parseOrg(f *Factory, s string) (host, org string, err error) {
	parts := strings.Split(strings.Trim(s, "/"), "/")
	switch len(parts) {
	case 1:
		host = os.Getenv("GH_HOST")
		if host == "" {
			host = f.DefaultHost()
		}
		return host, parts[0], nil
	case 2:
		return parts[0], parts[1], nil
	}
	return "", "", fmt.Errorf("invalid organization %q: expected [HOST/]ORG", s)
}

func repoDisplay(host, owner, repo string) string {
	if host == "" || host == "github.com" {
		return owner + "/" + repo
	}
	return host + "/" + owner + "/" + repo
}

// parseDays parses "30d", "720h" or "30" (days).
func parseDays(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if n, ok := strings.CutSuffix(s, "d"); ok {
		var d int
		if _, err := fmt.Sscan(n, &d); err != nil || d < 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(d) * 24 * time.Hour, nil
	}
	var d int
	if _, err := fmt.Sscan(s, &d); err == nil && fmt.Sprint(d) == s {
		return time.Duration(d) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// matchesSearch reports whether q occurs (case-insensitively) in the
// summary or description.
func matchesSearch(a *ghsa.Advisory, q string) bool {
	if q == "" {
		return true
	}
	q = strings.ToLower(q)
	return strings.Contains(strings.ToLower(a.Summary), q) || strings.Contains(strings.ToLower(a.DescriptionString()), q)
}

func matchesSeverity(a *ghsa.Advisory, sevs []string) bool {
	if len(sevs) == 0 {
		return true
	}
	s := a.SeverityString()
	if s == "" {
		s = "none"
	}
	return slices.Contains(sevs, s)
}

func matchesState(a *ghsa.Advisory, states []string) bool {
	return len(states) == 0 || slices.Contains(states, a.State)
}

var timeZero time.Time

// displayPath abbreviates the home directory as ~.
func displayPath(p string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	if rel, err := filepath.Rel(home, p); err == nil && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
		return filepath.Join("~", rel)
	}
	return p
}

// displayURL strips the scheme, as gh does in "Opening ... in your browser".
func displayURL(u string) string {
	u = strings.TrimPrefix(u, "https://")
	return strings.TrimPrefix(u, "http://")
}

func pluralize(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}
