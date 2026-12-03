// Package mirror implements the on-disk mirror: its layout, atomic writes,
// permissions, meta.json and state.json, and the incremental sync.
package mirror

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/AkihiroSuda/gh-securityx/internal/ghsa"
)

// File and directory names in the mirror.
const (
	ConfigFile     = "config.yml"
	StateFile      = "state.json"
	AdvisoriesDir  = "advisories"
	GoneDir        = "_gone"
	AllDir         = "_all"
	AdvisoryJSON   = "advisory.json"
	AdvisoryMD     = "advisory.md"
	CommentsJSON   = "comments.json"
	CommentsMD     = "comments.md"
	MetaJSON       = "meta.json"
	viewsTmpDir    = ".views.tmp"
	viewsOldDir    = ".views.old"
	envDir         = "GH_SECURITYX_DIR"
	defaultDirName = "gh-securityx"
)

// DefaultRoot returns the mirror root: GH_SECURITYX_DIR, else
// $XDG_DATA_HOME/gh-securityx, else ~/.local/share/gh-securityx.
func DefaultRoot() (string, error) {
	if d := os.Getenv(envDir); d != "" {
		return filepath.Abs(d)
	}
	if d := os.Getenv("XDG_DATA_HOME"); d != "" && filepath.IsAbs(d) {
		return filepath.Join(d, defaultDirName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", defaultDirName), nil
}

// ResolveRoot returns flagValue if set, else DefaultRoot().
func ResolveRoot(flagValue string) (string, error) {
	if flagValue != "" {
		return filepath.Abs(flagValue)
	}
	return DefaultRoot()
}

// Mirror is an opened mirror root.
type Mirror struct {
	Root string
}

// OpenOptions controls Open.
type OpenOptions struct {
	// Create creates the root (mode 0700) when it doesn't exist.
	Create bool
	// Warn receives a warning when other users can access the root.
	Warn func(string)
}

// Open opens (and optionally creates) the mirror at root.
func Open(root string, opts OpenOptions) (*Mirror, error) {
	if err := ensureRoot(root, opts.Create, opts.Warn); err != nil {
		return nil, err
	}
	return &Mirror{Root: root}, nil
}

// RepoKey identifies a repository in the mirror.
type RepoKey struct {
	Host  string
	Owner string
	Repo  string
}

// NewRepoKey normalizes host, owner and repo to lowercase, because GitHub
// names are case-insensitive.
func NewRepoKey(host, owner, repo string) RepoKey {
	return RepoKey{Host: strings.ToLower(host), Owner: strings.ToLower(owner), Repo: strings.ToLower(repo)}
}

func (k RepoKey) String() string {
	if k.Host == "github.com" || k.Host == "" {
		return k.Owner + "/" + k.Repo
	}
	return k.Host + "/" + k.Owner + "/" + k.Repo
}

// FullName is OWNER/REPO.
func (k RepoKey) FullName() string { return k.Owner + "/" + k.Repo }

// RepoDir is <root>/<host>/<owner>/<repo>.
func (m *Mirror) RepoDir(k RepoKey) string {
	return filepath.Join(m.Root, k.Host, k.Owner, k.Repo)
}

// AdvisoryDir is the real directory of an advisory.
func (m *Mirror) AdvisoryDir(k RepoKey, id string) string {
	return filepath.Join(m.RepoDir(k), AdvisoriesDir, id)
}

// GoneAdvisoryDir is the directory of an advisory that disappeared upstream.
func (m *Mirror) GoneAdvisoryDir(k RepoKey, id string) string {
	return filepath.Join(m.RepoDir(k), GoneDir, id)
}

// Meta is meta.json.
type Meta struct {
	SyncedAt    time.Time `json:"synced_at"`
	ContentHash string    `json:"content_hash"`
	State       string    `json:"state"`
	UpdatedAt   time.Time `json:"updated_at"`
	// ETag is the ETag of the last comments request.
	ETag              string     `json:"etag,omitempty"`
	CommentsCheckedAt *time.Time `json:"comments_checked_at,omitempty"`
	// CommentsSince is the `since` value of the comments request that ETag
	// belongs to: the newest comment's updated_at.
	CommentsSince *time.Time `json:"comments_since,omitempty"`
	// CommentsCount is the API's comment count when comments were checked
	// (-1: unknown).
	CommentsCount int        `json:"comments_count"`
	GoneAt        *time.Time `json:"gone_at,omitempty"`
}

// ReadMeta reads meta.json of an advisory directory.
func ReadMeta(dir string) (*Meta, error) {
	b, err := os.ReadFile(filepath.Join(dir, MetaJSON))
	if err != nil {
		return nil, err
	}
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, MetaJSON), err)
	}
	return &m, nil
}

// WriteMeta writes meta.json of an advisory directory.
func WriteMeta(dir string, m *Meta) (bool, error) {
	b, err := ghsa.MarshalIndent(m)
	if err != nil {
		return false, err
	}
	return WriteFileAtomic(filepath.Join(dir, MetaJSON), b)
}

// ListState is the state of one listing request.
type ListState struct {
	ETag      string    `json:"etag,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

// State is state.json. It holds ETags and timestamps, never headers.
type State struct {
	Version  int                   `json:"version"`
	LastSync *time.Time            `json:"last_sync,omitempty"`
	Lists    map[string]*ListState `json:"lists"`
	Views    *ViewsState           `json:"views,omitempty"`
}

// ViewsState records the last view rebuild.
type ViewsState struct {
	// Mode is the mode used; RequestedMode the one asked for (they differ
	// after a fallback to index mode).
	Mode          string    `json:"mode"`
	RequestedMode string    `json:"requested_mode"`
	BuiltAt       time.Time `json:"built_at"`
	StaleDays     int       `json:"stale_days,omitempty"`
}

// ReadState reads state.json; a missing file gives an empty state.
func (m *Mirror) ReadState() (*State, error) {
	st := &State{Version: 1, Lists: map[string]*ListState{}}
	b, err := os.ReadFile(filepath.Join(m.Root, StateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	} else if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, fmt.Errorf("%s: %w", StateFile, err)
	}
	if st.Lists == nil {
		st.Lists = map[string]*ListState{}
	}
	return st, nil
}

// WriteState writes state.json.
func (m *Mirror) WriteState(st *State) error {
	b, err := ghsa.MarshalIndent(st)
	if err != nil {
		return err
	}
	_, err = WriteFileAtomic(filepath.Join(m.Root, StateFile), b)
	return err
}

// Config is config.yml.
type Config struct {
	Repos          []string `yaml:"repos"`
	Orgs           []string `yaml:"orgs"`
	States         []string `yaml:"states"`
	LinkMode       string   `yaml:"link_mode"`
	Concurrency    int      `yaml:"concurrency"`
	CommentsMaxAge string   `yaml:"comments_max_age"`
	StaleDays      int      `yaml:"stale_days"`
}

// ReadConfig reads config.yml; a missing file gives an empty config.
func ReadConfig(root string) (*Config, error) {
	var c Config
	b, err := os.ReadFile(filepath.Join(root, ConfigFile))
	if errors.Is(err, fs.ErrNotExist) {
		return &c, nil
	} else if err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(root, ConfigFile), err)
	}
	return &c, nil
}

// Entry is one advisory stored in the mirror.
type Entry struct {
	Key      RepoKey
	Dir      string
	Advisory *ghsa.Advisory
	Meta     *Meta
	Gone     bool
}

// LoadComments reads comments.json of the entry; missing means none.
func (e *Entry) LoadComments() ([]*ghsa.Comment, error) {
	return readComments(e.Dir)
}

func readComments(dir string) ([]*ghsa.Comment, error) {
	b, err := os.ReadFile(filepath.Join(dir, CommentsJSON))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	cs, err := ghsa.ParseComments(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, CommentsJSON), err)
	}
	return cs, nil
}

// Repos lists the repositories in the mirror.
func (m *Mirror) Repos() ([]RepoKey, error) {
	var res []RepoKey
	hosts, err := readDirNames(m.Root)
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		owners, err := readDirNames(filepath.Join(m.Root, h))
		if err != nil {
			return nil, err
		}
		for _, o := range owners {
			if o == AllDir {
				continue
			}
			repos, err := readDirNames(filepath.Join(m.Root, h, o))
			if err != nil {
				return nil, err
			}
			for _, r := range repos {
				k := RepoKey{Host: h, Owner: o, Repo: r}
				if st, err := os.Stat(filepath.Join(m.RepoDir(k), AdvisoriesDir)); err == nil && st.IsDir() {
					res = append(res, k)
				} else if st, err := os.Stat(filepath.Join(m.RepoDir(k), GoneDir)); err == nil && st.IsDir() {
					res = append(res, k)
				}
			}
		}
	}
	return res, nil
}

func readDirNames(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var res []string
	for _, e := range ents {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		res = append(res, e.Name())
	}
	sort.Strings(res)
	return res, nil
}

// LoadRepo reads every advisory of a repository. Gone advisories are
// included when includeGone is set.
func (m *Mirror) LoadRepo(k RepoKey, includeGone bool) ([]*Entry, error) {
	var res []*Entry
	sub := []string{AdvisoriesDir}
	if includeGone {
		sub = append(sub, GoneDir)
	}
	for _, s := range sub {
		ids, err := readDirNames(filepath.Join(m.RepoDir(k), s))
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			if !ghsa.IsID(id) {
				continue
			}
			dir := filepath.Join(m.RepoDir(k), s, id)
			e, err := loadEntry(k, dir)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					// Interrupted first write; the next sync completes it.
					continue
				}
				return nil, err
			}
			e.Gone = s == GoneDir
			res = append(res, e)
		}
	}
	return res, nil
}

func loadEntry(k RepoKey, dir string) (*Entry, error) {
	b, err := os.ReadFile(filepath.Join(dir, AdvisoryJSON))
	if err != nil {
		return nil, err
	}
	a, err := ghsa.ParseAdvisory(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, AdvisoryJSON), err)
	}
	meta, err := ReadMeta(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if meta == nil {
		meta = &Meta{CommentsCount: -1}
	}
	return &Entry{Key: k, Dir: dir, Advisory: a, Meta: meta}, nil
}

// LoadAll reads every advisory of every repository accepted by filter (nil:
// all).
func (m *Mirror) LoadAll(filter func(RepoKey) bool, includeGone bool) ([]*Entry, error) {
	repos, err := m.Repos()
	if err != nil {
		return nil, err
	}
	var res []*Entry
	for _, k := range repos {
		if filter != nil && !filter(k) {
			continue
		}
		es, err := m.LoadRepo(k, includeGone)
		if err != nil {
			return nil, err
		}
		res = append(res, es...)
	}
	return res, nil
}

// Find looks an advisory up by ID, optionally restricted to a repository.
func (m *Mirror) Find(id string, filter func(RepoKey) bool) (*Entry, error) {
	es, err := m.LoadAll(filter, true)
	if err != nil {
		return nil, err
	}
	var found *Entry
	for _, e := range es {
		if e.Advisory.GHSAID != id {
			continue
		}
		if found == nil || (found.Gone && !e.Gone) {
			found = e
		}
	}
	if found == nil {
		return nil, fmt.Errorf("advisory %s not found in the mirror at %s", id, m.Root)
	}
	return found, nil
}
