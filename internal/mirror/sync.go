package mirror

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/AkihiroSuda/gh-securityx/internal/api"
	"github.com/AkihiroSuda/gh-securityx/internal/ghsa"
	"github.com/AkihiroSuda/gh-securityx/internal/views"
)

// Target is a repository, or an organization when Repo is empty.
type Target struct {
	Host  string
	Owner string
	Repo  string
}

// validate checks that the target's names are safe as path components.
func (t Target) validate() error {
	if !ghsa.ValidHost(t.Host) {
		return fmt.Errorf("invalid host %q", t.Host)
	}
	if !ghsa.ValidOwner(t.Owner) {
		return fmt.Errorf("invalid owner %q", t.Owner)
	}
	if !t.IsOrg() && !ghsa.ValidRepo(t.Repo) {
		return fmt.Errorf("invalid repository name %q", t.Repo)
	}
	return nil
}

// IsOrg reports whether the target is an organization.
func (t Target) IsOrg() bool { return t.Repo == "" }

func (t Target) String() string {
	name := t.Owner
	if !t.IsOrg() {
		name += "/" + t.Repo
	}
	if t.Host != "" && t.Host != "github.com" {
		return t.Host + "/" + name
	}
	return name
}

func (t Target) stateKey(apiState string) string {
	k := "repos/" + strings.ToLower(path.Join(t.Host, t.Owner, t.Repo))
	if t.IsOrg() {
		k = "orgs/" + strings.ToLower(path.Join(t.Host, t.Owner))
	}
	if apiState != "" {
		k += "?state=" + apiState
	}
	return k
}

// Change kinds.
const (
	ChangeNew      = "new"
	ChangeUpdated  = "updated"
	ChangeComments = "comments"
	ChangeGone     = "gone"
)

// Change is one entry of the change set.
type Change struct {
	GHSAID      string `json:"ghsa_id"`
	Repo        string `json:"repo"`
	Change      string `json:"change"`
	State       string `json:"state"`
	LocalPath   string `json:"local_path"`
	NewComments int    `json:"new_comments"`
}

// TargetResult summarizes the sync of one target.
type TargetResult struct {
	Target      Target
	New         int
	Updated     int
	NewComments int
	Gone        int
	NotModified bool
	Duration    time.Duration
}

// SyncResult is the outcome of Sync.
type SyncResult struct {
	Changes      []Change
	Targets      []TargetResult
	ViewsRebuilt bool
	ViewsMode    string
}

// SyncOptions controls Sync.
type SyncOptions struct {
	Targets []Target
	// States limits the sync to these states (empty: all).
	States         []string
	Full           bool
	CommentsMaxAge time.Duration
	Prune          bool
	NoViews        bool
	LinkMode       string
	Concurrency    int
	DryRun         bool
	StaleDays      int

	// Client returns the API client of a host.
	Client func(host string) (*api.Client, error)
	Now    func() time.Time
	// Progress receives progress messages (TTY only).
	Progress func(string)
	// Warn receives warnings.
	Warn func(string)
}

func (o *SyncOptions) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

func (o *SyncOptions) progress(format string, args ...any) {
	if o.Progress != nil {
		o.Progress(fmt.Sprintf(format, args...))
	}
}

// stateFilter returns the API state parameter and a client-side filter
// (nil: none). See docs/spikes.md (S5).
func stateFilter(states []string) (string, map[string]bool) {
	set := map[string]bool{}
	for _, s := range states {
		if s == "all" {
			return "", nil
		}
		set[s] = true
	}
	if len(set) == 0 || len(set) == len(ghsa.AllStates) {
		return "", nil
	}
	if len(set) == 1 {
		for s := range set {
			for _, f := range ghsa.APIFilterStates {
				if s == f {
					return s, set
				}
			}
		}
	}
	return "", set
}

type syncer struct {
	m     *Mirror
	opts  SyncOptions
	now   time.Time
	state *State

	mu      sync.Mutex
	changes []Change
}

// Sync mirrors the advisories of opts.Targets. Every step is idempotent: an
// interrupted sync is completed by running it again.
func (m *Mirror) Sync(ctx context.Context, opts SyncOptions) (*SyncResult, error) {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.CommentsMaxAge == 0 {
		opts.CommentsMaxAge = 24 * time.Hour
	}
	if opts.LinkMode == "" {
		opts.LinkMode = views.ModeSymlink
	}
	st, err := m.ReadState()
	if err != nil {
		return nil, err
	}
	s := &syncer{m: m, opts: opts, now: opts.now(), state: st}
	if !opts.DryRun {
		// Leftovers of an interrupted view rebuild.
		if err := os.RemoveAll(filepath.Join(m.Root, viewsTmpDir)); err != nil {
			return nil, err
		}
		if err := m.removeTempFiles(); err != nil {
			return nil, err
		}
		if err := m.WriteAgentsFile(); err != nil {
			return nil, err
		}
	}
	for _, t := range opts.Targets {
		if err := t.validate(); err != nil {
			return nil, err
		}
	}
	res := &SyncResult{}
	for _, t := range opts.Targets {
		tr, err := s.syncTarget(ctx, t)
		if err != nil {
			return nil, fmt.Errorf("syncing %s: %w", t, err)
		}
		res.Targets = append(res.Targets, *tr)
	}
	sort.SliceStable(s.changes, func(i, j int) bool {
		if s.changes[i].Repo != s.changes[j].Repo {
			return s.changes[i].Repo < s.changes[j].Repo
		}
		return s.changes[i].GHSAID < s.changes[j].GHSAID
	})
	res.Changes = s.changes
	if opts.DryRun {
		return res, nil
	}

	if !opts.NoViews && s.viewsNeedRebuild(len(res.Changes) > 0) {
		opts.progress("Rebuilding views")
		mode, err := m.RebuildViews(opts.LinkMode, s.now, opts.StaleDays, opts.Warn)
		if err != nil {
			return nil, fmt.Errorf("rebuilding views: %w", err)
		}
		res.ViewsRebuilt = true
		res.ViewsMode = mode
		st.Views = &ViewsState{Mode: mode, RequestedMode: opts.LinkMode, BuiltAt: s.now, StaleDays: opts.StaleDays}
	}
	now := s.now
	st.LastSync = &now
	if err := m.WriteState(st); err != nil {
		return nil, err
	}
	return res, nil
}

func (s *syncer) viewsNeedRebuild(changed bool) bool {
	v := s.state.Views
	switch {
	case changed, s.opts.Full, v == nil:
		return true
	case v.RequestedMode != s.opts.LinkMode, v.StaleDays != s.opts.StaleDays:
		return true
	case v.BuiltAt.UTC().Format(time.DateOnly) != s.now.Format(time.DateOnly):
		// Staleness depends on the date.
		return true
	}
	return false
}

// RebuildViews regenerates every view from the advisories in the mirror.
func (m *Mirror) RebuildViews(mode string, now time.Time, staleDays int, warn func(string)) (string, error) {
	entries, err := m.LoadAll(nil, false)
	if err != nil {
		return "", err
	}
	items := make([]views.Item, 0, len(entries))
	for _, e := range entries {
		items = append(items, views.Item{
			Base:     path.Join(e.Key.Host, e.Key.Owner, e.Key.Repo),
			Host:     e.Key.Host,
			Advisory: e.Advisory,
			Dir:      e.Dir,
		})
	}
	return views.Build(m.Root, items, views.Options{Mode: mode, Now: now, StaleDays: staleDays, Warn: warn})
}

func (s *syncer) record(c Change) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.changes = append(s.changes, c)
}

func (s *syncer) syncTarget(ctx context.Context, t Target) (*TargetResult, error) {
	start := time.Now()
	tr := &TargetResult{Target: t}
	client, err := s.opts.Client(t.Host)
	if err != nil {
		return nil, err
	}
	apiState, filter := stateFilter(s.opts.States)
	key := t.stateKey(apiState)
	etag := ""
	if ls := s.state.Lists[key]; ls != nil && !s.opts.Full {
		etag = ls.ETag
	}
	s.opts.progress("Listing advisories of %s", t)
	advs, newETag, notModified, err := client.ListAdvisories(ctx, api.ListQuery{Owner: t.Owner, Repo: t.Repo, State: apiState}, etag)
	if err != nil {
		return nil, err
	}
	tr.NotModified = notModified

	type work struct {
		key RepoKey
		adv *ghsa.Advisory
	}
	var todo []work
	listed := map[RepoKey]map[string]bool{}
	if notModified {
		// Nothing was updated; still poll the comments that are due.
		entries, err := s.targetEntries(t)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if filter == nil || filter[e.Advisory.State] {
				todo = append(todo, work{key: e.Key, adv: e.Advisory})
			}
		}
	} else {
		for _, a := range advs {
			if filter != nil && !filter[a.State] {
				continue
			}
			k, err := s.repoKeyOf(t, a)
			if err != nil {
				return nil, err
			}
			if listed[k] == nil {
				listed[k] = map[string]bool{}
			}
			listed[k][a.GHSAID] = true
			todo = append(todo, work{key: k, adv: a})
		}
	}

	var mu sync.Mutex
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(s.opts.Concurrency)
	for _, w := range todo {
		g.Go(func() error {
			c, err := s.syncAdvisory(gctx, client, w.key, w.adv)
			if err != nil {
				return fmt.Errorf("%s: %w", w.adv.GHSAID, err)
			}
			if c == nil {
				return nil
			}
			s.record(*c)
			mu.Lock()
			defer mu.Unlock()
			switch c.Change {
			case ChangeNew:
				tr.New++
			case ChangeUpdated:
				tr.Updated++
			}
			tr.NewComments += c.NewComments
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}

	// Gone detection needs a complete, fresh listing.
	if !notModified && filter == nil {
		n, err := s.detectGone(t, listed)
		if err != nil {
			return nil, err
		}
		tr.Gone = n
	}
	if !s.opts.DryRun {
		s.state.Lists[key] = &ListState{ETag: newETag, CheckedAt: s.now}
	}
	tr.Duration = time.Since(start)
	return tr, nil
}

// repoKeyOf returns the repository of an advisory.
func (s *syncer) repoKeyOf(t Target, a *ghsa.Advisory) (RepoKey, error) {
	if !t.IsOrg() {
		return NewRepoKey(t.Host, t.Owner, t.Repo), nil
	}
	_, owner, repo, err := ghsa.RepoFromHTMLURL(a.HTMLURL)
	if err != nil {
		return RepoKey{}, fmt.Errorf("%s: %w", a.GHSAID, err)
	}
	return NewRepoKey(t.Host, owner, repo), nil
}

// targetRepos lists the mirrored repositories that belong to a target.
func (s *syncer) targetRepos(t Target) ([]RepoKey, error) {
	if !t.IsOrg() {
		return []RepoKey{NewRepoKey(t.Host, t.Owner, t.Repo)}, nil
	}
	all, err := s.m.Repos()
	if err != nil {
		return nil, err
	}
	var res []RepoKey
	for _, k := range all {
		if k.Host == strings.ToLower(t.Host) && k.Owner == strings.ToLower(t.Owner) {
			res = append(res, k)
		}
	}
	return res, nil
}

func (s *syncer) targetEntries(t Target) ([]*Entry, error) {
	repos, err := s.targetRepos(t)
	if err != nil {
		return nil, err
	}
	var res []*Entry
	for _, k := range repos {
		es, err := s.m.LoadRepo(k, false)
		if err != nil {
			return nil, err
		}
		res = append(res, es...)
	}
	return res, nil
}

func isClosedState(state string) bool {
	return state == ghsa.StateClosed || state == ghsa.StateWithdrawn
}

// syncAdvisory brings one advisory directory up to date. Files are written
// in an order that makes an interruption harmless: meta.json, which holds
// the content hash, comes last.
func (s *syncer) syncAdvisory(ctx context.Context, client *api.Client, k RepoKey, a *ghsa.Advisory) (*Change, error) {
	dir := s.m.AdvisoryDir(k, a.GHSAID)
	goneDir := s.m.GoneAdvisoryDir(k, a.GHSAID)
	meta, err := ReadMeta(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	_, advErr := os.Stat(filepath.Join(dir, AdvisoryJSON))
	_, commentsErr := os.Stat(filepath.Join(dir, CommentsJSON))
	_, goneErr := os.Stat(goneDir)
	reappeared := goneErr == nil

	isNew := meta == nil && advErr != nil
	if reappeared && meta == nil && advErr != nil {
		// Back from _gone/: restore the old directory, then update it.
		if !s.opts.DryRun {
			if err := os.MkdirAll(filepath.Dir(dir), dirMode); err != nil {
				return nil, err
			}
			if err := os.Rename(goneDir, dir); err != nil {
				return nil, err
			}
			meta, err = ReadMeta(dir)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
			_, advErr = os.Stat(filepath.Join(dir, AdvisoryJSON))
			_, commentsErr = os.Stat(filepath.Join(dir, CommentsJSON))
		}
		isNew = true
	} else if reappeared && !s.opts.DryRun {
		if err := os.RemoveAll(goneDir); err != nil {
			return nil, err
		}
	}

	newMeta := Meta{CommentsCount: -1}
	if meta != nil {
		newMeta = *meta
	}
	hash := a.ContentHash()
	advChanged := s.opts.Full || meta == nil || advErr != nil || meta.ContentHash != hash || meta.GoneAt != nil

	if advChanged && !s.opts.DryRun {
		b, err := ghsa.MarshalIndent(a.Raw)
		if err != nil {
			return nil, err
		}
		if _, err := WriteFileAtomic(filepath.Join(dir, AdvisoryJSON), b); err != nil {
			return nil, err
		}
		if _, err := WriteFileAtomic(filepath.Join(dir, AdvisoryMD), []byte(a.Markdown())); err != nil {
			return nil, err
		}
	}

	// Comments.
	count := a.CommentCount()
	due := newMeta.CommentsCheckedAt == nil ||
		(!isClosedState(a.State) && s.now.Sub(*newMeta.CommentsCheckedAt) >= s.opts.CommentsMaxAge)
	needComments := advChanged || commentsErr != nil || due || (count >= 0 && count != newMeta.CommentsCount)
	newComments := 0
	commentsChanged := false
	if needComments {
		existing, err := readComments(dir)
		if err != nil {
			return nil, err
		}
		incremental := !s.opts.Full && commentsErr == nil && meta != nil
		var since time.Time
		etag := ""
		if incremental {
			if newMeta.CommentsSince != nil {
				since = *newMeta.CommentsSince
			}
			etag = newMeta.ETag
		}
		fetched, cETag, notModified, err := client.ListComments(ctx, k.Owner, k.Repo, a.GHSAID, since, etag)
		if err != nil {
			return nil, fmt.Errorf("fetching comments: %w", err)
		}
		merged := existing
		if !notModified {
			if incremental {
				merged = ghsa.MergeComments(existing, fetched)
			} else {
				merged = ghsa.MergeComments(nil, fetched)
			}
			old := map[int64]string{}
			for _, c := range existing {
				old[c.ID] = ghsa.CanonicalHash(c.Raw)
			}
			for _, c := range merged {
				h, ok := old[c.ID]
				if !ok {
					newComments++
					commentsChanged = true
				} else if h != ghsa.CanonicalHash(c.Raw) {
					commentsChanged = true
				}
			}
			if len(merged) != len(existing) {
				commentsChanged = true
			}
		}
		if !s.opts.DryRun {
			b, err := ghsa.MarshalComments(merged)
			if err != nil {
				return nil, err
			}
			if _, err := WriteFileAtomic(filepath.Join(dir, CommentsJSON), b); err != nil {
				return nil, err
			}
			if _, err := WriteFileAtomic(filepath.Join(dir, CommentsMD), []byte(ghsa.CommentsMarkdown(a.GHSAID, merged))); err != nil {
				return nil, err
			}
		}
		checked := s.now
		newMeta.CommentsCheckedAt = &checked
		newMeta.ETag = cETag
		newMeta.CommentsSince = latestUpdate(merged)
		newMeta.CommentsCount = count
	}

	if advChanged {
		newMeta.SyncedAt = s.now
		newMeta.ContentHash = hash
		newMeta.State = a.State
		newMeta.UpdatedAt = a.UpdatedAt.UTC()
		newMeta.GoneAt = nil
	}
	if !s.opts.DryRun && (advChanged || needComments) {
		if _, err := WriteMeta(dir, &newMeta); err != nil {
			return nil, err
		}
	}

	c := &Change{GHSAID: a.GHSAID, Repo: k.String(), State: a.State, LocalPath: dir, NewComments: newComments}
	switch {
	case isNew:
		c.Change = ChangeNew
	case advChanged && (meta == nil || meta.ContentHash != hash || meta.GoneAt != nil):
		c.Change = ChangeUpdated
	case commentsChanged:
		c.Change = ChangeComments
	default:
		return nil, nil
	}
	return c, nil
}

func latestUpdate(cs []*ghsa.Comment) *time.Time {
	var t time.Time
	for _, c := range cs {
		u := c.UpdatedAt
		if u.IsZero() {
			u = c.CreatedAt
		}
		if u.After(t) {
			t = u
		}
	}
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

// detectGone moves (or, with --prune, deletes) advisories of the target that
// the listing no longer contains.
func (s *syncer) detectGone(t Target, listed map[RepoKey]map[string]bool) (int, error) {
	repos, err := s.targetRepos(t)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, k := range repos {
		entries, err := s.m.LoadRepo(k, true)
		if err != nil {
			return 0, err
		}
		for _, e := range entries {
			id := e.Advisory.GHSAID
			if listed[k][id] {
				continue
			}
			if e.Gone {
				if s.opts.Prune && !s.opts.DryRun {
					if err := os.RemoveAll(e.Dir); err != nil {
						return 0, err
					}
				}
				continue
			}
			n++
			gone := s.m.GoneAdvisoryDir(k, id)
			s.record(Change{GHSAID: id, Repo: k.String(), Change: ChangeGone, State: e.Advisory.State, LocalPath: gone})
			if s.opts.DryRun {
				continue
			}
			if s.opts.Prune {
				if err := os.RemoveAll(e.Dir); err != nil {
					return 0, err
				}
				continue
			}
			meta := *e.Meta
			if meta.GoneAt == nil {
				now := s.now
				meta.GoneAt = &now
			}
			// meta.json first, so that an interrupted move is redone with
			// the same gone_at.
			if _, err := WriteMeta(e.Dir, &meta); err != nil {
				return 0, err
			}
			if err := os.RemoveAll(gone); err != nil {
				return 0, err
			}
			if err := os.MkdirAll(filepath.Dir(gone), dirMode); err != nil {
				return 0, err
			}
			if err := os.Rename(e.Dir, gone); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}
