package cmd

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cli/go-gh/v2/pkg/repository"
	"github.com/spf13/cobra"

	"github.com/AkihiroSuda/gh-securityx/internal/mirror"
	"github.com/AkihiroSuda/gh-securityx/internal/output"
	"github.com/AkihiroSuda/gh-securityx/internal/views"
)

var syncFields = []string{"ghsa_id", "repo", "change", "state", "local_path"}

type syncOptions struct {
	repos          []string
	orgs           []string
	states         []string
	full           bool
	commentsMaxAge time.Duration
	prune          bool
	noViews        bool
	linkMode       string
	concurrency    int
	dryRun         bool
	mirror         mirrorFlags
	exporter       *output.Exporter
}

func newSyncCmd(f *Factory) *cobra.Command {
	opts := &syncOptions{}
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Mirror repository security advisories into a local directory",
		Long: heredoc(`
			Mirror the repository security advisories of one or more repositories or
			organizations, including their comments, into the local mirror.

			The sync is incremental: listings are requested with the ETag of the last
			sync, and only changed advisories are written. Comments of advisories that
			are not closed are re-checked once the last check is older than
			--comments-max-age. Advisories that are no longer visible upstream are
			moved to _gone/ (or deleted, with --prune).

			Targets come from -R and --org, then from the "repos" and "orgs" lists of
			config.yml in the mirror root, then from the current repository.
		`),
		Example: heredoc(`
			$ gh securityx sync
			$ gh securityx sync --org my-org
			$ gh securityx sync -R owner/repo --dry-run --json ghsa_id,change
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var err error
			if opts.states, err = parseStates(opts.states); err != nil {
				return &output.FlagError{Err: err}
			}
			if !slices.Contains(views.Modes, opts.linkMode) {
				return output.FlagErrorf("invalid --link-mode %q: valid modes are %s", opts.linkMode, strings.Join(views.Modes, ", "))
			}
			if opts.concurrency < 1 {
				return output.FlagErrorf("invalid --concurrency: %d", opts.concurrency)
			}
			return runSync(cmd, f, opts)
		},
	}
	fl := cmd.Flags()
	fl.StringSliceVarP(&opts.repos, "repo", "R", nil, "Repository to sync, in the `[HOST/]OWNER/REPO` format (repeatable; default: current repo)")
	fl.StringSliceVar(&opts.orgs, "org", nil, "Sync every repository advisory of an `organization` (repeatable)")
	fl.StringSliceVarP(&opts.states, "state", "s", nil, "States to sync: {triage|draft|published|closed|withdrawn|all} (default all)")
	fl.BoolVar(&opts.full, "full", false, "Ignore cached state and re-fetch everything")
	fl.DurationVar(&opts.commentsMaxAge, "comments-max-age", 24*time.Hour, "Re-check comments of unchanged, non-closed advisories older than this")
	fl.BoolVar(&opts.prune, "prune", false, "Delete advisories no longer visible upstream (default: move them to _gone/)")
	fl.BoolVar(&opts.noViews, "no-views", false, "Skip rebuilding the symlink views")
	fl.StringVar(&opts.linkMode, "link-mode", views.ModeSymlink, "How views refer to advisories: {symlink|copy|index}")
	fl.IntVar(&opts.concurrency, "concurrency", 4, "Number of parallel requests")
	fl.BoolVar(&opts.dryRun, "dry-run", false, "Report what would change; write nothing")
	opts.mirror.add(cmd)
	output.AddJSONFlags(cmd, &opts.exporter, syncFields)
	return cmd
}

func runSync(cmd *cobra.Command, f *Factory, opts *syncOptions) error {
	ios := f.IO
	root, err := mirror.ResolveRoot(opts.mirror.dir)
	if err != nil {
		return err
	}
	var m *mirror.Mirror
	if opts.dryRun {
		m, err = opts.mirror.open(f, false)
		if errors.Is(err, mirror.ErrNoMirror) {
			// A dry run must not create the root.
			m = &mirror.Mirror{Root: root}
		} else if err != nil {
			return err
		}
	} else if m, err = opts.mirror.open(f, true); err != nil {
		return err
	}
	cfg, err := mirror.ReadConfig(m.Root)
	if err != nil {
		return err
	}
	applyConfig(cmd, cfg, opts)

	targets, err := syncTargets(f, cfg, opts)
	if err != nil {
		return err
	}
	so := mirror.SyncOptions{
		Targets:        targets,
		States:         opts.states,
		Full:           opts.full,
		CommentsMaxAge: opts.commentsMaxAge,
		Prune:          opts.prune,
		NoViews:        opts.noViews,
		LinkMode:       opts.linkMode,
		Concurrency:    opts.concurrency,
		DryRun:         opts.dryRun,
		StaleDays:      cfg.StaleDays,
		Client:         f.Client,
		Now:            ios.Now,
		Warn: func(s string) {
			fmt.Fprintf(ios.ErrOut, "%s %s\n", ios.Colors().WarningIcon(), s)
		},
	}
	if ios.IsStderrTTY {
		so.Progress = func(s string) { fmt.Fprintf(ios.ErrOut, "%s…\n", s) }
	}
	res, err := m.Sync(cmd.Context(), so)
	if err != nil {
		return err
	}

	if opts.exporter != nil {
		data := make([]any, 0, len(res.Changes))
		for _, c := range res.Changes {
			data = append(data, opts.exporter.Select(map[string]any{
				"ghsa_id": c.GHSAID, "repo": c.Repo, "change": c.Change, "state": c.State, "local_path": c.LocalPath,
			}))
		}
		return opts.exporter.Write(ios, data)
	}
	if !ios.IsTTY {
		tp := ios.Table()
		for _, c := range res.Changes {
			tp.AddField(c.Change)
			tp.AddField(c.Repo)
			tp.AddField(c.GHSAID)
			tp.AddField(c.State)
			tp.AddField(c.LocalPath)
			tp.EndRow()
		}
		return tp.Render()
	}
	cs := ios.Colors()
	verb := "Synced"
	if opts.dryRun {
		verb = "Would sync"
	}
	for _, t := range res.Targets {
		fmt.Fprintf(ios.Out, "%s %s %s: %d new, %d updated, %d new comments, %d gone (%s)\n",
			cs.SuccessIcon(), verb, t.Target, t.New, t.Updated, t.NewComments, t.Gone, t.Duration.Round(100*time.Millisecond))
	}
	if opts.dryRun {
		for _, c := range res.Changes {
			fmt.Fprintf(ios.Out, "  %-8s %s %s\n", c.Change, c.GHSAID, cs.Gray(c.Repo))
		}
	}
	if res.ViewsRebuilt {
		msg := fmt.Sprintf("Rebuilt views in %s", displayPath(m.Root))
		if res.ViewsMode != views.ModeSymlink {
			msg += fmt.Sprintf(" (%s mode)", res.ViewsMode)
		}
		fmt.Fprintf(ios.Out, "%s %s\n", cs.SuccessIcon(), msg)
	}
	return nil
}

// applyConfig fills options that weren't given on the command line from
// config.yml.
func applyConfig(cmd *cobra.Command, cfg *mirror.Config, opts *syncOptions) {
	fl := cmd.Flags()
	if !fl.Changed("link-mode") && cfg.LinkMode != "" && slices.Contains(views.Modes, cfg.LinkMode) {
		opts.linkMode = cfg.LinkMode
	}
	if !fl.Changed("concurrency") && cfg.Concurrency > 0 {
		opts.concurrency = cfg.Concurrency
	}
	if !fl.Changed("comments-max-age") && cfg.CommentsMaxAge != "" {
		if d, err := parseDays(cfg.CommentsMaxAge); err == nil && d > 0 {
			opts.commentsMaxAge = d
		}
	}
	if !fl.Changed("state") && len(cfg.States) > 0 {
		if s, err := parseStates(cfg.States); err == nil {
			opts.states = s
		}
	}
}

func syncTargets(f *Factory, cfg *mirror.Config, opts *syncOptions) ([]mirror.Target, error) {
	repos, orgs := opts.repos, opts.orgs
	if len(repos) == 0 && len(orgs) == 0 {
		repos, orgs = cfg.Repos, cfg.Orgs
	}
	var res []mirror.Target
	seen := map[string]bool{}
	add := func(t mirror.Target) {
		k := strings.ToLower(t.Host + "/" + t.Owner + "/" + t.Repo)
		if !seen[k] {
			seen[k] = true
			res = append(res, t)
		}
	}
	for _, r := range repos {
		rr, err := repository.Parse(r)
		if err != nil {
			return nil, err
		}
		add(mirror.Target{Host: rr.Host, Owner: rr.Owner, Repo: rr.Name})
	}
	for _, o := range orgs {
		host, org, err := parseOrg(f, o)
		if err != nil {
			return nil, err
		}
		add(mirror.Target{Host: host, Owner: org})
	}
	if len(res) == 0 {
		r, err := resolveRepo(f, "")
		if err != nil {
			return nil, err
		}
		add(mirror.Target{Host: r.Host, Owner: r.Owner, Repo: r.Name})
	}
	return res, nil
}
