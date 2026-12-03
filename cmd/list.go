package cmd

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cli/go-gh/v2/pkg/tableprinter"
	"github.com/spf13/cobra"

	"github.com/AkihiroSuda/gh-securityx/internal/api"
	"github.com/AkihiroSuda/gh-securityx/internal/ghsa"
	"github.com/AkihiroSuda/gh-securityx/internal/mirror"
	"github.com/AkihiroSuda/gh-securityx/internal/output"
)

type listOptions struct {
	repo       string
	org        string
	states     []string
	limit      int
	search     string
	severities []string
	web        bool
	offline    bool
	mirror     mirrorFlags
	exporter   *output.Exporter
}

type listedAdvisory struct {
	adv       *ghsa.Advisory
	host      string
	owner     string
	repo      string
	localPath string
}

func newListCmd(f *Factory) *cobra.Command {
	opts := &listOptions{}
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List repository security advisories",
		Long: heredoc(`
			List the repository security advisories of a repository or organization.

			By default the list comes from the GitHub API. With --offline it comes from
			the local mirror that "gh securityx sync" maintains.

			For more information about output formatting flags, see "gh help formatting".
		`),
		Example: heredoc(`
			$ gh securityx list
			$ gh securityx list --state triage,draft
			$ gh securityx list --org my-org --severity critical,high
			$ gh securityx list --offline --search "path traversal"
			$ gh securityx list --json ghsa_id,summary --jq '.[].ghsa_id'
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if opts.limit < 1 {
				return output.FlagErrorf("invalid limit: %d", opts.limit)
			}
			if opts.repo != "" && opts.org != "" {
				return output.FlagErrorf("specify only one of `--repo` or `--org`")
			}
			var err error
			if opts.states, err = parseStates(opts.states); err != nil {
				return &output.FlagError{Err: err}
			}
			if opts.severities, err = parseSeverities(opts.severities); err != nil {
				return &output.FlagError{Err: err}
			}
			return runList(cmd, f, opts)
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&opts.repo, "repo", "R", "", "Select another repository using the `[HOST/]OWNER/REPO` format")
	fl.StringVar(&opts.org, "org", "", "List the advisories of every repository in an `organization`")
	fl.StringSliceVarP(&opts.states, "state", "s", nil, "Filter by state: {triage|draft|published|closed|withdrawn|all} (default all)")
	fl.IntVarP(&opts.limit, "limit", "L", 30, "Maximum number of advisories to fetch")
	fl.StringVarP(&opts.search, "search", "S", "", "Search summary and description for a `query` (substring match)")
	fl.StringSliceVar(&opts.severities, "severity", nil, "Filter by severity: {critical|high|medium|low|none}")
	fl.BoolVarP(&opts.web, "web", "w", false, "List advisories in the web browser")
	fl.BoolVar(&opts.offline, "offline", false, "Read from the local mirror instead of the API")
	opts.mirror.add(cmd)
	output.AddJSONFlags(cmd, &opts.exporter, advisoryFields)
	return cmd
}

func runList(cmd *cobra.Command, f *Factory, opts *listOptions) error {
	ios := f.IO
	var (
		items    []listedAdvisory
		scope    string
		showRepo bool
		err      error
	)
	if opts.web {
		if opts.org != "" {
			return output.FlagErrorf("`--web` is not supported with `--org`")
		}
		r, err := resolveRepo(f, opts.repo)
		if err != nil {
			return err
		}
		u := fmt.Sprintf("https://%s/%s/%s/security/advisories", r.Host, r.Owner, r.Name)
		if ios.IsStderrTTY {
			fmt.Fprintf(ios.ErrOut, "Opening %s in your browser.\n", displayURL(u))
		}
		return f.Browse(u)
	}
	if opts.offline {
		items, scope, showRepo, err = listOffline(f, opts)
	} else {
		items, scope, showRepo, err = listOnline(cmd, f, opts)
	}
	if err != nil {
		return err
	}

	if opts.exporter != nil {
		data := make([]any, 0, len(items))
		for _, it := range items {
			data = append(data, opts.exporter.Select(advisoryObject(it.adv, repoDisplay(it.host, it.owner, it.repo), it.localPath)))
		}
		return opts.exporter.Write(ios, data)
	}

	if len(items) == 0 {
		if ios.IsTTY {
			fmt.Fprintf(ios.ErrOut, "No advisories match your search in %s\n", scope)
		}
		return nil
	}
	if ios.IsTTY {
		fmt.Fprintf(ios.Out, "\nShowing %s in %s\n\n", pluralize(len(items), "advisory", "advisories"), scope)
	}
	cs := ios.Colors()
	headers := []string{"ID"}
	if showRepo {
		headers = append(headers, "REPO")
	}
	headers = append(headers, "STATE", "SEVERITY", "SUMMARY", "UPDATED")
	tp := ios.Table(headers...)
	for _, it := range items {
		a := it.adv
		tp.AddField(a.GHSAID, tableprinter.WithColor(cs.Bold))
		if showRepo {
			tp.AddField(repoDisplay(it.host, it.owner, it.repo))
		}
		tp.AddField(a.State, tableprinter.WithColor(cs.State))
		sev := a.SeverityString()
		tp.AddField(sev, tableprinter.WithColor(cs.Severity))
		tp.AddField(oneLine(a.Summary))
		tp.AddField(ios.Time(a.UpdatedAt), tableprinter.WithColor(cs.Gray))
		tp.EndRow()
	}
	return tp.Render()
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func listOnline(cmd *cobra.Command, f *Factory, opts *listOptions) ([]listedAdvisory, string, bool, error) {
	var q api.ListQuery
	var host, scope string
	showRepo := false
	if opts.org != "" {
		h, org, err := parseOrg(f, opts.org)
		if err != nil {
			return nil, "", false, err
		}
		host, scope, showRepo = h, org, true
		q = api.ListQuery{Owner: org}
	} else {
		r, err := resolveRepo(f, opts.repo)
		if err != nil {
			return nil, "", false, err
		}
		host, scope = r.Host, repoDisplay(r.Host, r.Owner, r.Name)
		q = api.ListQuery{Owner: r.Owner, Repo: r.Name}
	}
	q.Sort = "created"
	clientSide := len(opts.severities) > 0 || opts.search != "" || len(opts.states) > 1 ||
		(len(opts.states) == 1 && opts.states[0] == ghsa.StateWithdrawn)
	if len(opts.states) == 1 && opts.states[0] != ghsa.StateWithdrawn {
		q.State = opts.states[0]
	}
	if !clientSide {
		q.Limit = opts.limit
	}
	client, err := f.Client(host)
	if err != nil {
		return nil, "", false, err
	}
	advs, _, _, err := client.ListAdvisories(cmd.Context(), q, "")
	if err != nil {
		return nil, "", false, err
	}
	var res []listedAdvisory
	for _, a := range advs {
		if !matchesState(a, opts.states) || !matchesSeverity(a, opts.severities) || !matchesSearch(a, opts.search) {
			continue
		}
		owner, repo := q.Owner, q.Repo
		if _, o, r, err := ghsa.RepoFromHTMLURL(a.HTMLURL); err == nil {
			owner, repo = o, r
		}
		it := listedAdvisory{adv: a, host: host, owner: owner, repo: repo}
		if opts.exporter.Wants("local_path") {
			it.localPath = opts.mirror.localPath(host, owner, repo, a.GHSAID)
		}
		res = append(res, it)
		if len(res) >= opts.limit {
			break
		}
	}
	return res, scope, showRepo, nil
}

func listOffline(f *Factory, opts *listOptions) ([]listedAdvisory, string, bool, error) {
	m, err := opts.mirror.open(f, false)
	if err != nil {
		return nil, "", false, err
	}
	var filter func(mirror.RepoKey) bool
	var scope string
	showRepo := true
	switch {
	case opts.org != "":
		host, org, err := parseOrg(f, opts.org)
		if err != nil {
			return nil, "", false, err
		}
		filter = func(k mirror.RepoKey) bool {
			return k.Host == strings.ToLower(host) && k.Owner == strings.ToLower(org)
		}
		scope = org
	default:
		r, err := resolveRepo(f, opts.repo)
		if err != nil {
			if opts.repo != "" {
				return nil, "", false, err
			}
			// No current repository: list the whole mirror.
			scope = "the mirror"
			break
		}
		k := mirror.NewRepoKey(r.Host, r.Owner, r.Name)
		filter = func(x mirror.RepoKey) bool { return x == k }
		scope = repoDisplay(r.Host, r.Owner, r.Name)
		showRepo = false
	}
	entries, err := m.LoadAll(filter, false)
	if err != nil {
		return nil, "", false, err
	}
	sort.SliceStable(entries, func(i, j int) bool {
		ai, aj := entries[i].Advisory, entries[j].Advisory
		if !ai.CreatedAt.Equal(aj.CreatedAt) {
			return ai.CreatedAt.After(aj.CreatedAt)
		}
		return ai.GHSAID < aj.GHSAID
	})
	var res []listedAdvisory
	for _, e := range entries {
		a := e.Advisory
		if !matchesState(a, opts.states) || !matchesSeverity(a, opts.severities) || !matchesSearch(a, opts.search) {
			continue
		}
		owner, repo := e.Key.Owner, e.Key.Repo
		if _, o, r, err := ghsa.RepoFromHTMLURL(a.HTMLURL); err == nil && strings.EqualFold(o, owner) && strings.EqualFold(r, repo) {
			owner, repo = o, r
		}
		res = append(res, listedAdvisory{adv: a, host: e.Key.Host, owner: owner, repo: repo, localPath: e.Dir})
		if len(res) >= opts.limit {
			break
		}
	}
	return res, scope, showRepo, nil
}
