package cmd

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/cli/go-gh/v2/pkg/tableprinter"
	"github.com/cli/go-gh/v2/pkg/text"
	"github.com/spf13/cobra"

	"github.com/AkihiroSuda/gh-securityx/internal/ghsa"
	"github.com/AkihiroSuda/gh-securityx/internal/mirror"
	"github.com/AkihiroSuda/gh-securityx/internal/output"
	"github.com/AkihiroSuda/gh-securityx/internal/views"
)

type statusOptions struct {
	repo   string
	user   string
	stale  string
	mirror mirrorFlags
}

func newStatusCmd(f *Factory) *cobra.Command {
	opts := &statusOptions{}
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the state of the local mirror",
		Long: heredoc(`
			Show a summary of the local mirror: advisory counts by state for each
			repository, the advisories that credit you or list you as a collaborator,
			advisories that have been in triage for too long, the number of
			advisories that disappeared upstream, and the time of the last sync.

			status reads only the mirror; it makes no API requests.
		`),
		Example: heredoc(`
			$ gh securityx status
			$ gh securityx status --stale 14d
			$ gh securityx status -R owner/repo --user octocat
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runStatus(f, opts)
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&opts.repo, "repo", "R", "", "Only show the repository in the `[HOST/]OWNER/REPO` format")
	fl.StringVar(&opts.user, "user", "", "Show advisories involving this `login` (default: the authenticated user)")
	fl.StringVar(&opts.stale, "stale", "30d", "Age after which an advisory in triage is stale")
	opts.mirror.add(cmd)
	return cmd
}

type repoCounts struct {
	key    mirror.RepoKey
	counts map[string]int
	gone   int
}

func runStatus(f *Factory, opts *statusOptions) error {
	ios := f.IO
	cs := ios.Colors()
	staleAge, err := parseDays(opts.stale)
	if err != nil || staleAge <= 0 {
		return output.FlagErrorf("invalid --stale %q: use a number of days such as 30d", opts.stale)
	}
	m, err := opts.mirror.open(f, false)
	if err != nil {
		return err
	}
	var filter func(mirror.RepoKey) bool
	if opts.repo != "" {
		r, err := resolveRepo(f, opts.repo)
		if err != nil {
			return err
		}
		k := mirror.NewRepoKey(r.Host, r.Owner, r.Name)
		filter = func(x mirror.RepoKey) bool { return x == k }
	}
	entries, err := m.LoadAll(filter, true)
	if err != nil {
		return err
	}
	st, err := m.ReadState()
	if err != nil {
		return err
	}
	now := time.Now()
	if ios.Now != nil {
		now = ios.Now()
	}

	byRepo := map[mirror.RepoKey]*repoCounts{}
	var keys []mirror.RepoKey
	var involved, stale []*mirror.Entry
	totalGone := 0
	logins := map[string]string{}
	for _, e := range entries {
		rc := byRepo[e.Key]
		if rc == nil {
			rc = &repoCounts{key: e.Key, counts: map[string]int{}}
			byRepo[e.Key] = rc
			keys = append(keys, e.Key)
		}
		if e.Gone {
			rc.gone++
			totalGone++
			continue
		}
		rc.counts[e.Advisory.State]++
		login := opts.user
		if login == "" {
			if l, ok := logins[e.Key.Host]; ok {
				login = l
			} else if f.Login != nil {
				login = f.Login(e.Key.Host)
				logins[e.Key.Host] = login
			}
		}
		if login != "" && len(roles(e.Advisory, login)) > 0 {
			involved = append(involved, e)
		}
		if e.Advisory.State == ghsa.StateTriage && !e.Advisory.CreatedAt.IsZero() && now.Sub(e.Advisory.CreatedAt) > staleAge {
			stale = append(stale, e)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	byUpdated := func(es []*mirror.Entry) {
		sort.SliceStable(es, func(i, j int) bool {
			return es[i].Advisory.UpdatedAt.After(es[j].Advisory.UpdatedAt)
		})
	}
	byUpdated(involved)
	sort.SliceStable(stale, func(i, j int) bool {
		return stale[i].Advisory.CreatedAt.Before(stale[j].Advisory.CreatedAt)
	})

	w := ios.Out
	ind := ""
	if ios.IsTTY {
		ind = "  "
	}
	section := func(title string) {
		fmt.Fprintln(w)
		fmt.Fprintln(w, cs.Bold(title))
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "Mirror: %s\n", displayPath(m.Root))
	if st.LastSync != nil {
		fmt.Fprintf(w, "Last sync: %s\n", ios.Time(*st.LastSync))
	} else {
		fmt.Fprintf(w, "Last sync: %s\n", cs.Gray("never"))
	}

	section("Advisories by state")
	if len(keys) == 0 {
		fmt.Fprintln(w, ind+cs.Gray("No advisories in the mirror"))
	} else {
		tp := ios.Table()
		for _, k := range keys {
			rc := byRepo[k]
			tp.AddField(ind + k.String())
			for _, s := range ghsa.AllStates {
				tp.AddField(fmt.Sprintf("%s %d", s, rc.counts[s]), tableprinter.WithColor(func(x string) string {
					if rc.counts[s] == 0 {
						return cs.Gray(x)
					}
					return cs.State(s) + strings.TrimPrefix(x, s)
				}))
			}
			tp.EndRow()
		}
		if err := tp.Render(); err != nil {
			return err
		}
	}

	who := opts.user
	if who == "" {
		for _, l := range logins {
			if l != "" {
				who = l
				break
			}
		}
	}
	if who != "" {
		section(fmt.Sprintf("Involving you (@%s)", who))
	} else {
		section("Involving you")
	}
	if len(involved) == 0 {
		if who == "" {
			fmt.Fprintln(w, ind+cs.Gray("Unknown login; pass --user"))
		} else {
			fmt.Fprintln(w, ind+cs.Gray("None"))
		}
	} else {
		tp := ios.Table()
		for _, e := range involved {
			login := who
			if opts.user == "" {
				login = logins[e.Key.Host]
			}
			tp.AddField(ind+e.Advisory.GHSAID, tableprinter.WithColor(cs.Bold))
			tp.AddField(e.Key.String())
			tp.AddField(e.Advisory.State, tableprinter.WithColor(cs.State))
			tp.AddField(strings.Join(roles(e.Advisory, login), ", "))
			tp.AddField(oneLine(e.Advisory.Summary))
			tp.EndRow()
		}
		if err := tp.Render(); err != nil {
			return err
		}
	}

	section(fmt.Sprintf("In triage for more than %s", humanDays(staleAge)))
	if len(stale) == 0 {
		fmt.Fprintln(w, ind+cs.Gray("None"))
	} else {
		tp := ios.Table()
		for _, e := range stale {
			tp.AddField(ind+e.Advisory.GHSAID, tableprinter.WithColor(cs.Bold))
			tp.AddField(e.Key.String())
			tp.AddField("opened "+ios.Time(e.Advisory.CreatedAt), tableprinter.WithColor(cs.Gray))
			tp.AddField(oneLine(e.Advisory.Summary))
			tp.EndRow()
		}
		if err := tp.Render(); err != nil {
			return err
		}
	}

	section("Gone upstream")
	if totalGone == 0 {
		fmt.Fprintln(w, ind+cs.Gray("None"))
	} else {
		for _, k := range keys {
			if n := byRepo[k].gone; n > 0 {
				fmt.Fprintf(w, "%s%s: %s in %s/\n", ind, k.String(), pluralize(n, "advisory", "advisories"), mirror.GoneDir)
			}
		}
	}
	if st.Views != nil && st.Views.Mode != "" && st.Views.Mode != views.ModeSymlink {
		section("Views")
		fmt.Fprintf(w, "%s%s mode, built %s\n", ind, st.Views.Mode, ios.Time(st.Views.BuiltAt))
	}
	fmt.Fprintln(w)
	return nil
}

// roles returns the roles of login on the advisory.
func roles(a *ghsa.Advisory, login string) []string {
	var res []string
	for _, p := range a.People() {
		if strings.EqualFold(p.Login, login) {
			res = append(res, strings.ReplaceAll(p.Role, "_", " "))
		}
	}
	return res
}

func humanDays(d time.Duration) string {
	days := int(d / (24 * time.Hour))
	if days*24*int(time.Hour) == int(d) && days > 0 {
		return text.Pluralize(days, "day")
	}
	return d.String()
}
