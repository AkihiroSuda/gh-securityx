package cmd

import (
	"fmt"
	"strings"

	"github.com/cli/go-gh/v2/pkg/markdown"
	"github.com/cli/go-gh/v2/pkg/text"
	"github.com/spf13/cobra"

	"github.com/AkihiroSuda/gh-securityx/internal/ghsa"
	"github.com/AkihiroSuda/gh-securityx/internal/mirror"
	"github.com/AkihiroSuda/gh-securityx/internal/output"
)

type viewOptions struct {
	repo     string
	comments bool
	web      bool
	offline  bool
	mirror   mirrorFlags
	exporter *output.Exporter
}

func newViewCmd(f *Factory) *cobra.Command {
	opts := &viewOptions{}
	cmd := &cobra.Command{
		Use:   "view {<ghsa-id> | <url>}",
		Short: "View a repository security advisory",
		Long: heredoc(`
			Display the summary, metadata and description of a repository security
			advisory. On a terminal the description is rendered; otherwise the
			advisory is printed as Markdown with YAML front matter.

			With --offline the advisory is read from the local mirror.
		`),
		Example: heredoc(`
			$ gh securityx view GHSA-xxxx-xxxx-xxxx
			$ gh securityx view https://github.com/OWNER/REPO/security/advisories/GHSA-xxxx-xxxx-xxxx --comments
			$ gh securityx view GHSA-xxxx-xxxx-xxxx --offline --json summary,comments
		`),
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 1 {
				return output.FlagErrorf("accepts 1 argument: a GHSA ID or an advisory URL")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			ref, err := ghsa.ParseRef(args[0])
			if err != nil {
				return err
			}
			return runView(cmd, f, opts, ref)
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&opts.repo, "repo", "R", "", "Select another repository using the `[HOST/]OWNER/REPO` format")
	fl.BoolVarP(&opts.comments, "comments", "c", false, "View advisory comments")
	fl.BoolVarP(&opts.web, "web", "w", false, "Open the advisory in the browser")
	fl.BoolVar(&opts.offline, "offline", false, "Read from the local mirror instead of the API")
	opts.mirror.add(cmd)
	output.AddJSONFlags(cmd, &opts.exporter, append(append([]string(nil), advisoryFields...), "comments"))
	return cmd
}

func runView(cmd *cobra.Command, f *Factory, opts *viewOptions, ref ghsa.Ref) error {
	ios := f.IO
	wantComments := opts.comments || opts.exporter.Wants("comments")
	var (
		adv               *ghsa.Advisory
		comments          []*ghsa.Comment
		host, owner, repo string
		localPath         string
	)

	if ref.Owner != "" {
		host, owner, repo = ref.Host, ref.Owner, ref.Repo
	}

	if opts.offline {
		m, err := opts.mirror.open(f, false)
		if err != nil {
			return err
		}
		var filter func(mirror.RepoKey) bool
		if owner == "" && opts.repo != "" {
			r, err := resolveRepo(f, opts.repo)
			if err != nil {
				return err
			}
			host, owner, repo = r.Host, r.Owner, r.Name
		}
		if owner != "" {
			k := mirror.NewRepoKey(host, owner, repo)
			filter = func(x mirror.RepoKey) bool { return x == k }
		}
		e, err := m.Find(ref.ID, filter)
		if err != nil {
			return err
		}
		adv, localPath = e.Advisory, e.Dir
		host, owner, repo = e.Key.Host, e.Key.Owner, e.Key.Repo
		if _, o, r, err := ghsa.RepoFromHTMLURL(adv.HTMLURL); err == nil && strings.EqualFold(o, owner) && strings.EqualFold(r, repo) {
			owner, repo = o, r
		}
		if wantComments {
			if comments, err = e.LoadComments(); err != nil {
				return err
			}
		}
		if e.Gone && ios.IsStderrTTY && opts.exporter == nil {
			fmt.Fprintf(ios.ErrOut, "%s %s is no longer visible upstream (it is in _gone/)\n", ios.Colors().WarningIcon(), ref.ID)
		}
	} else {
		if owner == "" {
			r, err := resolveRepo(f, opts.repo)
			if err != nil {
				return err
			}
			host, owner, repo = r.Host, r.Owner, r.Name
		}
		if opts.web {
			return openAdvisory(f, fmt.Sprintf("https://%s/%s/%s/security/advisories/%s", host, owner, repo, ref.ID))
		}
		client, err := f.Client(host)
		if err != nil {
			return err
		}
		if adv, err = client.GetAdvisory(cmd.Context(), owner, repo, ref.ID); err != nil {
			return err
		}
		if wantComments {
			cs, _, _, err := client.ListComments(cmd.Context(), owner, repo, ref.ID, timeZero, "")
			if err != nil {
				return err
			}
			comments = ghsa.MergeComments(nil, cs)
		}
		if opts.exporter.Wants("local_path") {
			localPath = opts.mirror.localPath(host, owner, repo, ref.ID)
		}
	}

	if opts.web {
		// Build the URL instead of opening the stored html_url, so that
		// tampered data can't make the browser launcher open something else.
		return openAdvisory(f, fmt.Sprintf("https://%s/%s/%s/security/advisories/%s", host, owner, repo, adv.GHSAID))
	}

	if opts.exporter != nil {
		obj := advisoryObject(adv, repoDisplay(host, owner, repo), localPath)
		if wantComments {
			obj["comments"] = commentObjects(comments)
		}
		return opts.exporter.Write(ios, opts.exporter.Select(obj))
	}

	if !ios.IsTTY {
		fmt.Fprint(ios.Out, adv.Markdown())
		if opts.comments {
			fmt.Fprintln(ios.Out)
			fmt.Fprint(ios.Out, ghsa.CommentsMarkdown(adv.GHSAID, comments))
		}
		return nil
	}
	return renderAdvisoryTTY(ios, adv, repoDisplay(host, owner, repo), comments, opts.comments)
}

func openAdvisory(f *Factory, u string) error {
	if f.IO.IsStderrTTY {
		fmt.Fprintf(f.IO.ErrOut, "Opening %s in your browser.\n", displayURL(u))
	}
	return f.Browse(u)
}

func renderMarkdown(ios *output.IO, s string) (string, error) {
	return markdown.Render(s, markdown.WithTheme(ios.Theme), markdown.WithWrap(ios.MarkdownWidth()))
}

func renderAdvisoryTTY(ios *output.IO, a *ghsa.Advisory, repo string, comments []*ghsa.Comment, showComments bool) error {
	cs := ios.Colors()
	w := ios.Out
	fmt.Fprintf(w, "%s %s\n", cs.Bold(oneLine(a.Summary)), cs.Gray(a.GHSAID))

	meta := []string{cs.State(titleCase(a.State))}
	if s := a.SeverityString(); s != "" {
		sev := cs.Severity(s)
		if score := a.CVSSScore(); score != nil {
			sev += fmt.Sprintf(" (%.1f)", *score)
		}
		meta = append(meta, sev)
	} else {
		meta = append(meta, cs.Gray("no severity"))
	}
	opened := "opened " + ios.Time(a.CreatedAt)
	if a.Author != nil && a.Author.Login != "" {
		opened = a.Author.Login + " " + opened
	}
	meta = append(meta, opened)
	if n := a.CommentCount(); n >= 0 {
		meta = append(meta, text.Pluralize(n, "comment"))
	}
	fmt.Fprintln(w, strings.Join(meta, " • "))
	fmt.Fprintf(w, "%s %s\n", cs.Bold("Repository:"), repo)
	cve := a.CVEString()
	if cve == "" {
		cve = cs.Gray("none")
	}
	fmt.Fprintf(w, "%s %s\n", cs.Bold("CVE:"), cve)
	if pk := a.Packages(); len(pk) > 0 {
		fmt.Fprintf(w, "%s %s\n", cs.Bold("Packages:"), strings.Join(pk, ", "))
	}
	if len(a.CWEIDs) > 0 {
		fmt.Fprintf(w, "%s %s\n", cs.Bold("CWEs:"), strings.Join(a.CWEIDs, ", "))
	}
	if people := a.People(); len(people) > 0 {
		var ps []string
		for _, p := range people {
			ps = append(ps, fmt.Sprintf("%s (%s)", p.Login, strings.ReplaceAll(p.Role, "_", " ")))
		}
		fmt.Fprintf(w, "%s %s\n", cs.Bold("People:"), strings.Join(ps, ", "))
	}

	fmt.Fprintln(w)
	desc := strings.TrimSpace(a.DescriptionString())
	if desc == "" {
		fmt.Fprintln(w, cs.Gray("  No description provided"))
	} else {
		out, err := renderMarkdown(ios, desc)
		if err != nil {
			return err
		}
		fmt.Fprint(w, out)
	}

	if showComments {
		fmt.Fprintln(w)
		if len(comments) == 0 {
			fmt.Fprintln(w, cs.Gray("No comments"))
		}
		for _, c := range comments {
			header := cs.Bold(c.Login())
			if c.AuthorAssociation != "" && c.AuthorAssociation != "NONE" {
				header += " " + cs.Gray("("+titleCase(strings.ToLower(c.AuthorAssociation))+")")
			}
			header += " • " + ios.Time(c.CreatedAt)
			fmt.Fprintln(w, header)
			out, err := renderMarkdown(ios, c.Body)
			if err != nil {
				return err
			}
			fmt.Fprint(w, out)
			fmt.Fprintln(w)
		}
	} else if n := a.CommentCount(); n > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, cs.Gray(fmt.Sprintf("———————— Not showing %s ————————", text.Pluralize(n, "comment"))))
		fmt.Fprintln(w, cs.Gray("Use --comments to view the full conversation"))
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, cs.Gray("View this advisory on GitHub: "+a.HTMLURL))
	return nil
}

func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
