// Package cmd implements the gh securityx commands.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/cli/go-gh/v2/pkg/auth"
	"github.com/cli/go-gh/v2/pkg/browser"
	"github.com/cli/go-gh/v2/pkg/config"
	"github.com/cli/go-gh/v2/pkg/repository"
	"github.com/spf13/cobra"

	"github.com/AkihiroSuda/gh-securityx/internal/api"
	"github.com/AkihiroSuda/gh-securityx/internal/output"
)

// Exit codes, as in `gh help exit-codes`.
const (
	ExitOK        = 0
	ExitError     = 1
	ExitCancelled = 2
	ExitAuth      = 4
)

// Version can be set at build time with -ldflags "-X"; otherwise it comes
// from the module version that `go build` stamps from the VCS tag.
var Version = ""

func version() string {
	if Version != "" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

// Factory provides the dependencies of the commands.
type Factory struct {
	IO          *output.IO
	Client      func(host string) (*api.Client, error)
	CurrentRepo func() (repository.Repository, error)
	DefaultHost func() string
	Browse      func(url string) error
	// Login returns the authenticated user's login on host, or "".
	Login func(host string) string
}

// NewFactory returns the production factory.
func NewFactory() *Factory {
	ios := output.System()
	var mu sync.Mutex
	clients := map[string]*api.Client{}
	return &Factory{
		IO: ios,
		Client: func(host string) (*api.Client, error) {
			mu.Lock()
			defer mu.Unlock()
			if c, ok := clients[host]; ok {
				return c, nil
			}
			var onWait func(time.Duration, string)
			if ios.IsStderrTTY {
				onWait = func(d time.Duration, reason string) {
					fmt.Fprintf(ios.ErrOut, "%s Hit a %s; waiting %s\n", ios.Colors().WarningIcon(), reason, d.Round(time.Second))
				}
			}
			c, err := api.New(api.Options{Host: host, OnWait: onWait})
			if err != nil {
				return nil, err
			}
			clients[host] = c
			return c, nil
		},
		CurrentRepo: repository.Current,
		DefaultHost: func() string {
			h, _ := auth.DefaultHost()
			return h
		},
		Browse: func(url string) error {
			return browser.New("", ios.Out, ios.ErrOut).Browse(url)
		},
		Login: func(host string) string {
			cfg, err := config.Read(nil)
			if err != nil {
				return ""
			}
			u, _ := cfg.Get([]string{"hosts", host, "user"})
			return u
		},
	}
}

// NewRootCmd builds the command tree.
func NewRootCmd(f *Factory) *cobra.Command {
	root := &cobra.Command{
		Use:   "securityx <command> [flags]",
		Short: "Mirror and browse repository security advisories",
		Long: heredoc(`
			Mirror a project's repository security advisories (GHSAs), including their
			comments, into a local directory with browsable symlink views, and list or
			view them online or offline.

			This is an unofficial extension, not made, endorsed or supported by GitHub.

			gh securityx never modifies anything on GitHub: it only sends GET requests.
		`),
		Example: heredoc(`
			$ gh securityx sync
			$ gh securityx list --state triage
			$ gh securityx view GHSA-xxxx-xxxx-xxxx --comments
			$ gh securityx status

			# De-duplicate reports with an AI assistant such as Claude Code
			$ gh securityx sync -R owner/repo
			$ cd ~/.local/share/gh-securityx
			$ claude "In github.com/owner/repo, group the reports in by-state/triage that describe the same vulnerability, and explain why."
		`),
		SilenceErrors: true,
		SilenceUsage:  true,
		Version:       version(),
	}
	root.SetOut(f.IO.Out)
	root.SetErr(f.IO.ErrOut)
	root.SetVersionTemplate("gh securityx version {{.Version}}\n")
	root.CompletionOptions.HiddenDefaultCmd = true
	root.PersistentFlags().Bool("help", false, "Show help for command")
	root.Flags().Bool("version", false, "Show the gh securityx version")
	root.SetHelpFunc(func(c *cobra.Command, _ []string) { helpFunc(f.IO.Out, c) })
	root.SetUsageFunc(func(c *cobra.Command) error { usageFunc(f.IO.ErrOut, c); return nil })
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return &output.FlagError{Err: err}
	})

	root.AddCommand(newSyncCmd(f), newListCmd(f), newViewCmd(f), newStatusCmd(f))
	return root
}

// Execute runs the CLI and returns the exit code.
func Execute() int {
	f := NewFactory()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return Run(ctx, f, os.Args[1:])
}

// Run runs the CLI with args and returns the exit code.
func Run(ctx context.Context, f *Factory, args []string) int {
	root := NewRootCmd(f)
	root.SetArgs(args)
	c, err := root.ExecuteContextC(ctx)
	if err == nil {
		return ExitOK
	}
	return handleError(ctx, f.IO, c, err)
}

func handleError(ctx context.Context, ios *output.IO, c *cobra.Command, err error) int {
	if errors.Is(err, context.Canceled) || ctx.Err() != nil {
		fmt.Fprintln(ios.ErrOut)
		return ExitCancelled
	}
	var silent *silentError
	if errors.As(err, &silent) {
		return ExitError
	}
	var authErr *api.AuthError
	if errors.As(err, &authErr) {
		fmt.Fprintln(ios.ErrOut, err)
		return ExitAuth
	}
	var flagErr *output.FlagError
	if errors.As(err, &flagErr) || strings.HasPrefix(err.Error(), "unknown command ") {
		fmt.Fprintln(ios.ErrOut, err)
		if !strings.HasSuffix(err.Error(), "\n") {
			fmt.Fprintln(ios.ErrOut)
		}
		usageFunc(ios.ErrOut, c)
		return ExitError
	}
	fmt.Fprintln(ios.ErrOut, err)
	return ExitError
}

// silentError is an error that has already been reported.
type silentError struct{}

func (silentError) Error() string { return "SilentError" }

func usageFunc(w io.Writer, c *cobra.Command) {
	fmt.Fprintf(w, "Usage:  %s\n", "gh "+c.UseLine())
	if c.HasAvailableSubCommands() {
		fmt.Fprintf(w, "\nAvailable commands:\n")
		for _, s := range c.Commands() {
			if s.IsAvailableCommand() {
				fmt.Fprintf(w, "  %s\n", s.Name())
			}
		}
		return
	}
	if fl := c.LocalFlags().FlagUsages(); fl != "" {
		fmt.Fprintf(w, "\nFlags:\n%s\n", indent(dedent(fl), "  "))
	}
}

// helpFunc renders help in gh's layout.
func helpFunc(w io.Writer, c *cobra.Command) {
	type section struct{ title, body string }
	var sections []section
	if c.Long != "" {
		sections = append(sections, section{"", c.Long})
	} else if c.Short != "" {
		sections = append(sections, section{"", c.Short})
	}
	sections = append(sections, section{"USAGE", "gh " + c.UseLine()})
	if len(c.Aliases) > 0 {
		var al []string
		for _, a := range c.Aliases {
			al = append(al, "gh "+c.Parent().CommandPath()+" "+a)
		}
		sections = append(sections, section{"ALIASES", strings.Join(al, ", ")})
	}
	if c.HasAvailableSubCommands() {
		width := 0
		for _, s := range c.Commands() {
			if s.IsAvailableCommand() {
				width = max(width, len(s.Name())+1)
			}
		}
		var b strings.Builder
		for _, s := range c.Commands() {
			if s.IsAvailableCommand() {
				fmt.Fprintf(&b, "%-*s  %s\n", width, s.Name()+":", s.Short)
			}
		}
		sections = append(sections, section{"COMMANDS", strings.TrimRight(b.String(), "\n")})
	}
	if c.HasParent() {
		if fl := c.LocalNonPersistentFlags().FlagUsages(); fl != "" {
			sections = append(sections, section{"FLAGS", dedent(fl)})
		}
		if fl := c.InheritedFlags().FlagUsages(); fl != "" {
			sections = append(sections, section{"INHERITED FLAGS", dedent(fl)})
		}
	} else if fl := c.LocalFlags().FlagUsages(); fl != "" {
		sections = append(sections, section{"FLAGS", dedent(fl)})
	}
	if fields := output.JSONFields(c); len(fields) > 0 {
		sections = append(sections, section{"JSON FIELDS", wrapList(fields, 78)})
	}
	if c.Example != "" {
		sections = append(sections, section{"EXAMPLES", c.Example})
	}
	learn := []string{}
	if c.HasAvailableSubCommands() {
		learn = append(learn, "Use `gh securityx <command> --help` for more information about a command.")
	}
	learn = append(learn,
		"Read about output formatting with `gh help formatting`.",
		"Learn about exit codes using `gh help exit-codes`.",
		"Mirror layout and security notes: https://github.com/AkihiroSuda/gh-securityx#readme",
	)
	sections = append(sections, section{"LEARN MORE", strings.Join(learn, "\n")})

	for i, s := range sections {
		if i > 0 {
			fmt.Fprintln(w)
		}
		if s.title == "" {
			fmt.Fprintln(w, strings.TrimRight(s.body, "\n"))
			continue
		}
		fmt.Fprintln(w, s.title)
		fmt.Fprintln(w, indent(strings.TrimRight(s.body, "\n"), "  "))
	}
}

func wrapList(items []string, width int) string {
	var b strings.Builder
	line := 0
	for i, it := range items {
		s := it
		if i < len(items)-1 {
			s += ","
		}
		if line > 0 && line+1+len(s) > width {
			b.WriteString("\n")
			line = 0
		}
		if line > 0 {
			b.WriteString(" ")
			line++
		}
		b.WriteString(s)
		line += len(s)
	}
	return b.String()
}

func indent(s, prefix string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = prefix + l
		}
	}
	return strings.Join(lines, "\n")
}

// dedent removes the common leading whitespace of the non-empty lines.
func dedent(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	minIndent := -1
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		n := len(l) - len(strings.TrimLeft(l, " \t"))
		if minIndent < 0 || n < minIndent {
			minIndent = n
		}
	}
	if minIndent <= 0 {
		return strings.Join(lines, "\n")
	}
	for i, l := range lines {
		if len(l) >= minIndent {
			lines[i] = l[minIndent:]
		}
	}
	return strings.Join(lines, "\n")
}

// heredoc trims a leading newline and the common indentation.
func heredoc(s string) string {
	return dedent(strings.TrimRight(strings.TrimPrefix(s, "\n"), " \t\n")) + "\n"
}
