// Package output reproduces gh's terminal behavior: TTY detection, colors,
// tables, relative times, and the --json/--jq/--template flags.
package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cli/go-gh/v2/pkg/jq"
	"github.com/cli/go-gh/v2/pkg/jsonpretty"
	"github.com/cli/go-gh/v2/pkg/tableprinter"
	"github.com/cli/go-gh/v2/pkg/template"
	"github.com/cli/go-gh/v2/pkg/term"
	"github.com/cli/go-gh/v2/pkg/text"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// IO holds the streams and terminal capabilities.
type IO struct {
	In     io.Reader
	Out    io.Writer
	ErrOut io.Writer
	// IsTTY is true when stdout is a terminal (or GH_FORCE_TTY is set).
	IsTTY bool
	// IsStderrTTY is true when stderr is a terminal.
	IsStderrTTY bool
	Color       bool
	Width       int
	Theme       string
	Now         func() time.Time
}

// System returns the IO of the process, from go-gh's term.FromEnv, which
// honors GH_FORCE_TTY, NO_COLOR, CLICOLOR and CLICOLOR_FORCE.
func System() *IO {
	t := term.FromEnv()
	w, _, err := t.Size()
	if err != nil || w <= 0 {
		w = 80
	}
	theme := "none"
	if t.IsTerminalOutput() {
		theme = t.Theme()
	}
	return &IO{
		In:          t.In(),
		Out:         t.Out(),
		ErrOut:      t.ErrOut(),
		IsTTY:       t.IsTerminalOutput(),
		IsStderrTTY: term.IsTerminal(os.Stderr),
		Color:       t.IsColorEnabled(),
		Width:       w,
		Theme:       theme,
		Now:         time.Now,
	}
}

// Test returns an IO writing to buffers.
func Test(tty bool) (*IO, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	return &IO{In: strings.NewReader(""), Out: &out, ErrOut: &errOut, IsTTY: tty, IsStderrTTY: tty, Width: 80, Theme: "none", Now: time.Now}, &out, &errOut
}

func (o *IO) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// MarkdownWidth returns the wrap width for markdown, as gh computes it:
// the lesser of the terminal width, GH_MDWIDTH, and 120.
func (o *IO) MarkdownWidth() int {
	w := o.Width
	limit := 120
	if v := os.Getenv("GH_MDWIDTH"); v != "" {
		var n int
		if _, err := fmt.Sscan(v, &n); err == nil && n > 0 {
			limit = n
		}
	}
	return min(w, limit)
}

// Colors are ANSI helpers that do nothing when color is disabled.
type Colors struct{ enabled bool }

// Colors returns the color scheme.
func (o *IO) Colors() Colors { return Colors{enabled: o.Color} }

func (c Colors) wrap(code, s string) string {
	if !c.enabled || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// Bold makes s bold.
func (c Colors) Bold(s string) string { return c.wrap("1", s) }

// Red colors s red.
func (c Colors) Red(s string) string { return c.wrap("0;31", s) }

// Yellow colors s yellow.
func (c Colors) Yellow(s string) string { return c.wrap("0;33", s) }

// Green colors s green.
func (c Colors) Green(s string) string { return c.wrap("0;32", s) }

// Gray colors s gray.
func (c Colors) Gray(s string) string { return c.wrap("0;90", s) }

// SuccessIcon is gh's check mark.
func (c Colors) SuccessIcon() string { return c.Green("✓") }

// WarningIcon is gh's warning sign.
func (c Colors) WarningIcon() string { return c.Yellow("!") }

// Severity colors a severity.
// The value may be padded (table cells).
func (c Colors) Severity(s string) string {
	switch strings.TrimSpace(s) {
	case "critical":
		return c.wrap("1;31", s)
	case "high":
		return c.Red(s)
	case "medium":
		return c.Yellow(s)
	case "low":
		return c.Gray(s)
	}
	return s
}

// State colors a state.
// The value may be padded (table cells).
func (c Colors) State(s string) string {
	switch strings.TrimSpace(s) {
	case "triage":
		return c.Yellow(s)
	case "draft":
		return c.Gray(s)
	case "published":
		return c.Green(s)
	case "closed", "withdrawn":
		return c.Red(s)
	}
	return s
}

// Time formats t: relative on a TTY, RFC 3339 otherwise.
func (o *IO) Time(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	if o.IsTTY {
		return text.RelativeTimeAgo(o.now(), t)
	}
	return t.UTC().Format(time.RFC3339)
}

// Table returns a table printer: aligned on a TTY, tab-separated otherwise.
func (o *IO) Table(headers ...string) tableprinter.TablePrinter {
	tp := tableprinter.New(o.Out, o.IsTTY, o.Width)
	if len(headers) > 0 {
		tp.AddHeader(headers, tableprinter.WithColor(func(s string) string {
			return o.Colors().Bold(s)
		}))
	}
	return tp
}

// Exporter implements --json, --jq and --template.
type Exporter struct {
	Fields   []string
	JQ       string
	Template string
}

const jsonFieldsAnnotation = "help:json-fields"

// AddJSONFlags adds --json, --jq and --template. *exp is non-nil after flag
// parsing when --json was given.
func AddJSONFlags(cmd *cobra.Command, exp **Exporter, fields []string) {
	f := cmd.Flags()
	f.StringSlice("json", nil, "Output JSON with the specified `fields`")
	f.StringP("jq", "q", "", "Filter JSON output using a jq `expression`")
	f.StringP("template", "t", "", "Format JSON output using a Go template; see \"gh help formatting\"")
	sorted := append([]string(nil), fields...)
	sort.Strings(sorted)
	if cmd.Annotations == nil {
		cmd.Annotations = map[string]string{}
	}
	cmd.Annotations[jsonFieldsAnnotation] = strings.Join(sorted, ",")

	_ = cmd.RegisterFlagCompletionFunc("json", func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return sorted, cobra.ShellCompDirectiveNoSpace
	})

	prev := cmd.PreRunE
	cmd.PreRunE = func(c *cobra.Command, args []string) error {
		if prev != nil {
			if err := prev(c, args); err != nil {
				return err
			}
		}
		e, err := checkJSONFlags(c.Flags(), sorted)
		if err != nil {
			return err
		}
		*exp = e
		return nil
	}

	prevErr := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(c *cobra.Command, err error) error {
		if c == cmd && err.Error() == "flag needs an argument: --json" {
			var b strings.Builder
			b.WriteString("Specify one or more comma-separated fields for `--json`:")
			for _, f := range sorted {
				b.WriteString("\n  ")
				b.WriteString(f)
			}
			return errors.New(b.String())
		}
		if prevErr != nil {
			err = prevErr(c, err)
		}
		var fe *FlagError
		if errors.As(err, &fe) {
			return err
		}
		return &FlagError{Err: err}
	})
}

// JSONFields returns the fields registered with AddJSONFlags.
func JSONFields(cmd *cobra.Command) []string {
	v := cmd.Annotations[jsonFieldsAnnotation]
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

func checkJSONFlags(f *pflag.FlagSet, valid []string) (*Exporter, error) {
	jsonFlag := f.Lookup("json")
	jqFlag := f.Lookup("jq")
	tplFlag := f.Lookup("template")
	if !jsonFlag.Changed {
		if jqFlag.Changed {
			return nil, &FlagError{Err: errors.New("cannot use `--jq` without specifying `--json`")}
		}
		if tplFlag.Changed {
			return nil, &FlagError{Err: errors.New("cannot use `--template` without specifying `--json`")}
		}
		return nil, nil
	}
	if jqFlag.Changed && tplFlag.Changed {
		return nil, &FlagError{Err: errors.New("cannot use `--jq` and `--template` at the same time")}
	}
	fields, _ := f.GetStringSlice("json")
	for _, fl := range fields {
		if !slices.Contains(valid, fl) {
			var b strings.Builder
			fmt.Fprintf(&b, "Unknown JSON field: %q\nAvailable fields:", fl)
			for _, v := range valid {
				b.WriteString("\n  ")
				b.WriteString(v)
			}
			return nil, &FlagError{Err: errors.New(b.String())}
		}
	}
	jqExpr, _ := f.GetString("jq")
	tpl, _ := f.GetString("template")
	return &Exporter{Fields: fields, JQ: jqExpr, Template: tpl}, nil
}

// Write prints data (a value made of maps, slices and scalars) as JSON,
// filtered with --jq or formatted with --template.
func (e *Exporter) Write(o *IO, data any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(data); err != nil {
		return err
	}
	switch {
	case e.JQ != "":
		if o.IsTTY {
			return jq.EvaluateFormatted(&buf, o.Out, e.JQ, "  ", o.Color)
		}
		return jq.Evaluate(&buf, o.Out, e.JQ)
	case e.Template != "":
		t := template.New(o.Out, o.Width, o.Color)
		if err := t.Parse(e.Template); err != nil {
			return err
		}
		if err := t.Execute(&buf); err != nil {
			return err
		}
		return t.Flush()
	default:
		return jsonpretty.Format(o.Out, &buf, "  ", o.Color)
	}
}

// Select returns the requested fields of obj.
func (e *Exporter) Select(obj map[string]any) map[string]any {
	res := make(map[string]any, len(e.Fields))
	for _, f := range e.Fields {
		res[f] = obj[f]
	}
	return res
}

// Wants reports whether field was requested.
func (e *Exporter) Wants(field string) bool {
	return e != nil && slices.Contains(e.Fields, field)
}

// FlagError is a usage error; the usage is printed after it.
type FlagError struct{ Err error }

func (e *FlagError) Error() string { return e.Err.Error() }
func (e *FlagError) Unwrap() error { return e.Err }

// FlagErrorf creates a FlagError.
func FlagErrorf(format string, args ...any) error {
	return &FlagError{Err: fmt.Errorf(format, args...)}
}
