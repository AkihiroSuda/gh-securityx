package ghsa

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"
)

type frontMatter struct {
	GHSAID    string   `yaml:"ghsa_id"`
	State     string   `yaml:"state"`
	Severity  *string  `yaml:"severity"`
	CVSSScore *float64 `yaml:"cvss_score"`
	CWEIDs    []string `yaml:"cwe_ids"`
	Packages  []string `yaml:"packages"`
	CVEID     *string  `yaml:"cve_id"`
	CreatedAt string   `yaml:"created_at"`
	UpdatedAt string   `yaml:"updated_at"`
	URL       string   `yaml:"url"`
}

// FrontMatter renders the YAML front matter block of advisory.md, including
// the "---" delimiters.
func (a *Advisory) FrontMatter() string {
	fm := frontMatter{
		GHSAID:    a.GHSAID,
		State:     a.State,
		Severity:  a.Severity,
		CVSSScore: a.CVSSScore(),
		CWEIDs:    nonNil(a.CWEIDs),
		Packages:  nonNil(a.Packages()),
		CVEID:     a.CVEID,
		CreatedAt: formatTime(a.CreatedAt),
		UpdatedAt: formatTime(a.UpdatedAt),
		URL:       a.HTMLURL,
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	_ = enc.Encode(fm)
	_ = enc.Close()
	return "---\n" + buf.String() + "---\n"
}

// Markdown renders advisory.md: front matter, the summary as a heading, and
// the description.
func (a *Advisory) Markdown() string {
	var b strings.Builder
	b.WriteString(a.FrontMatter())
	b.WriteString("\n# ")
	b.WriteString(oneLine(a.Summary))
	b.WriteString("\n")
	if d := strings.TrimSpace(normalizeNewlines(a.DescriptionString())); d != "" {
		b.WriteString("\n")
		b.WriteString(d)
		b.WriteString("\n")
	}
	return b.String()
}

// CommentsMarkdown renders comments.md: the thread, oldest first.
func CommentsMarkdown(ghsaID string, cs []*Comment) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Comments on %s\n", ghsaID)
	if len(cs) == 0 {
		b.WriteString("\nNo comments.\n")
		return b.String()
	}
	for i, c := range cs {
		if i > 0 {
			b.WriteString("\n---\n")
		}
		fmt.Fprintf(&b, "\n## @%s", c.Login())
		if c.AuthorAssociation != "" && c.AuthorAssociation != "NONE" {
			fmt.Fprintf(&b, " (%s)", strings.ToLower(c.AuthorAssociation))
		}
		fmt.Fprintf(&b, " — %s", formatTime(c.CreatedAt))
		if !c.UpdatedAt.IsZero() && !c.UpdatedAt.Equal(c.CreatedAt) {
			fmt.Fprintf(&b, " (edited %s)", formatTime(c.UpdatedAt))
		}
		b.WriteString("\n")
		if body := strings.TrimSpace(normalizeNewlines(c.Body)); body != "" {
			b.WriteString("\n")
			b.WriteString(body)
			b.WriteString("\n")
		}
	}
	return b.String()
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func normalizeNewlines(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}
