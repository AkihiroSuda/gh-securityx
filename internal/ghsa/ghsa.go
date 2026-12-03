// Package ghsa defines repository security advisory and comment types, and
// parses GHSA IDs and advisory URLs.
package ghsa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/cli/go-gh/v2/pkg/asciisanitizer"
	"golang.org/x/text/transform"
)

// States that an advisory can be in.
const (
	StateTriage    = "triage"
	StateDraft     = "draft"
	StatePublished = "published"
	StateClosed    = "closed"
	StateWithdrawn = "withdrawn"
)

// AllStates lists every advisory state, in the order used for display.
var AllStates = []string{StateTriage, StateDraft, StatePublished, StateClosed, StateWithdrawn}

// APIFilterStates are the states that the API accepts as a `state` filter.
var APIFilterStates = []string{StateTriage, StateDraft, StatePublished, StateClosed}

// Severities lists the severities, most severe first.
var Severities = []string{"critical", "high", "medium", "low"}

// User is the subset of a GitHub user object that the extension uses.
type User struct {
	Login string `json:"login"`
}

// Package identifies an affected package.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

// Vulnerability is one affected product of an advisory.
type Vulnerability struct {
	Package                *Package `json:"package"`
	VulnerableVersionRange *string  `json:"vulnerable_version_range"`
	PatchedVersions        *string  `json:"patched_versions"`
}

// Credit is an entry of `credits`.
type Credit struct {
	Login string `json:"login"`
	Type  string `json:"type"`
}

// CreditDetailed is an entry of `credits_detailed`.
type CreditDetailed struct {
	User  User   `json:"user"`
	Type  string `json:"type"`
	State string `json:"state"`
}

// CVSS holds a vector and score.
type CVSS struct {
	VectorString *string  `json:"vector_string"`
	Score        *float64 `json:"score"`
}

// Advisory is a repository security advisory. Raw keeps the API response
// exactly as received; the typed fields are decoded from it.
type Advisory struct {
	GHSAID          string          `json:"ghsa_id"`
	CVEID           *string         `json:"cve_id"`
	URL             string          `json:"url"`
	HTMLURL         string          `json:"html_url"`
	Summary         string          `json:"summary"`
	Description     *string         `json:"description"`
	Severity        *string         `json:"severity"`
	Author          *User           `json:"author"`
	State           string          `json:"state"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
	PublishedAt     *time.Time      `json:"published_at"`
	ClosedAt        *time.Time      `json:"closed_at"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	CVSS            *CVSS           `json:"cvss"`
	CVSSSeverities  *struct {
		V3 *CVSS `json:"cvss_v3"`
		V4 *CVSS `json:"cvss_v4"`
	} `json:"cvss_severities"`
	CWEIDs             []string         `json:"cwe_ids"`
	Credits            []Credit         `json:"credits"`
	CreditsDetailed    []CreditDetailed `json:"credits_detailed"`
	CollaboratingUsers []User           `json:"collaborating_users"`
	// Comments is the comment count that the API returns (undocumented).
	Comments *int `json:"comments"`

	Raw json.RawMessage `json:"-"`
}

// Sanitize replaces C0 and C1 control characters in JSON data (such as the
// escape character, written as \u001b) with inert text, so that advisory and
// comment text can't inject terminal escape sequences. go-gh does this for
// JSON API responses; doing it here also covers other responses and data
// read back from the mirror.
func Sanitize(raw []byte) ([]byte, error) {
	out, _, err := transform.Bytes(&asciisanitizer.Sanitizer{JSON: true}, raw)
	return out, err
}

// ParseAdvisory sanitizes and decodes one advisory, and keeps the sanitized
// bytes.
func ParseAdvisory(raw []byte) (*Advisory, error) {
	raw, err := Sanitize(raw)
	if err != nil {
		return nil, err
	}
	var a Advisory
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, err
	}
	if !IsID(a.GHSAID) {
		return nil, fmt.Errorf("invalid ghsa_id %q in API response", a.GHSAID)
	}
	a.Raw = append(json.RawMessage(nil), raw...)
	return &a, nil
}

// ParseAdvisories decodes a JSON array of advisories.
func ParseAdvisories(raw []byte) ([]*Advisory, error) {
	raw, err := Sanitize(raw)
	if err != nil {
		return nil, err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	res := make([]*Advisory, 0, len(items))
	for _, it := range items {
		a, err := ParseAdvisory(it)
		if err != nil {
			return nil, err
		}
		res = append(res, a)
	}
	return res, nil
}

// SeverityString returns the severity, or "" when unset.
func (a *Advisory) SeverityString() string {
	if a.Severity == nil {
		return ""
	}
	return *a.Severity
}

// CVEString returns the CVE ID, or "" when unset.
func (a *Advisory) CVEString() string {
	if a.CVEID == nil {
		return ""
	}
	return *a.CVEID
}

// DescriptionString returns the description, or "" when unset.
func (a *Advisory) DescriptionString() string {
	if a.Description == nil {
		return ""
	}
	return *a.Description
}

// CVSSScore returns the CVSS score, if any.
// It prefers `cvss`, then `cvss_severities.cvss_v4`, then `cvss_v3`.
func (a *Advisory) CVSSScore() *float64 {
	if a.CVSS != nil && a.CVSS.Score != nil {
		return a.CVSS.Score
	}
	if s := a.CVSSSeverities; s != nil {
		if s.V4 != nil && s.V4.Score != nil {
			return s.V4.Score
		}
		if s.V3 != nil && s.V3.Score != nil {
			return s.V3.Score
		}
	}
	return nil
}

// CommentCount returns the comment count reported by the API, or -1.
func (a *Advisory) CommentCount() int {
	if a.Comments == nil {
		return -1
	}
	return *a.Comments
}

// Person is a login and a role on an advisory.
type Person struct {
	Login string
	Role  string
}

// RoleCollaborator is the role of a user in `collaborating_users`.
const RoleCollaborator = "collaborator"

// People returns every login involved in the advisory with its roles:
// each credit type, and "collaborator". The result is sorted and has no
// duplicates.
func (a *Advisory) People() []Person {
	seen := map[Person]bool{}
	add := func(login, role string) {
		if login == "" || role == "" {
			return
		}
		seen[Person{Login: login, Role: role}] = true
	}
	for _, c := range a.CreditsDetailed {
		add(c.User.Login, c.Type)
	}
	for _, c := range a.Credits {
		add(c.Login, c.Type)
	}
	for _, u := range a.CollaboratingUsers {
		add(u.Login, RoleCollaborator)
	}
	res := make([]Person, 0, len(seen))
	for p := range seen {
		res = append(res, p)
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Login != res[j].Login {
			return res[i].Login < res[j].Login
		}
		return res[i].Role < res[j].Role
	})
	return res
}

// Packages returns "ecosystem/name" for each affected package.
func (a *Advisory) Packages() []string {
	var res []string
	for _, v := range a.Vulnerabilities {
		if v.Package == nil {
			continue
		}
		s := v.Package.Name
		if v.Package.Ecosystem != "" {
			s = v.Package.Ecosystem + "/" + s
		}
		res = append(res, s)
	}
	return res
}

// ContentHash returns a hash of the advisory's canonical JSON form, so that
// formatting differences of the API response don't count as changes. The
// comment count is left out: comments are tracked separately.
func (a *Advisory) ContentHash() string {
	return CanonicalHash(a.Raw, "comments")
}

// CanonicalHash hashes JSON after normalizing it. Top-level keys in omit are
// ignored.
func CanonicalHash(raw []byte, omit ...string) string {
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	b := raw
	if err := d.Decode(&v); err == nil {
		if m, ok := v.(map[string]any); ok {
			for _, k := range omit {
				delete(m, k)
			}
		}
		if nb, err := json.Marshal(v); err == nil {
			b = nb
		}
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Comment is a comment on an advisory.
type Comment struct {
	ID                int64     `json:"id"`
	Body              string    `json:"body"`
	User              *User     `json:"user"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
	HTMLURL           string    `json:"html_url"`
	AuthorAssociation string    `json:"author_association"`

	Raw json.RawMessage `json:"-"`
}

// Login returns the comment author's login, or "ghost".
func (c *Comment) Login() string {
	if c.User == nil || c.User.Login == "" {
		return "ghost"
	}
	return c.User.Login
}

// ParseComments sanitizes and decodes a JSON array of comments.
func ParseComments(raw []byte) ([]*Comment, error) {
	raw, err := Sanitize(raw)
	if err != nil {
		return nil, err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	res := make([]*Comment, 0, len(items))
	for _, it := range items {
		var c Comment
		if err := json.Unmarshal(it, &c); err != nil {
			return nil, err
		}
		c.Raw = append(json.RawMessage(nil), it...)
		res = append(res, &c)
	}
	return res, nil
}

// MergeComments merges incoming comments into existing ones by ID (incoming
// wins) and sorts the result oldest first.
func MergeComments(existing, incoming []*Comment) []*Comment {
	byID := map[int64]*Comment{}
	for _, c := range existing {
		byID[c.ID] = c
	}
	for _, c := range incoming {
		byID[c.ID] = c
	}
	res := make([]*Comment, 0, len(byID))
	for _, c := range byID {
		res = append(res, c)
	}
	SortComments(res)
	return res
}

// SortComments sorts comments oldest first, by ID on ties.
func SortComments(cs []*Comment) {
	sort.Slice(cs, func(i, j int) bool {
		if !cs[i].CreatedAt.Equal(cs[j].CreatedAt) {
			return cs[i].CreatedAt.Before(cs[j].CreatedAt)
		}
		return cs[i].ID < cs[j].ID
	})
}

// MarshalComments encodes comments as an indented JSON array of their raw
// objects.
func MarshalComments(cs []*Comment) ([]byte, error) {
	raws := make([]json.RawMessage, 0, len(cs))
	for _, c := range cs {
		raws = append(raws, c.Raw)
	}
	return MarshalIndent(raws)
}

// MarshalIndent encodes v as indented JSON with a trailing newline, without
// escaping HTML characters.
func MarshalIndent(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var (
	nameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	hostRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?$`)
)

// ValidOwner reports whether s is a valid user or organization name. Like
// ValidRepo, it rejects anything that isn't safe as a path component.
func ValidOwner(s string) bool { return ValidRepo(s) }

// ValidRepo reports whether s is a valid repository name. "." and ".." are
// rejected, so a name can always be used as a path component.
func ValidRepo(s string) bool { return nameRE.MatchString(s) && s != "." && s != ".." }

// ValidHost reports whether s is a plausible host name (with optional port)
// that is safe to use as a path component.
func ValidHost(s string) bool { return hostRE.MatchString(s) && !strings.Contains(s, "..") }

var idRE = regexp.MustCompile(`^GHSA(-[0-9a-z]{4}){3}$`)

// IsID reports whether s is a well-formed, normalized GHSA ID.
func IsID(s string) bool {
	return idRE.MatchString(s)
}

// NormalizeID returns the GHSA ID in canonical case ("GHSA-" + lowercase).
func NormalizeID(s string) (string, bool) {
	if len(s) < 5 || !strings.EqualFold(s[:5], "GHSA-") {
		return "", false
	}
	id := "GHSA-" + strings.ToLower(s[5:])
	return id, IsID(id)
}

// Ref is a parsed GHSA argument.
type Ref struct {
	ID string
	// Host, Owner and Repo are set when the argument was a URL.
	Host  string
	Owner string
	Repo  string
}

// ParseRef parses a GHSA ID or an advisory URL such as
// https://github.com/OWNER/REPO/security/advisories/GHSA-xxxx-xxxx-xxxx.
func ParseRef(arg string) (Ref, error) {
	if id, ok := NormalizeID(arg); ok {
		return Ref{ID: id}, nil
	}
	u, err := url.Parse(arg)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return Ref{}, fmt.Errorf("invalid advisory %q: expected a GHSA ID or an advisory URL", arg)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) == 5 && parts[2] == "security" && parts[3] == "advisories" && ValidOwner(parts[0]) && ValidRepo(parts[1]) {
		if id, ok := NormalizeID(parts[4]); ok {
			return Ref{ID: id, Host: strings.ToLower(u.Hostname()), Owner: parts[0], Repo: parts[1]}, nil
		}
	}
	return Ref{}, fmt.Errorf("invalid advisory URL %q: expected https://HOST/OWNER/REPO/security/advisories/GHSA-xxxx-xxxx-xxxx", arg)
}

// RepoFromHTMLURL extracts host, owner and repo from an advisory's html_url.
func RepoFromHTMLURL(s string) (host, owner, repo string, err error) {
	r, err := ParseRef(s)
	if err != nil {
		return "", "", "", err
	}
	if r.Owner == "" {
		return "", "", "", fmt.Errorf("no repository in %q", s)
	}
	return r.Host, r.Owner, r.Repo, nil
}
