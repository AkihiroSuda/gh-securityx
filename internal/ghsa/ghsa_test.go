package ghsa

import (
	"strings"
	"testing"
	"time"
)

func TestParseRef(t *testing.T) {
	cases := []struct {
		in      string
		want    Ref
		wantErr bool
	}{
		{in: "GHSA-abcd-2345-wxyz", want: Ref{ID: "GHSA-abcd-2345-wxyz"}},
		{in: "ghsa-ABCD-2345-WXYZ", want: Ref{ID: "GHSA-abcd-2345-wxyz"}},
		{in: "https://github.com/octo/demo/security/advisories/GHSA-abcd-2345-wxyz", want: Ref{ID: "GHSA-abcd-2345-wxyz", Host: "github.com", Owner: "octo", Repo: "demo"}},
		{in: "https://ghes.example.com/octo/demo/security/advisories/GHSA-abcd-2345-wxyz/", want: Ref{ID: "GHSA-abcd-2345-wxyz", Host: "ghes.example.com", Owner: "octo", Repo: "demo"}},
		{in: "GHSA-abcd-2345", wantErr: true},
		{in: "https://github.com/octo/demo/issues/1", wantErr: true},
		{in: "CVE-2026-0001", wantErr: true},
		{in: "", wantErr: true},
		{in: "https://github.com/../../security/advisories/GHSA-abcd-2345-wxyz", wantErr: true},
		{in: "https://github.com/%2e%2e/x/security/advisories/GHSA-abcd-2345-wxyz", wantErr: true},
		{in: "https://github.com/a%2Fb/x/security/advisories/GHSA-abcd-2345-wxyz", wantErr: true},
		{in: "https://github.com/./x/security/advisories/GHSA-abcd-2345-wxyz", wantErr: true},
	}
	for _, c := range cases {
		got, err := ParseRef(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("%q: expected an error, got %+v", c.in, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%q: got %+v, %v; want %+v", c.in, got, err, c.want)
		}
	}
}

func TestMergeComments(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	old, _ := ParseComments([]byte(`[{"id":2,"body":"b","created_at":"2026-01-02T00:00:00Z"},{"id":1,"body":"a","created_at":"2026-01-01T00:00:00Z"}]`))
	inc, _ := ParseComments([]byte(`[{"id":2,"body":"b (edited)","created_at":"2026-01-02T00:00:00Z"},{"id":3,"body":"c","created_at":"2026-01-03T00:00:00Z"}]`))
	got := MergeComments(old, inc)
	if len(got) != 3 || got[0].ID != 1 || got[1].Body != "b (edited)" || got[2].ID != 3 {
		t.Fatalf("unexpected merge result")
	}
	if !got[0].CreatedAt.Equal(t0) {
		t.Fatal(got[0].CreatedAt)
	}
	md := CommentsMarkdown("GHSA-aaaa-bbbb-cccc", got)
	if strings.Index(md, "\na\n") > strings.Index(md, "\nc\n") {
		t.Fatalf("comments not oldest first:\n%s", md)
	}
}

func TestMarkdownFrontMatter(t *testing.T) {
	a, err := ParseAdvisory([]byte(`{"ghsa_id":"GHSA-aaaa-bbbb-cccc","state":"draft","severity":"high","summary":"Heap overflow\nin parser","description":"Line 1\r\nLine 2","cve_id":null,"cwe_ids":["CWE-122"],"cvss":{"vector_string":"CVSS:3.1/AV:N","score":8.1},"vulnerabilities":[{"package":{"ecosystem":"go","name":"example.com/demo"},"patched_versions":null}],"created_at":"2026-03-04T05:06:07Z","updated_at":"2026-03-05T05:06:07Z","html_url":"https://github.com/octo/demo/security/advisories/GHSA-aaaa-bbbb-cccc"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := `---
ghsa_id: GHSA-aaaa-bbbb-cccc
state: draft
severity: high
cvss_score: 8.1
cwe_ids:
  - CWE-122
packages:
  - go/example.com/demo
cve_id: null
created_at: "2026-03-04T05:06:07Z"
updated_at: "2026-03-05T05:06:07Z"
url: https://github.com/octo/demo/security/advisories/GHSA-aaaa-bbbb-cccc
---

# Heap overflow in parser

Line 1
Line 2
`
	if got := a.Markdown(); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestPeople(t *testing.T) {
	a, err := ParseAdvisory([]byte(`{"ghsa_id":"GHSA-aaaa-bbbb-cccc","credits":[{"login":"alice","type":"reporter"}],"credits_detailed":[{"user":{"login":"alice"},"type":"reporter","state":"accepted"},{"user":{"login":"bob"},"type":"remediation_developer","state":"pending"}],"collaborating_users":[{"login":"alice"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := a.People()
	want := []Person{{"alice", "collaborator"}, {"alice", "reporter"}, {"bob", "remediation_developer"}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v", got)
		}
	}
}

func TestContentHashIgnoresFormatting(t *testing.T) {
	a := CanonicalHash([]byte(`{"b":1,"a":[1,2]}`))
	b := CanonicalHash([]byte("{\n  \"a\": [1, 2],\n  \"b\": 1\n}"))
	if a != b {
		t.Fatal("hash depends on formatting")
	}
}

func TestParseSanitizesControlCharacters(t *testing.T) {
	// OSC 52 (clipboard write), a CSI sequence, BEL and a C1 CSI.
	raw := []byte(`{"ghsa_id":"GHSA-aaaa-bbbb-cccc","summary":"x\u001b]52;c;ZXZpbA==\u0007y\u001b[2Jz\u009b31m","description":"d\u001b]8;;https://evil.example\u001b\\link"}`)
	a, err := ParseAdvisory(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{a.Summary, a.DescriptionString(), string(a.Raw), a.Markdown()} {
		if strings.ContainsAny(s, "\x1b\x07\u009b") {
			t.Fatalf("control characters survived: %q", s)
		}
	}
	cs, err := ParseComments([]byte(`[{"id":1,"body":"\u001b[31mred","user":{"login":"a"}}]`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(cs[0].Body, 0x1b) || strings.ContainsRune(string(cs[0].Raw), 0x1b) {
		t.Fatalf("comment not sanitized: %q", cs[0].Body)
	}
}
