// Package fixtures generates synthetic advisories and comments for tests.
// Nothing here comes from a real repository.
package fixtures

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"time"
)

// Base is the reference time of the synthetic data.
var Base = time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

const alphabet = "23456789cfghjmpqrvwx"

// ID returns a deterministic synthetic GHSA ID.
func ID(seed int) string {
	b := make([]byte, 12)
	x := uint32(seed)*2654435761 + 12345
	for i := range b {
		b[i] = alphabet[x%uint32(len(alphabet))]
		x = x*1103515245 + 12345
	}
	return fmt.Sprintf("GHSA-%s-%s-%s", b[0:4], b[4:8], b[8:12])
}

// Advisory returns a synthetic advisory object. Fields vary with i so that
// every view facet is exercised.
func Advisory(host, owner, repo string, i int) map[string]any {
	states := []string{"triage", "draft", "published", "closed", "withdrawn"}
	sevs := []any{"critical", "high", "medium", "low", nil}
	people := []string{"alice", "bob", "carol", "Dave.Example"}
	creditTypes := []string{"reporter", "finder", "coordinator", "remediation_developer"}
	id := ID(i*7919 + int(nameHash(owner+"/"+repo)%100000))
	state := states[i%len(states)]
	created := Base.Add(-time.Duration(i*11) * 24 * time.Hour).Add(time.Duration(i) * time.Hour)
	updated := created.Add(time.Duration(i%4) * time.Hour)
	var cve any
	if i%3 == 0 {
		cve = fmt.Sprintf("CVE-2026-%05d", 1000+i+int(nameHash(owner+"/"+repo)%500)*20)
	}
	if i == 4 || i == 5 {
		// Two advisories sharing a CVE exercise name collisions.
		cve = "CVE-2026-09999"
	}
	var cwes []string
	if i%4 != 1 {
		cwes = []string{fmt.Sprintf("CWE-%d", 20+i%5)}
	}
	var vulns []any
	switch i % 5 {
	case 0:
		// no package
	case 1:
		vulns = []any{map[string]any{"package": map[string]any{"ecosystem": "go", "name": "example.com/" + repo}, "vulnerable_version_range": "< 1.2.3", "patched_versions": "1.2.3", "vulnerable_functions": []any{}}}
	case 2:
		vulns = []any{map[string]any{"package": map[string]any{"ecosystem": "npm", "name": repo}, "vulnerable_version_range": "<= 2.0.0", "patched_versions": nil, "vulnerable_functions": []any{}}}
	case 3:
		vulns = []any{map[string]any{"package": nil, "vulnerable_version_range": nil, "patched_versions": nil, "vulnerable_functions": nil}}
	case 4:
		vulns = []any{
			map[string]any{"package": map[string]any{"ecosystem": "pip", "name": repo}, "vulnerable_version_range": "< 3", "patched_versions": "3.0.0", "vulnerable_functions": []any{}},
			map[string]any{"package": map[string]any{"ecosystem": "pip", "name": repo + "-extra"}, "vulnerable_version_range": "< 3", "patched_versions": "", "vulnerable_functions": []any{}},
		}
	}
	p1 := people[i%len(people)]
	p2 := people[(i+1)%len(people)]
	credits := []any{map[string]any{"login": p1, "type": creditTypes[i%len(creditTypes)]}}
	creditsDetailed := []any{map[string]any{"user": user(p1), "type": creditTypes[i%len(creditTypes)], "state": "accepted"}}
	var collabs []any
	if i%2 == 0 {
		collabs = []any{user(p2)}
	}
	htmlURL := fmt.Sprintf("https://%s/%s/%s/security/advisories/%s", host, owner, repo, id)
	apiURL := fmt.Sprintf("https://api.%s/repos/%s/%s/security-advisories/%s", host, owner, repo, id)
	sev := sevs[i%len(sevs)]
	var cvss any
	if sev != nil {
		cvss = map[string]any{"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "score": 5.0 + float64(i%5)}
	}
	var publishedAt, closedAt any
	switch state {
	case "published":
		publishedAt = updated.Format(time.RFC3339)
	case "closed":
		closedAt = updated.Format(time.RFC3339)
	}
	return map[string]any{
		"ghsa_id":             id,
		"cve_id":              cve,
		"url":                 apiURL,
		"html_url":            htmlURL,
		"summary":             fmt.Sprintf("Synthetic issue %d in %s/%s", i, owner, repo),
		"description":         fmt.Sprintf("### Impact\nSynthetic description %d.\n\n### Patches\nNone.", i),
		"severity":            sev,
		"author":              user(p1),
		"publisher":           nil,
		"identifiers":         []any{map[string]any{"type": "GHSA", "value": id}},
		"state":               state,
		"created_at":          created.Format(time.RFC3339),
		"updated_at":          updated.Format(time.RFC3339),
		"published_at":        publishedAt,
		"closed_at":           closedAt,
		"withdrawn_at":        nil,
		"submission":          map[string]any{"accepted": i%2 == 0},
		"vulnerabilities":     vulns,
		"cvss":                cvss,
		"cvss_severities":     nil,
		"cwes":                nil,
		"cwe_ids":             cwes,
		"credits":             credits,
		"credits_detailed":    creditsDetailed,
		"collaborating_users": collabs,
		"collaborating_teams": nil,
		"private_fork":        nil,
		"comments":            0,
	}
}

func nameHash(s string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return h.Sum32()
}

func user(login string) map[string]any {
	return map[string]any{"login": login, "id": len(login), "type": "User"}
}

// Comment returns a synthetic comment.
func Comment(host, owner, repo, ghsaID string, id int64, login string, created time.Time, body string) map[string]any {
	return map[string]any{
		"id":                 id,
		"node_id":            fmt.Sprintf("C_%d", id),
		"url":                fmt.Sprintf("https://api.%s/repos/%s/%s/security-advisories/%s/comments/%d", host, owner, repo, ghsaID, id),
		"html_url":           fmt.Sprintf("https://%s/%s/%s/security/advisories/%s#comment-%d", host, owner, repo, ghsaID, id),
		"advisory_url":       fmt.Sprintf("https://api.%s/repos/%s/%s/security-advisories/%s", host, owner, repo, ghsaID),
		"body":               body,
		"user":               user(login),
		"created_at":         created.Format(time.RFC3339),
		"updated_at":         created.Format(time.RFC3339),
		"author_association": "COLLABORATOR",
	}
}

// MustJSON marshals v.
func MustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
