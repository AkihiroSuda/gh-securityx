package fixtures

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Server is a fake GitHub REST API serving synthetic repository advisories.
type Server struct {
	*httptest.Server

	mu         sync.Mutex
	advisories map[string][]map[string]any // "owner/repo" -> advisories
	comments   map[string][]map[string]any // ghsa_id -> comments
	requests   []Request
	PageSize   int
}

// Request is a logged request.
type Request struct {
	Method      string
	Path        string
	Query       string
	Conditional bool
	Status      int
}

// NewServer starts a fake API server.
func NewServer() *Server {
	s := &Server{advisories: map[string][]map[string]any{}, comments: map[string][]map[string]any{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// Host returns the server's host:port.
func (s *Server) Host() string {
	return strings.TrimPrefix(s.URL, "http://")
}

// AddAdvisory adds or replaces an advisory of owner/repo.
func (s *Server) AddAdvisory(owner, repo string, a map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := owner + "/" + repo
	for i, x := range s.advisories[k] {
		if x["ghsa_id"] == a["ghsa_id"] {
			s.advisories[k][i] = a
			return
		}
	}
	s.advisories[k] = append(s.advisories[k], a)
}

// RemoveAdvisory deletes an advisory.
func (s *Server) RemoveAdvisory(owner, repo, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := owner + "/" + repo
	var rest []map[string]any
	for _, x := range s.advisories[k] {
		if x["ghsa_id"] != id {
			rest = append(rest, x)
		}
	}
	s.advisories[k] = rest
}

// Advisory returns an advisory by ID.
func (s *Server) Advisory(id string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, as := range s.advisories {
		for _, a := range as {
			if a["ghsa_id"] == id {
				return a
			}
		}
	}
	return nil
}

// AddComment adds a comment and bumps the advisory's comment count.
func (s *Server) AddComment(id string, c map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.comments[id] = append(s.comments[id], c)
	for _, as := range s.advisories {
		for _, a := range as {
			if a["ghsa_id"] == id {
				a["comments"] = len(s.comments[id])
			}
		}
	}
}

// Requests returns and clears the request log.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.requests
	s.requests = nil
	return r
}

func (s *Server) log(r *http.Request, status int) {
	s.requests = append(s.requests, Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Conditional: r.Header.Get("If-None-Match") != "", Status: status})
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method != http.MethodGet {
		s.log(r, http.StatusMethodNotAllowed)
		http.Error(w, "read-only fake", http.StatusMethodNotAllowed)
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case len(parts) == 4 && parts[0] == "repos" && parts[3] == "security-advisories":
		s.list(w, r, s.advisories[parts[1]+"/"+parts[2]])
	case len(parts) == 3 && parts[0] == "orgs" && parts[2] == "security-advisories":
		var all []map[string]any
		for k, as := range s.advisories {
			if strings.HasPrefix(k, parts[1]+"/") {
				all = append(all, as...)
			}
		}
		s.list(w, r, all)
	case len(parts) == 5 && parts[0] == "repos" && parts[3] == "security-advisories":
		for _, a := range s.advisories[parts[1]+"/"+parts[2]] {
			if a["ghsa_id"] == parts[4] {
				s.respond(w, r, a, "")
				return
			}
		}
		s.notFound(w, r)
	case len(parts) == 6 && parts[0] == "repos" && parts[5] == "comments":
		s.listComments(w, r, parts[4])
	default:
		s.notFound(w, r)
	}
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.log(r, http.StatusNotFound)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	fmt.Fprint(w, `{"message":"Not Found"}`)
}

func (s *Server) list(w http.ResponseWriter, r *http.Request, as []map[string]any) {
	q := r.URL.Query()
	var sel []map[string]any
	for _, a := range as {
		if st := q.Get("state"); st != "" && a["state"] != st {
			continue
		}
		sel = append(sel, a)
	}
	sortKey := q.Get("sort")
	if sortKey == "" {
		sortKey = "created"
	}
	field := sortKey + "_at"
	sort.SliceStable(sel, func(i, j int) bool {
		a, _ := sel[i][field].(string)
		b, _ := sel[j][field].(string)
		if a != b {
			if q.Get("direction") == "asc" {
				return a < b
			}
			return a > b
		}
		return sel[i]["ghsa_id"].(string) < sel[j]["ghsa_id"].(string)
	})
	per := 30
	if p, err := strconv.Atoi(q.Get("per_page")); err == nil && p > 0 {
		per = p
	}
	if s.PageSize > 0 && s.PageSize < per {
		per = s.PageSize
	}
	off := 0
	if a := q.Get("after"); a != "" {
		off, _ = strconv.Atoi(a)
	}
	end := min(off+per, len(sel))
	page := []map[string]any{}
	if off < len(sel) {
		page = sel[off:end]
	}
	link := ""
	if end < len(sel) {
		q.Set("after", strconv.Itoa(end))
		link = fmt.Sprintf(`<%s%s?%s>; rel="next"`, s.URL, r.URL.Path, q.Encode())
	}
	s.respond(w, r, page, link)
}

func (s *Server) listComments(w http.ResponseWriter, r *http.Request, id string) {
	q := r.URL.Query()
	var sel []map[string]any
	var since time.Time
	if v := q.Get("since"); v != "" {
		since, _ = time.Parse(time.RFC3339, v)
	}
	for _, c := range s.comments[id] {
		u, _ := time.Parse(time.RFC3339, c["updated_at"].(string))
		if !since.IsZero() && u.Before(since) {
			continue
		}
		sel = append(sel, c)
	}
	per := 30
	if p, err := strconv.Atoi(q.Get("per_page")); err == nil && p > 0 {
		per = p
	}
	if s.PageSize > 0 && s.PageSize < per {
		per = s.PageSize
	}
	pg := 1
	if p, err := strconv.Atoi(q.Get("page")); err == nil && p > 0 {
		pg = p
	}
	off := (pg - 1) * per
	end := min(off+per, len(sel))
	page := []map[string]any{}
	if off < len(sel) {
		page = sel[off:end]
	}
	link := ""
	if end < len(sel) {
		q.Set("page", strconv.Itoa(pg+1))
		link = fmt.Sprintf(`<%s%s?%s>; rel="next"`, s.URL, r.URL.Path, q.Encode())
	}
	s.respond(w, r, page, link)
}

func (s *Server) respond(w http.ResponseWriter, r *http.Request, v any, link string) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(append(b, link...))
	etag := `W/"` + hex.EncodeToString(sum[:16]) + `"`
	w.Header().Set("ETag", etag)
	if link != "" {
		w.Header().Set("Link", link)
	}
	if r.Header.Get("If-None-Match") == etag {
		s.log(r, http.StatusNotModified)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	s.log(r, http.StatusOK)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(b)
}
