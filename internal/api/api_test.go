package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestClient(t *testing.T, h http.Handler) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(Options{
		Host:      "127.0.0.1",
		BaseURL:   srv.URL + "/",
		AuthToken: "test-token",
		Sleep:     func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, srv
}

func TestGetOnlyTransportRejectsMutations(t *testing.T) {
	var hits atomic.Int32
	c, srv := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	for _, m := range []string{http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete, http.MethodHead, http.MethodOptions, "PROPFIND"} {
		req, err := http.NewRequest(m, srv.URL+"/repos/o/r/security-advisories", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.http.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatalf("%s: expected an error", m)
		}
		if !errors.Is(err, ErrMethodNotAllowed) {
			t.Fatalf("%s: unexpected error %v", m, err)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("server received %d non-GET requests", n)
	}
	// GET goes through.
	if _, err := c.Get(context.Background(), "repos/o/r/security-advisories", ""); err != nil {
		t.Fatal(err)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("expected 1 request, got %d", n)
	}
}

func TestGetOnlyWrapsBareTransport(t *testing.T) {
	var called bool
	rt := GetOnly(roundTripFunc(func(*http.Request) (*http.Response, error) {
		called = true
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
	}))
	req, _ := http.NewRequest(http.MethodPost, "https://api.github.com/x", nil)
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrMethodNotAllowed) {
		t.Fatalf("got %v", err)
	}
	if called {
		t.Fatal("inner transport was called for POST")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConditionalRequest(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "token test-token" {
			t.Errorf("Authorization = %q", got)
		}
		if r.Header.Get("If-None-Match") == `W/"abc"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `W/"abc"`)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, "[]")
	}))
	ctx := context.Background()
	res, err := c.Get(ctx, "x", "")
	if err != nil || res.NotModified || res.ETag != `W/"abc"` {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	res, err = c.Get(ctx, "x", `W/"abc"`)
	if err != nil || !res.NotModified || res.ETag != `W/"abc"` {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestPaginationAndRateLimit(t *testing.T) {
	var calls atomic.Int32
	var srvURL string
	c, srv := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case n == 1:
			// primary rate limit
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", fmt.Sprint(time.Now().Add(2*time.Second).Unix()))
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"message":"API rate limit exceeded"}`)
		case r.URL.Query().Get("after") == "":
			w.Header().Set("ETag", `"p1"`)
			w.Header().Set("Link", fmt.Sprintf(`<%s/repos/o/r/security-advisories?after=X>; rel="next"`, srvURL))
			fmt.Fprint(w, `[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","state":"triage","summary":"one"}]`)
		case n == 3:
			// secondary rate limit
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"message":"You have exceeded a secondary rate limit"}`)
		default:
			fmt.Fprint(w, `[{"ghsa_id":"GHSA-dddd-eeee-ffff","state":"draft","summary":"two"}]`)
		}
	}))
	srvURL = srv.URL
	var waits []string
	c.onWait = func(_ time.Duration, reason string) { waits = append(waits, reason) }
	advs, etag, nm, err := c.ListAdvisories(context.Background(), ListQuery{Owner: "o", Repo: "r"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if nm || etag != `"p1"` || len(advs) != 2 || advs[1].GHSAID != "GHSA-dddd-eeee-ffff" {
		t.Fatalf("nm=%v etag=%q advs=%d", nm, etag, len(advs))
	}
	if len(waits) != 2 {
		t.Fatalf("waits = %v", waits)
	}
}

func TestPaginationRefusesOtherHost(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Link", `<https://evil.example.com/x>; rel="next"`)
		fmt.Fprint(w, `[{"ghsa_id":"GHSA-aaaa-bbbb-cccc"}]`)
	}))
	_, _, _, err := c.ListAdvisories(context.Background(), ListQuery{Owner: "o", Repo: "r"}, "")
	if err == nil || !strings.Contains(err.Error(), "another host") {
		t.Fatalf("err = %v", err)
	}
}

func TestScopeError(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-OAuth-Scopes", "read:org")
		w.Header().Set("X-Accepted-OAuth-Scopes", "repo, repository_advisories:read")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"message":"Not Found"}`)
	}))
	_, err := c.Get(context.Background(), "x", "")
	var aerr *AuthError
	if !errors.As(err, &aerr) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "gh auth refresh -h 127.0.0.1 -s repo") {
		t.Fatalf("missing hint: %v", err)
	}
}

func TestDebugLogRedactsAuthorization(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "[]")
	}))
	defer srv.Close()
	t.Setenv("GH_DEBUG", "api")
	var log strings.Builder
	c, err := New(Options{Host: "github.com", BaseURL: srv.URL, AuthToken: "s3cr3t-token", Log: &log})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), "x", ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log.String(), "s3cr3t-token") {
		t.Fatalf("token leaked into debug log:\n%s", log.String())
	}
	if !strings.Contains(log.String(), "GET") {
		t.Fatalf("expected a request line:\n%s", log.String())
	}
}

func TestNextLink(t *testing.T) {
	h := `<https://api.github.com/x?page=2>; rel="next", <https://api.github.com/x?page=5>; rel="last"`
	if got := NextLink(h); got != "https://api.github.com/x?page=2" {
		t.Fatal(got)
	}
	if got := NextLink(`<https://api.github.com/x?page=5>; rel="last"`); got != "" {
		t.Fatal(got)
	}
}

func TestRESTBaseURL(t *testing.T) {
	for host, want := range map[string]string{
		"github.com":         "https://api.github.com/",
		"example.ghe.com":    "https://api.example.ghe.com/",
		"ghes.example.local": "https://ghes.example.local/api/v3/",
	} {
		if got := RESTBaseURL(host); got != want {
			t.Errorf("%s: got %s want %s", host, got, want)
		}
	}
}

func TestPaginationRefusesSchemeDowngradeAndLoops(t *testing.T) {
	var srvURL string
	c, srv := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("loop") != "" {
			w.Header().Set("Link", "<"+srvURL+"/x?loop=1>; rel=\"next\"")
		} else {
			w.Header().Set("Link", "<"+strings.Replace(srvURL, "http://", "https://", 1)+"/x>; rel=\"next\"")
		}
		fmt.Fprint(w, `[{"ghsa_id":"GHSA-aaaa-bbbb-cccc"}]`)
	}))
	srvURL = srv.URL
	more := func([]byte) (bool, error) { return true, nil }
	if _, _, err := c.Paginate(context.Background(), "x", "", more); err == nil || !strings.Contains(err.Error(), "another host or scheme") {
		t.Fatalf("scheme change: err = %v", err)
	}
	if _, _, err := c.Paginate(context.Background(), "x?loop=1", "", more); err == nil || !strings.Contains(err.Error(), "did not end") {
		t.Fatalf("loop: err = %v", err)
	}
}

func TestRefusesHugeRetryAfter(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "999999999")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	waited := false
	c.onWait = func(time.Duration, string) { waited = true }
	if _, err := c.Get(context.Background(), "x", ""); err == nil || waited {
		t.Fatalf("err = %v, waited = %v", err, waited)
	}
}
