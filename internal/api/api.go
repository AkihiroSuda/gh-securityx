// Package api is a read-only GitHub REST client for repository security
// advisories. Authentication, hosts and Enterprise Server support come from
// go-gh; every request other than GET is rejected before it leaves the
// process.
package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	ghapi "github.com/cli/go-gh/v2/pkg/api"
	"github.com/cli/go-gh/v2/pkg/auth"
)

// ErrMethodNotAllowed is returned for any request whose method is not GET.
var ErrMethodNotAllowed = errors.New("gh-securityx is read-only: refusing a non-GET request")

// getOnlyTransport rejects every method except GET.
type getOnlyTransport struct {
	next http.RoundTripper
}

func (t getOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, fmt.Errorf("%w (%s %s)", ErrMethodNotAllowed, req.Method, req.URL.Redacted())
	}
	return t.next.RoundTrip(req)
}

// GetOnly wraps rt so that only GET requests reach it.
func GetOnly(rt http.RoundTripper) http.RoundTripper {
	if rt == nil {
		rt = http.DefaultTransport
	}
	return getOnlyTransport{next: rt}
}

// debugTransport logs method, URL, status and duration. It never logs
// headers or bodies.
type debugTransport struct {
	next http.RoundTripper
	w    io.Writer
	mu   *sync.Mutex
}

func (t debugTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	start := time.Now()
	resp, err := t.next.RoundTrip(req)
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		fmt.Fprintf(t.w, "* Request %s %s failed: %v\n", req.Method, req.URL.Redacted(), err)
		return resp, err
	}
	fmt.Fprintf(t.w, "* Request %s %s: %s (%s)\n", req.Method, req.URL.Redacted(), resp.Status, time.Since(start).Round(time.Millisecond))
	if strings.Contains(os.Getenv("GH_DEBUG"), "api") {
		for _, h := range []string{"ETag", "Link", "X-RateLimit-Remaining", "X-RateLimit-Reset", "Retry-After", "X-OAuth-Scopes", "X-Accepted-OAuth-Scopes", "X-GitHub-Request-Id"} {
			if v := resp.Header.Get(h); v != "" {
				fmt.Fprintf(t.w, "  < %s: %q\n", h, v)
			}
		}
		fmt.Fprintf(t.w, "  > Authorization: [REDACTED]\n")
	}
	return resp, err
}

func debugEnabled() bool {
	switch os.Getenv("GH_DEBUG") {
	case "", "0", "false", "no":
		return false
	}
	return true
}

// Options configures a Client.
type Options struct {
	// Host is the GitHub host, e.g. "github.com".
	Host string
	// BaseURL overrides the REST API base URL (tests).
	BaseURL string
	// AuthToken overrides the token lookup (tests).
	AuthToken string
	// Transport overrides the base transport (tests).
	Transport http.RoundTripper
	// Log receives debug output; defaults to stderr when GH_DEBUG is set.
	Log io.Writer
	// Sleep replaces time.Sleep-with-context (tests).
	Sleep func(ctx context.Context, d time.Duration) error
	// Now replaces time.Now (tests).
	Now func() time.Time
	// MaxRetries bounds rate-limit retries; default 5.
	MaxRetries int
	// OnWait is called before sleeping for a rate limit.
	OnWait func(d time.Duration, reason string)
}

// Client is a GET-only REST client.
type Client struct {
	host       string
	baseURL    string
	http       *http.Client
	sleep      func(ctx context.Context, d time.Duration) error
	now        func() time.Time
	maxRetries int
	onWait     func(d time.Duration, reason string)
}

// New creates a client for opts.Host using gh's authentication.
func New(opts Options) (*Client, error) {
	host := opts.Host
	if host == "" {
		host, _ = auth.DefaultHost()
	}
	host = auth.NormalizeHostname(host)
	gopts := ghapi.ClientOptions{
		Host:         host,
		AuthToken:    opts.AuthToken,
		Transport:    opts.Transport,
		LogIgnoreEnv: true, // go-gh's verbose logger prints request headers
	}
	hc, err := ghapi.NewHTTPClient(gopts)
	if err != nil {
		if strings.Contains(err.Error(), "authentication token not found") {
			return nil, &AuthError{Host: host, Err: err}
		}
		return nil, err
	}
	rt := hc.Transport
	logw := opts.Log
	if logw == nil && debugEnabled() {
		logw = os.Stderr
	}
	if logw != nil {
		rt = debugTransport{next: rt, w: logw, mu: &sync.Mutex{}}
	}
	hc.Transport = GetOnly(rt)

	c := &Client{
		host:       host,
		baseURL:    opts.BaseURL,
		http:       hc,
		sleep:      opts.Sleep,
		now:        opts.Now,
		maxRetries: opts.MaxRetries,
		onWait:     opts.OnWait,
	}
	if c.baseURL == "" {
		c.baseURL = RESTBaseURL(host)
	}
	if !strings.HasSuffix(c.baseURL, "/") {
		c.baseURL += "/"
	}
	if c.sleep == nil {
		c.sleep = sleepCtx
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.maxRetries == 0 {
		c.maxRetries = 5
	}
	return c, nil
}

// Host returns the GitHub host of the client.
func (c *Client) Host() string { return c.host }

// RESTBaseURL returns the REST API prefix for host.
func RESTBaseURL(host string) string {
	switch {
	case host == "github.com":
		return "https://api.github.com/"
	case host == "github.localhost":
		return "http://api.github.localhost/"
	case auth.IsTenancy(host):
		return "https://api." + host + "/"
	default:
		return "https://" + host + "/api/v3/"
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Response is the result of a GET.
type Response struct {
	StatusCode  int
	Body        []byte
	ETag        string
	NextURL     string
	NotModified bool
	Header      http.Header
}

// AuthError means the request needs (different) authentication. It maps to
// exit code 4.
type AuthError struct {
	Host   string
	Scopes string
	Err    error
}

func (e *AuthError) Error() string {
	var b strings.Builder
	if e.Err != nil {
		b.WriteString(e.Err.Error())
	} else {
		b.WriteString("authentication required")
	}
	if e.Scopes != "" {
		fmt.Fprintf(&b, "\nThis request requires the %s scope. To request it, run:  gh auth refresh -h %s -s %s", quoteList(e.Scopes), e.Host, firstScope(e.Scopes))
	} else {
		fmt.Fprintf(&b, "\nTo authenticate, run:  gh auth login -h %s", e.Host)
	}
	return b.String()
}

func (e *AuthError) Unwrap() error { return e.Err }

func quoteList(s string) string {
	var parts []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, "'"+p+"'")
		}
	}
	return strings.Join(parts, " or ")
}

func firstScope(s string) string {
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			return p
		}
	}
	return s
}

// URL resolves a path (or absolute URL) against the base URL.
func (c *Client) URL(pathOrURL string) string {
	if strings.HasPrefix(pathOrURL, "https://") || strings.HasPrefix(pathOrURL, "http://") {
		return pathOrURL
	}
	return c.baseURL + strings.TrimPrefix(pathOrURL, "/")
}

// Get performs a GET, optionally conditional on etag. It backs off on
// primary and secondary rate limits. A 304 is reported through
// Response.NotModified, not as an error.
func (c *Client) Get(ctx context.Context, pathOrURL, etag string) (*Response, error) {
	u := c.URL(pathOrURL)
	if err := c.checkSameHost(u); err != nil {
		return nil, err
	}
	var attempt int
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBodySize+1))
		_ = resp.Body.Close()
		if rerr != nil {
			return nil, rerr
		}
		if len(body) > maxBodySize {
			return nil, fmt.Errorf("response from %s is larger than %d bytes", req.URL.Redacted(), maxBodySize)
		}
		res := &Response{
			StatusCode: resp.StatusCode,
			Body:       body,
			ETag:       resp.Header.Get("ETag"),
			NextURL:    NextLink(resp.Header.Get("Link")),
			Header:     resp.Header,
		}
		switch {
		case resp.StatusCode == http.StatusNotModified:
			res.NotModified = true
			if res.ETag == "" {
				res.ETag = etag
			}
			return res, nil
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			return res, nil
		}
		if wait, reason, ok := c.rateLimitWait(resp, body, attempt); ok && attempt < c.maxRetries && wait <= maxWait {
			attempt++
			if c.onWait != nil {
				c.onWait(wait, reason)
			}
			if err := c.sleep(ctx, wait); err != nil {
				return nil, err
			}
			continue
		}
		return nil, c.toError(resp, body)
	}
}

func (c *Client) checkSameHost(u string) error {
	pu, err := url.Parse(u)
	if err != nil {
		return err
	}
	bu, err := url.Parse(c.baseURL)
	if err != nil {
		return err
	}
	if !strings.EqualFold(pu.Host, bu.Host) || !strings.EqualFold(pu.Scheme, bu.Scheme) {
		return fmt.Errorf("refusing to follow a URL on another host or scheme: %s", pu.Redacted())
	}
	return nil
}

// Limits that keep a misbehaving server from exhausting memory or time.
const (
	maxBodySize = 64 << 20
	maxPages    = 10000
	maxWait     = time.Hour
)

var secondaryRE = regexp.MustCompile(`(?i)secondary rate limit|abuse`)

// rateLimitWait decides whether a response is a rate limit, and how long to
// wait before retrying.
func (c *Client) rateLimitWait(resp *http.Response, body []byte, attempt int) (time.Duration, string, bool) {
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusTooManyRequests {
		return 0, "", false
	}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(ra)); err == nil && secs >= 0 {
			return time.Duration(secs)*time.Second + time.Second, "rate limit (retry-after)", true
		}
	}
	if resp.Header.Get("X-RateLimit-Remaining") == "0" {
		if reset, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			d := time.Unix(reset, 0).Sub(c.now()) + time.Second
			if d < time.Second {
				d = time.Second
			}
			return d, "primary rate limit", true
		}
		return time.Minute, "primary rate limit", true
	}
	if resp.StatusCode == http.StatusTooManyRequests || secondaryRE.Match(body) {
		// Exponential backoff starting at one minute, as GitHub recommends.
		return time.Minute << attempt, "secondary rate limit", true
	}
	return 0, "", false
}

func (c *Client) toError(resp *http.Response, body []byte) error {
	resp.Body = io.NopCloser(strings.NewReader(string(body)))
	herr := ghapi.HandleHTTPError(resp)
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return &AuthError{Host: c.host, Err: herr}
	case http.StatusForbidden, http.StatusNotFound:
		accepted := resp.Header.Get("X-Accepted-OAuth-Scopes")
		have := resp.Header.Get("X-OAuth-Scopes")
		if accepted != "" && !scopesSatisfied(have, accepted) {
			return &AuthError{Host: c.host, Scopes: accepted, Err: herr}
		}
	}
	return herr
}

// scopesSatisfied reports whether any accepted scope is present in have.
// Parent scopes ("repo") satisfy their children ("repo:status").
func scopesSatisfied(have, accepted string) bool {
	set := map[string]bool{}
	for _, s := range strings.Split(have, ",") {
		set[strings.TrimSpace(s)] = true
	}
	for _, a := range strings.Split(accepted, ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if set[a] {
			return true
		}
		if i := strings.Index(a, ":"); i > 0 && set[a[:i]] {
			return true
		}
		if strings.HasPrefix(a, "repository_advisories") && set["repo"] {
			return true
		}
	}
	return false
}

var linkRE = regexp.MustCompile(`<([^>]+)>\s*;\s*rel="([^"]+)"`)

// NextLink extracts the rel="next" URL from a Link header.
func NextLink(link string) string {
	for _, m := range linkRE.FindAllStringSubmatch(link, -1) {
		for _, rel := range strings.Fields(m[2]) {
			if rel == "next" {
				return m[1]
			}
		}
	}
	return ""
}

// Page is one page of a paginated listing.
type Page struct {
	Body []byte
}

// Paginate fetches path and follows rel="next" links. Only the first
// request is conditional on etag; when it returns 304, notModified is true
// and fn is never called. The returned ETag is the first page's.
func (c *Client) Paginate(ctx context.Context, path, etag string, fn func(body []byte) (more bool, err error)) (newETag string, notModified bool, err error) {
	next := path
	first := true
	seen := map[string]bool{}
	for next != "" {
		if seen[next] || len(seen) >= maxPages {
			return "", false, fmt.Errorf("pagination did not end after %d pages (at %s)", len(seen), next)
		}
		seen[next] = true
		cond := ""
		if first {
			cond = etag
		}
		res, err := c.Get(ctx, next, cond)
		if err != nil {
			return "", false, err
		}
		if first {
			newETag = res.ETag
			if res.NotModified {
				return newETag, true, nil
			}
			first = false
		}
		more, err := fn(res.Body)
		if err != nil {
			return "", false, err
		}
		if !more {
			break
		}
		next = res.NextURL
	}
	return newETag, false, nil
}

// IsNotFound reports whether err is an HTTP 404.
func IsNotFound(err error) bool {
	var herr *ghapi.HTTPError
	return errors.As(err, &herr) && herr.StatusCode == http.StatusNotFound
}
