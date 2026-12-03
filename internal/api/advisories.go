package api

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/AkihiroSuda/gh-securityx/internal/ghsa"
)

// ListQuery selects advisories of a repository or an organization.
type ListQuery struct {
	Owner string
	// Repo is empty for an organization listing.
	Repo string
	// State is one API filter state, or "" for every state.
	State string
	// Sort is "created", "updated" or "published"; default "updated".
	Sort string
	// Limit stops after this many advisories (0: no limit).
	Limit int
}

// Path returns the request path of the first page.
func (q ListQuery) Path() string {
	v := url.Values{}
	v.Set("per_page", "100")
	if q.Limit > 0 && q.Limit < 100 {
		v.Set("per_page", fmt.Sprint(q.Limit))
	}
	sort := q.Sort
	if sort == "" {
		sort = "updated"
	}
	v.Set("sort", sort)
	v.Set("direction", "desc")
	if q.State != "" {
		v.Set("state", q.State)
	}
	if q.Repo == "" {
		return fmt.Sprintf("orgs/%s/security-advisories?%s", url.PathEscape(q.Owner), v.Encode())
	}
	return fmt.Sprintf("repos/%s/%s/security-advisories?%s", url.PathEscape(q.Owner), url.PathEscape(q.Repo), v.Encode())
}

// ListAdvisories lists advisories. When etag matches, notModified is true
// and the advisory list is nil.
func (c *Client) ListAdvisories(ctx context.Context, q ListQuery, etag string) (advs []*ghsa.Advisory, newETag string, notModified bool, err error) {
	newETag, notModified, err = c.Paginate(ctx, q.Path(), etag, func(body []byte) (bool, error) {
		page, err := ghsa.ParseAdvisories(body)
		if err != nil {
			return false, fmt.Errorf("decoding advisories: %w", err)
		}
		advs = append(advs, page...)
		if q.Limit > 0 && len(advs) >= q.Limit {
			advs = advs[:q.Limit]
			return false, nil
		}
		return len(page) > 0, nil
	})
	if err != nil {
		return nil, "", false, err
	}
	return advs, newETag, notModified, nil
}

// GetAdvisory fetches one advisory.
func (c *Client) GetAdvisory(ctx context.Context, owner, repo, id string) (*ghsa.Advisory, error) {
	res, err := c.Get(ctx, fmt.Sprintf("repos/%s/%s/security-advisories/%s", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(id)), "")
	if err != nil {
		return nil, err
	}
	return ghsa.ParseAdvisory(res.Body)
}

// ListComments fetches the comments of an advisory updated at or after
// since (zero: all). When etag matches, notModified is true.
func (c *Client) ListComments(ctx context.Context, owner, repo, id string, since time.Time, etag string) (comments []*ghsa.Comment, newETag string, notModified bool, err error) {
	v := url.Values{}
	v.Set("per_page", "100")
	if !since.IsZero() {
		v.Set("since", since.UTC().Format(time.RFC3339))
	}
	path := fmt.Sprintf("repos/%s/%s/security-advisories/%s/comments?%s", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(id), v.Encode())
	newETag, notModified, err = c.Paginate(ctx, path, etag, func(body []byte) (bool, error) {
		page, err := ghsa.ParseComments(body)
		if err != nil {
			return false, fmt.Errorf("decoding comments: %w", err)
		}
		comments = append(comments, page...)
		return len(page) > 0, nil
	})
	if err != nil {
		return nil, "", false, err
	}
	return comments, newETag, notModified, nil
}
