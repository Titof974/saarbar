package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// MaxListed bounds how many tags are read of one image: an image pushed by every commit of a
// pipeline holds tens of thousands, which no watch follows one by one.
const MaxListed = 10000

// maxPages bounds how many pages of tags are read of one image: a registry giving a few tags
// a page reaches MaxListed well within it, and one whose pages never end is stopped there.
const maxPages = 1000

// Tags lists the tags of an image, page by page as the registry gives them.  It reports
// whether the list stops at MaxListed.  A page that names no list of tags, where an image
// with none gives an empty one, is an error: taken as no tags, it would have every branch of
// the watch deleted.
func (c *Client) Tags(ctx context.Context, ref Reference) ([]string, bool, error) {
	var tags []string
	next := "/v2/" + ref.Repository + "/tags/list?n=1000"
	read := map[string]bool{}
	for next != "" {
		if read[next] {
			return nil, false, fmt.Errorf("the registry gives %s again as the next page of the tags of %s", next, ref.Name())
		}
		if len(read) == maxPages {
			return nil, false, fmt.Errorf("the registry gives more than %d pages of the tags of %s", maxPages, ref.Name())
		}
		read[next] = true
		res, err := c.get(ctx, ref, http.MethodGet, next, "application/json")
		if err != nil {
			return nil, false, err
		}
		var page struct {
			Tags *[]string `json:"tags"`
		}
		err = json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(&page)
		link := res.Header.Get("Link")
		drain(res)
		if err != nil {
			return nil, false, fmt.Errorf("reading the tags of %s: %w", ref.Name(), err)
		}
		if page.Tags == nil {
			return nil, false, fmt.Errorf("the registry gave no list of tags for %s", ref.Name())
		}
		for _, t := range *page.Tags {
			if ValidTag(t) {
				tags = append(tags, t)
			}
		}
		if len(tags) >= MaxListed {
			return tags[:MaxListed], true, nil
		}
		if next, err = nextPage(link); err != nil {
			return nil, false, err
		}
	}
	return tags, false, nil
}

// nextPage reads the path of the next page from a Link header, <...>; rel="next", none when
// there is none.  Only a path on the same registry is followed.
func nextPage(link string) (string, error) {
	if link == "" {
		return "", nil
	}
	target, rest, ok := strings.Cut(strings.TrimSpace(link), ">")
	if !ok || !strings.HasPrefix(target, "<") || !strings.Contains(rest, `rel="next"`) {
		return "", nil
	}
	u, err := url.Parse(strings.TrimPrefix(target, "<"))
	if err != nil || u.Host != "" || !strings.HasPrefix(u.Path, "/v2/") {
		return "", fmt.Errorf("the registry's next page %q is not on the registry", target)
	}
	return u.RequestURI(), nil
}
