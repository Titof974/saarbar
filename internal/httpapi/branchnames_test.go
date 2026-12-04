package httpapi

import (
	"net/http"
	"testing"
)

// A branch name reaches git, so one git would not take, or would read for an option, is
// refused where a caller gives it: by a pipeline asking for a check, and from the dashboard.
func TestABranchNameGitWouldNotTakeIsRefused(t *testing.T) {
	ts, _, _ := requestServer(t)
	for _, branch := range []string{"--upload-pack=touch x", "-x", "a..b", "a b"} {
		res, body := postCheck(t, ts, "ci-token",
			`{"repository":"git@github.com:acme/widgets.git","branch":"`+branch+`"}`)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("a check of %q = %d %v", branch, res.StatusCode, body)
		}
	}

	org, s := orgServer(t, org{})
	if res, body := post(t, org, `{"repository":"widgets","branches":["main","--upload-pack=touch x"]}`); res.StatusCode != http.StatusBadRequest {
		t.Errorf("adding a name git would read for an option = %d %v", res.StatusCode, body)
	}
	if _, err := s.FindBranch("widgets", "main"); err == nil {
		t.Error("a refused request still added its other branches")
	}
}
