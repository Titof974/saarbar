package articles

import (
	"context"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

func TestAffects(t *testing.T) {
	u := func(ecosystem, version string) store.Usage {
		return store.Usage{Package: store.Package{Ecosystem: ecosystem, Name: "lodash", Version: version}}
	}
	cases := []struct {
		name              string
		p                 store.ArticlePackage
		u                 store.Usage
		hit, undetermined bool
	}{
		{"no version given", store.ArticlePackage{}, u("npm", "1.0.0"), true, true},
		{"below the fix", store.ArticlePackage{Fixed: "4.17.21"}, u("npm", "4.17.20"), true, false},
		{"at the fix", store.ArticlePackage{Fixed: "4.17.21"}, u("npm", "4.17.21"), false, false},
		{"before the introduction", store.ArticlePackage{Introduced: "2.0.0", Fixed: "2.0.1"}, u("npm", "1.9.0"), false, false},
		{"within the range", store.ArticlePackage{Introduced: "2.0.0", Fixed: "2.0.1"}, u("npm", "2.0.0"), true, false},
		{"at the last affected", store.ArticlePackage{LastAffected: "3.1.0"}, u("npm", "3.1.0"), true, false},
		{"past the last affected", store.ArticlePackage{LastAffected: "3.1.0"}, u("npm", "3.1.1"), false, false},
		{"listed", store.ArticlePackage{Versions: []string{"5.0.0"}}, u("npm", "5.0.0"), true, false},
		{"not listed", store.ArticlePackage{Versions: []string{"5.0.0"}}, u("npm", "5.0.1"), false, false},
		{"incomparable", store.ArticlePackage{Fixed: "4.17.21"}, u("npm", "not a version"), true, true},
	}
	for _, c := range cases {
		hit, undetermined := affects(c.p, c.u)
		if hit != c.hit || undetermined != c.undetermined {
			t.Errorf("%s: affects = %v, %v; want %v, %v", c.name, hit, undetermined, c.hit, c.undetermined)
		}
	}
}

func TestADisabledBranchIsNotMatched(t *testing.T) {
	w, s, f, x, rec := setup(t)
	ctx := context.Background()
	w.Poll(ctx)
	b, _ := s.FindBranch("shop", "main")
	if err := s.SetBranchDisabled(b.ID, true); err != nil {
		t.Fatal(err)
	}
	f.add("1", "lodash flaw", "lodash is affected.", time.Now())
	x.answers["lodash flaw"] = store.Extraction{Vulnerability: true,
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash"}}}
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if matches, _ := s.ArticleMatches(store.Everywhere, store.ArticleMatchQuery{}); len(matches) != 0 || len(rec.calls) != 0 {
		t.Errorf("a disabled branch was matched: %d matches, %d notifications", len(matches), len(rec.calls))
	}
}
