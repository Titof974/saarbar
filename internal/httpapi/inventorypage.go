package httpapi

import (
	"cmp"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/versions"
)

type inventoryView struct {
	Query      store.PackageQuery
	Range      versions.Range
	Ecosystems []string
	// Searched is set once a package is named; the page opens on the form alone.
	Searched bool
	Answer   InventoryAnswer
	// Packages is the answer's usages by package and version.
	Packages []installedPackage
	// Spreads, before a search, are the packages installed in the most versions, a place
	// to start.
	Spreads []store.Spread
	Error   string
	pageHead
}

// handleInventoryDashboard answers where a package is installed, as GET /v1/inventory
// does, in a page.
func (s *Server) handleInventoryDashboard(w http.ResponseWriter, r *http.Request) {
	view := inventoryView{pageHead: s.pageHead()}
	ecosystems, err := s.Store.InventoryEcosystems()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	view.Ecosystems = ecosystems
	q, in, err := inventoryQuery(r)
	view.Query, view.Range = q, in
	switch {
	case q.Name == "" && r.URL.Query().Get("package") == "":
		// Nothing asked yet: the packages installed in the most versions.
		if view.Spreads, err = s.Store.Spreads(callerOf(r).scope(), spreadsShown); err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
	case err != nil:
		view.Error = err.Error()
	default:
		view.Searched = true
		if view.Answer, err = s.searchInventory(callerOf(r).scope(), q, in); err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		view.Packages = packagesOf(view.Answer.Usages)
	}
	s.render(w, r, "inventory.html", view)
}

// spreadsShown is how many packages the page lists before a search.
const spreadsShown = 12

// installedPackage is a package an inventory search found, and the versions of it the
// branches install, the latest first.
type installedPackage struct {
	Ecosystem, Name string
	Versions        []installedVersion
	Branches        int
}

// installedVersion is a version of a package and where it is installed.
type installedVersion struct {
	Version string
	Usages  []store.Usage
}

// packagesOf groups the usages an inventory search found by package, in the order of
// their names, and each package's by version.
func packagesOf(usages []store.Usage) []installedPackage {
	var out []installedPackage
	at := map[[2]string]int{}
	for _, u := range usages {
		key := [2]string{u.Ecosystem, u.Name}
		i, ok := at[key]
		if !ok {
			i = len(out)
			at[key] = i
			out = append(out, installedPackage{Ecosystem: u.Ecosystem, Name: u.Name})
		}
		p := &out[i]
		p.Branches++
		j := slices.IndexFunc(p.Versions, func(v installedVersion) bool { return v.Version == u.Version })
		if j < 0 {
			p.Versions = append(p.Versions, installedVersion{Version: u.Version})
			j = len(p.Versions) - 1
		}
		p.Versions[j].Usages = append(p.Versions[j].Usages, u)
	}
	slices.SortStableFunc(out, func(a, b installedPackage) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Ecosystem, b.Ecosystem))
	})
	for _, p := range out {
		slices.SortStableFunc(p.Versions, func(a, b installedVersion) int { return -naturalCompare(a.Version, b.Version) })
	}
	return out
}

// naturalCompare orders two versions part by part, numerically where both parts are
// numbers: near enough to show the latest first, whatever the ecosystem.
func naturalCompare(a, b string) int {
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '+' || r == '_' || r == '~' })
	}
	pa, pb := split(a), split(b)
	for i := 0; i < min(len(pa), len(pb)); i++ {
		x, errx := strconv.Atoi(pa[i])
		y, erry := strconv.Atoi(pb[i])
		if errx == nil && erry == nil {
			if c := cmp.Compare(x, y); c != 0 {
				return c
			}
			continue
		}
		if c := strings.Compare(pa[i], pb[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(pa), len(pb))
}
