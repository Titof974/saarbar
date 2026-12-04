package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/canarytech-io/saarbar/internal/logging"
	"github.com/canarytech-io/saarbar/internal/sbom"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/versions"
)

// BranchRef names a branch in an answer that lists branches rather than describes them.
type BranchRef struct {
	Repository string `json:"repository"`
	Branch     string `json:"branch"`
}

// InventoryAnswer is where a package is installed across the branches the server holds.
type InventoryAnswer struct {
	Usages []store.Usage `json:"usages"`
	// Uninventoried are the branches the answer says nothing about: never checked
	// successfully, or last checked before the inventory was recorded.
	Uninventoried []BranchRef `json:"uninventoried"`
}

// inventoryQuery reads the query of an inventory search from the URL.
func inventoryQuery(r *http.Request) (store.PackageQuery, versions.Range, error) {
	v := r.URL.Query()
	source, err := sourceOf(r)
	if err != nil {
		return store.PackageQuery{}, versions.Range{}, err
	}
	q := store.PackageQuery{
		Name:      normalise(v.Get("package")),
		Ecosystem: normalise(v.Get("ecosystem")),
		Source:    source,
	}
	if q.Name == "" {
		return q, versions.Range{}, errors.New("name the package: ?package=<name>")
	}
	if raw := v.Get("contains"); raw != "" {
		if q.Contains, err = strconv.ParseBool(raw); err != nil {
			return q, versions.Range{}, errors.New("contains is neither true nor false")
		}
	}
	return q, versions.Range{
		Introduced: normalise(v.Get("introduced")),
		Fixed:      normalise(v.Get("fixed")),
	}, nil
}

// searchInventory answers where the packages a query selects are installed, keeping those
// whose version lies in the range.  A version the range cannot be compared with is kept
// and marked, since leaving it out would claim the branch is not affected.
func (s *Server) searchInventory(scope store.Scope, q store.PackageQuery, in versions.Range) (InventoryAnswer, error) {
	usages, err := s.Store.Usages(scope, q)
	if err != nil {
		return InventoryAnswer{}, err
	}
	kept := []store.Usage{}
	for _, u := range usages {
		ok, err := in.Contains(u.Ecosystem, u.Version)
		if err != nil {
			u.Undetermined, ok = true, true
		}
		if ok {
			kept = append(kept, u)
		}
	}
	missing, err := s.Store.Uninventoried(scope, q.Source)
	if err != nil {
		return InventoryAnswer{}, err
	}
	refs := []BranchRef{}
	for _, b := range missing {
		refs = append(refs, BranchRef{Repository: b.Repository, Branch: b.Name})
	}
	return InventoryAnswer{Usages: kept, Uninventoried: refs}, nil
}

// handleInventory answers where a package is installed: GET /v1/inventory.
func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request) {
	q, in, err := inventoryQuery(r)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	answer, err := s.searchInventory(callerOf(r).scope(), q, in)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, answer)
}

// handleCheckPackages answers the inventory of one check.
func (s *Server) handleCheckPackages(w http.ResponseWriter, r *http.Request) {
	_, check, ok := s.checkOf(w, r)
	if !ok {
		return
	}
	inventoried, err := s.Store.HasInventory(check.ID)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	packages, err := s.Store.Packages(check.ID)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if packages == nil {
		packages = []store.Package{}
	}
	s.writeTagged(w, r, map[string]any{
		"check": check, "inventoried": inventoried, "packages": packages})
}

// handleCheckSBOM answers a check as a CycloneDX software bill of materials: the repository
// at the commit checked, its packages and its vulnerabilities, with what the repository's
// VEX and configuration say of them.  Only a succeeded check has an inventory to describe.
// With format=spdx it is an SPDX 2.3 document instead, of the same packages.
func (s *Server) handleCheckSBOM(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format != "" && format != sbom.CycloneDX && format != sbom.SPDX {
		s.fail(w, http.StatusBadRequest, fmt.Errorf("format %q is neither %q nor %q", format, sbom.CycloneDX, sbom.SPDX))
		return
	}
	b, check, ok := s.checkOf(w, r)
	if !ok {
		return
	}
	if check.Status != store.StatusSucceeded {
		s.fail(w, http.StatusConflict, fmt.Errorf("check %d %s: only a succeeded check has an inventory", check.ID, check.Status))
		return
	}
	packages, err := s.Store.Packages(check.ID)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	findings, err := s.Store.Findings(check.ID, "")
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	subject := sbom.Subject{Repository: b.Repository, RepoURL: b.RepoURL, Branch: b.Name,
		Check: check, Tool: logging.Version}
	var document any = sbom.Write(subject, packages, findings)
	kind, ext := sbom.MediaType, "cdx.json"
	if format == sbom.SPDX {
		document = sbom.WriteSPDX(subject, document.(sbom.BOM))
		kind, ext = sbom.SPDXMediaType, "spdx.json"
	}
	name := fmt.Sprintf("%s-%s-%d.%s", b.Repository, strings.ReplaceAll(b.Name, "/", "-"), check.ID, ext)
	w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=%q", name))
	w.Header().Set("Content-Type", kind)
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(document)
}
