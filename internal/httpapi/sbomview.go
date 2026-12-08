package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/canarytech-io/saarbar/internal/logging"
	"github.com/canarytech-io/saarbar/internal/sbom"
	"github.com/canarytech-io/saarbar/internal/store"
)

// checkBOM is the CycloneDX document of a succeeded check: its packages and what it found.
func (s *Server) checkBOM(b store.Branch, check store.Check) (sbom.BOM, []store.Finding, error) {
	packages, err := s.Store.Packages(check.ID)
	if err != nil {
		return sbom.BOM{}, nil, err
	}
	findings, err := s.Store.Findings(check.ID, "")
	if err != nil {
		return sbom.BOM{}, nil, err
	}
	subject := sbom.Subject{Repository: b.Repository, RepoURL: b.RepoURL, Branch: b.Name, Check: check, Tool: logging.Version}
	return sbom.Write(subject, packages, findings), findings, nil
}

// handleCheckSBOMContents answers what a check's SBOM holds, read as the SBOM page draws
// it, with what the check found on each component: GET
// /v1/vulns/{repository}/{branch}/checks/{id}/sbom/contents.
func (s *Server) handleCheckSBOMContents(w http.ResponseWriter, r *http.Request) {
	b, check, ok := s.checkOf(w, r)
	if !ok {
		return
	}
	if check.Status != store.StatusSucceeded {
		s.fail(w, http.StatusConflict, fmt.Errorf("check %d %s: only a succeeded check has an SBOM", check.ID, check.Status))
		return
	}
	bom, findings, err := s.checkBOM(b, check)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	// The document is read back as any SBOM is, so that the page has one shape to draw
	// whichever SBOM it shows.
	raw, err := json.Marshal(bom)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	contents, err := sbom.ReadContents(raw)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	contents.Join(findings)
	writeJSON(w, http.StatusOK, contents)
}

// handleSBOMContents answers what the SBOM a subject is checked from holds, with what its
// latest succeeded check found on each component: GET
// /v1/vulns/{repository}/{branch}/sbom/contents.
func (s *Server) handleSBOMContents(w http.ResponseWriter, r *http.Request) {
	b, doc, ok := s.sbomSubject(w, r, true, store.PermRead)
	if !ok {
		return
	}
	contents, err := sbom.ReadContents(doc.Body)
	if err != nil {
		// It was read when it was uploaded; one that no longer reads is the server's fault.
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	latest, err := s.Store.LatestSucceeded(b.ID)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if latest != 0 {
		findings, err := s.Store.Findings(latest, "")
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		contents.Join(findings)
	}
	writeJSON(w, http.StatusOK, contents)
}

// sbomPageView is the SBOM page: which SBOM it shows, and where its script reads it.
type sbomPageView struct {
	pageHead
	Repository, Branch string
	// What names the SBOM shown: the one uploaded, or the one of a check.
	What string
	// Contents is where the script reads it, and Download where it is taken whole.
	Contents, Download string
	// Uploaded says the branch is an SBOM subject, whose uploaded SBOM the page offers
	// beside a check's; Check is the check shown, zero for the uploaded one.
	Uploaded bool
	Check    int64
	// Project is the project the branch is in, the zero value for none, whose mark leads the
	// page's lane as it leads the branch dashboard's.
	Project      store.Project
	ProjectMarks map[string]ProjectMark
}

// handleSBOMDashboard serves the SBOM page of a branch: GET
// /dashboard/{repository}/{branch}/sbom.  It shows the SBOM a subject was uploaded with,
// or with ?check= the SBOM of a check, its latest succeeded check by default for a branch
// of a repository.
func (s *Server) handleSBOMDashboard(w http.ResponseWriter, r *http.Request) {
	b, ok := s.branch(w, r, r.PathValue("repository"), r.PathValue("branch"))
	if !ok {
		return
	}
	base := "/v1/vulns/" + url.PathEscape(b.Repository) + "/" + url.PathEscape(b.Name)
	view := sbomPageView{pageHead: s.pageHead(), Repository: b.Repository, Branch: b.Name,
		Uploaded: b.Source == store.SourceSBOM, ProjectMarks: s.projectMarks()}
	if b.ProjectID != store.Unassigned {
		p, err := s.Store.ProjectByID(b.ProjectID)
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		view.Project = p
	}
	asked := r.URL.Query().Get("check")
	if asked == "" && view.Uploaded {
		view.What, view.Contents, view.Download = "the SBOM uploaded", base+"/sbom/contents", base+"/sbom"
		s.render(w, r, "sbom.html", view)
		return
	}
	id, err := strconv.ParseInt(asked, 10, 64)
	if asked == "" {
		id, err = s.Store.LatestSucceeded(b.ID)
	}
	if err != nil || id == 0 {
		s.fail(w, http.StatusNotFound, fmt.Errorf("%s/%s has no succeeded check, so no SBOM", b.Repository, b.Name))
		return
	}
	check, err := s.resolveCheck(b, strconv.FormatInt(id, 10))
	if !s.found(w, err, fmt.Errorf("%s/%s has no check %d", b.Repository, b.Name, id)) {
		return
	}
	if check.Status != store.StatusSucceeded {
		s.fail(w, http.StatusConflict, fmt.Errorf("check %d %s: only a succeeded check has an SBOM", check.ID, check.Status))
		return
	}
	view.Check = check.ID
	view.What = fmt.Sprintf("the SBOM of check %d", check.ID)
	view.Contents = fmt.Sprintf("%s/checks/%d/sbom/contents", base, check.ID)
	view.Download = fmt.Sprintf("%s/checks/%d/sbom", base, check.ID)
	s.render(w, r, "sbom.html", view)
}
