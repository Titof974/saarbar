package httpapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/canarytech-io/saarbar/internal/sbom"
	"github.com/canarytech-io/saarbar/internal/scheduler"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/vex"
)

// maxSBOM bounds an uploaded SBOM.  An image's runs to megabytes; one far beyond this is
// more likely a mistake than a bill of materials.
const maxSBOM = 64 << 20

// The names an SBOM subject may take.  They appear in paths and in the dashboard, and
// nothing else constrains them, there being no forge to have named them.
var (
	subjectRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	versionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/@+-]{0,127}$`)
)

// who names the caller for a record: the integration's name, the login, else which token it
// presented.  It is also the reader a threat's marks are kept for.
func (s *Server) who(r *http.Request) string {
	if name, ok := r.Context().Value(integrationKey{}).(string); ok {
		return name
	}
	if id, ok := viewer(r); ok {
		return id.Login
	}
	if s.Token == "" {
		// Whoever reaches a server that authenticates no one is its one person, who keeps
		// its conversations under the same name.
		return ownerLocal
	}
	return "a token"
}

// handlePutSBOM records the SBOM an SBOM subject is checked from, creating the subject
// when the server does not have it, and checks it.  The answer waits for the check as a
// request's does, so that a pipeline can fail on what it found.
func (s *Server) handlePutSBOM(w http.ResponseWriter, r *http.Request) {
	repository, branch := r.PathValue("repository"), r.PathValue("branch")
	switch {
	case !subjectRE.MatchString(repository):
		s.fail(w, http.StatusBadRequest, errors.New(
			"the repository of an SBOM subject is a name of letters, digits, '.', '_' and '-'"))
		return
	case !versionRE.MatchString(branch):
		s.fail(w, http.StatusBadRequest, errors.New(
			"the branch of an SBOM subject is a name of letters, digits and '._/@+-'"))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSBOM))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		s.fail(w, http.StatusRequestEntityTooLarge, fmt.Errorf("an SBOM is at most %d MiB", maxSBOM>>20))
		return
	}
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	doc, err := sbom.Read(body)
	if err != nil {
		s.fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	// A subject held is uploaded to by its project's security admins; a new one goes in the
	// project ?project= names, or the caller's only one.
	project := int64(0)
	held, ok := s.allowRepository(w, r, repository, store.PermSBOM)
	switch {
	case held && !ok:
		return
	case !held:
		if project, ok = s.projectToCreate(w, r, r.URL.Query().Get("project"), store.PermSBOM); !ok {
			return
		}
	}
	b, err := s.Store.EnsureSBOMBranch(project, repository, branch)
	if errors.Is(err, store.ErrNotSBOMSubject) {
		s.fail(w, http.StatusConflict, err)
		return
	}
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	stored, err := s.putSBOM(b, body, doc, s.who(r))
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	answer := map[string]any{"repository": b.Repository, "branch": b.Name, "sbom": stored}
	// A subject held stays in its project, whichever one the request named.
	if holder, err := s.Store.RepositoryProject(b.Repository); err != nil {
		s.Log.Error("reading where an SBOM landed", "repository", b.Repository, "err", err)
	} else {
		s.landed(r, answer, holder)
	}
	s.recheck(w, r, b, answer)
}

// putSBOM records the SBOM a subject is checked from, uploaded or written from a machine's
// report, and answers it as recorded, without its body.
func (s *Server) putSBOM(b store.Branch, body []byte, doc sbom.Document, by string) (store.SBOM, error) {
	stored := storedSBOM(body, doc, by)
	if err := s.Store.PutSBOM(b.ID, stored); err != nil {
		return store.SBOM{}, err
	}
	s.Log.Info("SBOM uploaded", "repository", b.Repository, "branch", b.Name, "format", doc.Format,
		"components", doc.Components, "identified", doc.Identified, "by", by)
	stored.Body = nil
	return stored, nil
}

// storedSBOM is an SBOM as it is kept, received now from whoever is named.
func storedSBOM(body []byte, doc sbom.Document, by string) store.SBOM {
	return store.SBOM{Format: doc.Format, SpecVersion: doc.SpecVersion, Name: doc.Name,
		Version: doc.Version, Components: doc.Components, Identified: doc.Identified,
		Digest: store.Digest(body), UploadedAt: store.Now(), UploadedBy: by, Body: body}
}

// recheck checks an SBOM subject after what it is checked from changed, and answers with
// what changed and the check, waiting for it as a request does.
func (s *Server) recheck(w http.ResponseWriter, r *http.Request, b store.Branch, answer map[string]any) {
	status, err := s.checkChanged(r.Context(), b, answer)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, status, answer)
}

// checkChanged checks an SBOM subject after what it is checked from changed, waiting for
// the check as a request does, and adds to the answer the check and what changed.  It
// returns the status to answer with: 409 when the subject's checks are disabled, 202 when
// the check is not over, 200 when it is.
func (s *Server) checkChanged(ctx context.Context, b store.Branch, answer map[string]any) (int, error) {
	if b.Disabled {
		answer["error"] = "stored, but the checks of this subject are disabled"
		return http.StatusConflict, nil
	}
	ctx, cancel := context.WithTimeout(ctx, s.RequestWait)
	defer cancel()
	id, finished, err := s.Requester.Request(ctx, b, "", "")
	answer["check_id"] = id
	if errors.Is(err, scheduler.ErrBusy) {
		// The SBOM is stored all the same, and the next check reads it.
		answer["status"] = store.StatusRunning
		answer["note"] = "a check of this subject was already under way: the next one reads what was stored"
		return http.StatusAccepted, nil
	}
	if err != nil && id == 0 {
		return 0, err
	}
	if !finished {
		answer["status"] = store.StatusRunning
		return http.StatusAccepted, nil
	}
	check, err := s.Store.Check(id)
	if err != nil {
		return 0, err
	}
	delete(answer, "check_id")
	answer["check"] = check
	// A new SBOM is a new revision: what it changed since the one before is what a
	// pipeline uploading it wants to know.
	if _, upload := answer["sbom"]; upload && check.Status == store.StatusSucceeded {
		if from, err := s.Store.PreviousRevision(check); err == nil {
			changes, err := s.Store.ChangesBetween(from, check)
			if err != nil {
				return 0, err
			}
			answer["changes"] = changes
		} else if !errors.Is(err, store.ErrNotFound) {
			return 0, err
		}
	}
	return http.StatusOK, nil
}

// handleGetSBOM answers with the SBOM a subject is checked from, as it was uploaded.
func (s *Server) handleGetSBOM(w http.ResponseWriter, r *http.Request) {
	b, ok := s.branch(w, r, r.PathValue("repository"), r.PathValue("branch"))
	if !ok {
		return
	}
	doc, err := s.Store.SBOMOf(b.ID, true)
	if !s.found(w, err, fmt.Errorf("%s/%s is checked from its repository, not from an SBOM", b.Repository, b.Name)) {
		return
	}
	kind, ext := "application/vnd.cyclonedx+json", "cdx.json"
	if doc.Format == sbom.SPDX {
		kind, ext = "application/spdx+json", "spdx.json"
	}
	name := fmt.Sprintf("%s-%s.%s", b.Repository, strings.ReplaceAll(b.Name, "/", "-"), ext)
	w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=%q", name))
	w.Header().Set("Content-Type", kind)
	w.Header().Set("ETag", `"`+doc.Digest+`"`)
	w.Write(doc.Body)
}

// sbomSubject finds the SBOM subject a path names, where the caller has a role at least,
// with what it is checked from, and answers for it when there is none.
func (s *Server) sbomSubject(w http.ResponseWriter, r *http.Request, body bool, role string) (store.Branch, store.SBOM, bool) {
	b, ok := s.branchAs(w, r, r.PathValue("repository"), r.PathValue("branch"), role)
	if !ok {
		return b, store.SBOM{}, false
	}
	if b.Source != store.SourceSBOM {
		s.fail(w, http.StatusConflict, fmt.Errorf(
			"%s/%s is checked from its repository, whose VEX documents live in it", b.Repository, b.Name))
		return b, store.SBOM{}, false
	}
	doc, err := s.Store.SBOMOf(b.ID, body)
	return b, doc, s.found(w, err, fmt.Errorf("%s/%s has no SBOM yet: upload it first", b.Repository, b.Name))
}

// handlePutVEX records the OpenVEX document an SBOM subject's checks apply, replacing the
// one before, and checks the subject with it.  It stays when a new SBOM is uploaded.
func (s *Server) handlePutVEX(w http.ResponseWriter, r *http.Request) {
	b, _, ok := s.sbomSubject(w, r, false, store.PermSBOM)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSBOM))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		s.fail(w, http.StatusRequestEntityTooLarge, fmt.Errorf("a VEX document is at most %d MiB", maxSBOM>>20))
		return
	}
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	statements, issuer, err := vex.Read(body)
	if err != nil {
		s.fail(w, http.StatusUnprocessableEntity, fmt.Errorf("not an OpenVEX or CSAF document this server reads: %w", err))
		return
	}
	upload := &store.VEXUpload{Statements: statements, Issuer: issuer, Digest: store.Digest(body),
		UploadedAt: store.Now(), UploadedBy: s.who(r), Body: body}
	if err := s.Store.PutVEX(b.ID, upload); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info("VEX uploaded", "repository", b.Repository, "branch", b.Name,
		"statements", statements, "by", upload.UploadedBy)
	upload.Body = nil
	s.recheck(w, r, b, map[string]any{"repository": b.Repository, "branch": b.Name, "vex": upload})
}

// handleGetVEX answers with the OpenVEX document uploaded for an SBOM subject.
func (s *Server) handleGetVEX(w http.ResponseWriter, r *http.Request) {
	b, doc, ok := s.sbomSubject(w, r, true, store.PermRead)
	if !ok {
		return
	}
	if doc.VEX == nil {
		s.fail(w, http.StatusNotFound, fmt.Errorf("no VEX document was uploaded for %s/%s", b.Repository, b.Name))
		return
	}
	name := fmt.Sprintf("%s-%s.openvex.json", b.Repository, strings.ReplaceAll(b.Name, "/", "-"))
	w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=%q", name))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", `"`+doc.VEX.Digest+`"`)
	w.Write(doc.VEX.Body)
}

// handleDeleteVEX removes the OpenVEX document uploaded for an SBOM subject, and checks it
// without.
func (s *Server) handleDeleteVEX(w http.ResponseWriter, r *http.Request) {
	b, doc, ok := s.sbomSubject(w, r, false, store.PermSBOM)
	if !ok {
		return
	}
	if doc.VEX == nil {
		s.fail(w, http.StatusNotFound, fmt.Errorf("no VEX document was uploaded for %s/%s", b.Repository, b.Name))
		return
	}
	if err := s.Store.PutVEX(b.ID, nil); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info("VEX removed", "repository", b.Repository, "branch", b.Name, "by", s.who(r))
	s.recheck(w, r, b, map[string]any{"repository": b.Repository, "branch": b.Name, "vex": nil})
}
