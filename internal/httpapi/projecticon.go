package httpapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/canarytech-io/saarbar/internal/gravatar"
	"github.com/canarytech-io/saarbar/internal/store"
)

// GravatarFetcher fetches what an address gravatar.Check accepts holds, and answers
// gravatar.ErrBusy when too many fetches are under way.
type GravatarFetcher interface {
	Fetch(ctx context.Context, address string) ([]byte, error)
}

// iconFields is what a project's answer says of its icon: the version to whoever sees the
// project, and where it came from to those who may change it.
type iconFields struct {
	// Icon names the image, which /v1/projects/{slug}/icon?v= serves; empty with no icon.
	Icon        string `json:"icon,omitempty"`
	IconSource  string `json:"icon_source,omitempty"`
	IconAddress string `json:"icon_address,omitempty"`
}

func iconFieldsOf(icon store.IconInfo, access bool) iconFields {
	if !access {
		return iconFields{Icon: icon.Version}
	}
	return iconFields{Icon: icon.Version, IconSource: icon.Source, IconAddress: icon.Address}
}

// iconInfos reads what is known of the icons, by project.  A mark's letter is an answer in its
// own right, so a failure is logged and reads as no icon rather than losing the page around it.
func (s *Server) iconInfos() map[int64]store.IconInfo {
	icons, err := s.Store.IconInfos()
	if err != nil {
		s.Log.Error("reading the projects' icons", "err", err)
	}
	return icons
}

// holdsAddress reports whether a PUT names a Gravatar rather than carrying a file.  The
// Content-Type chooses the form of the request and nothing more: what a file is, is told from
// the file.
func holdsAddress(r *http.Request) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && media == "application/json"
}

// iconType is the type an icon is served under, told from what it holds, and false for what
// may not be one.  An SVG is refused here: it can carry a script, and text never sniffs as an
// image, so neither does an empty body or a text file named logo.png.
func iconType(body []byte) (string, bool) {
	switch t := http.DetectContentType(body); t {
	case "image/png", "image/jpeg", "image/webp":
		return t, true
	}
	return "", false
}

// uploadedIcon reads the file of a PUT, and answers the request itself when it may not be an
// icon.
func (s *Server) uploadedIcon(w http.ResponseWriter, r *http.Request) (store.ProjectIcon, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, store.MaxProjectIcon))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		s.fail(w, http.StatusRequestEntityTooLarge, fmt.Errorf("an icon is at most %d KiB", store.MaxProjectIcon>>10))
		return store.ProjectIcon{}, false
	}
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return store.ProjectIcon{}, false
	}
	kind, ok := iconType(body)
	if !ok {
		s.fail(w, http.StatusUnsupportedMediaType, errors.New("an icon is a PNG, JPEG or WebP file"))
		return store.ProjectIcon{}, false
	}
	return store.ProjectIcon{Type: kind, Source: store.IconUpload, Body: body}, true
}

// gravatarIcon fetches, once, the address a PUT names, and answers the request itself when
// that fails.  The address can identify a person, so neither the log nor an answer holds it.
func (s *Server) gravatarIcon(w http.ResponseWriter, r *http.Request, p store.Project) (store.ProjectIcon, bool) {
	var body struct {
		Gravatar string `json:"gravatar"`
	}
	if !s.decode(w, r, &body) {
		return store.ProjectIcon{}, false
	}
	address := strings.TrimSpace(body.Gravatar)
	if err := gravatar.Check(address); err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return store.ProjectIcon{}, false
	}
	if s.Gravatar == nil {
		s.fail(w, http.StatusServiceUnavailable, errors.New("this server fetches nothing from Gravatar"))
		return store.ProjectIcon{}, false
	}
	image, err := s.Gravatar.Fetch(r.Context(), address)
	if errors.Is(err, gravatar.ErrBusy) {
		s.fail(w, http.StatusServiceUnavailable, err)
		return store.ProjectIcon{}, false
	}
	kind, ok := "", false
	if err == nil {
		// What a fetch brings is held to what a file is.
		if kind, ok = iconType(image); !ok || len(image) > store.MaxProjectIcon {
			err = errors.New("what Gravatar answered is not a PNG, JPEG or WebP file of at most 256 KiB")
		}
	}
	if err != nil {
		s.Log.Warn("a project's Gravatar was not saved", "project", p.Slug, "by", s.who(r), "err", err)
		s.fail(w, http.StatusBadGateway, err)
		return store.ProjectIcon{}, false
	}
	return store.ProjectIcon{Type: kind, Source: store.IconGravatar, Address: address, Body: image}, true
}

// handlePutProjectIcon sets a project's icon: PUT /v1/projects/{slug}/icon, the file as the
// body, or {"gravatar": "…"} as application/json, which is fetched this once and kept as an
// upload is.  Whoever grants roles on the project may, and is asked before any of the body is
// read.  A refusal leaves the project as it was.
func (s *Server) handlePutProjectIcon(w http.ResponseWriter, r *http.Request) {
	p, ok := s.projectOf(w, r, store.PermAccess)
	if !ok {
		return
	}
	var icon store.ProjectIcon
	if holdsAddress(r) {
		icon, ok = s.gravatarIcon(w, r, p)
	} else {
		icon, ok = s.uploadedIcon(w, r)
	}
	if !ok {
		return
	}
	icon.Digest, icon.SetAt = store.Digest(icon.Body), store.Now()
	if err := s.Store.PutProjectIcon(p.ID, icon); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info("project icon set", "project", p.Slug, "source", icon.Source, "by", s.who(r))
	writeJSON(w, http.StatusOK, map[string]any{"version": icon.Version(), "type": icon.Type, "source": icon.Source})
}

// handleDeleteProjectIcon takes a project's icon away: DELETE /v1/projects/{slug}/icon, which
// whoever may set one may.  A project with none answers as one that had it.
func (s *Server) handleDeleteProjectIcon(w http.ResponseWriter, r *http.Request) {
	p, ok := s.projectOf(w, r, store.PermAccess)
	if !ok {
		return
	}
	if err := s.Store.DeleteProjectIcon(p.ID); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info("project icon removed", "project", p.Slug, "by", s.who(r))
	w.WriteHeader(http.StatusNoContent)
}

// handleProjectIcon serves a project's image: GET /v1/projects/{slug}/icon, to whoever sees the
// project.  A project with no icon answers as one the caller does not see would.
func (s *Server) handleProjectIcon(w http.ResponseWriter, r *http.Request) {
	p, ok := s.projectOf(w, r, store.PermRead)
	if !ok {
		return
	}
	icon, err := s.Store.ProjectIcon(p.ID)
	if !s.found(w, err, fmt.Errorf("%s has no icon", p.Slug)) {
		return
	}
	writeImage(w, r, icon)
}

// writeImage is writeTagged for bytes.  An address asking for the current version can be kept
// for good, since a new image is a new address; any other, which is the bare route or a page
// read before a replacement, is asked again each time.  It is private either way: an icon is
// the project's, and a shared cache must not hand it to someone who does not see the project.
func writeImage(w http.ResponseWriter, r *http.Request, icon store.ProjectIcon) {
	cache := "private, no-cache"
	if r.URL.Query().Get("v") == icon.Version() {
		cache = "private, max-age=31536000, immutable"
	}
	h := w.Header()
	h.Set("Cache-Control", cache)
	h.Set("ETag", fmt.Sprintf("%q", icon.Digest))
	// Set for every answer already, and said again because the type below is only safe with it.
	h.Set("X-Content-Type-Options", "nosniff")
	if r.Header.Get("If-None-Match") == h.Get("ETag") {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", icon.Type)
	h.Set("Content-Length", strconv.Itoa(len(icon.Body)))
	w.WriteHeader(http.StatusOK)
	w.Write(icon.Body)
}

// ProjectMark is what the projectMark template draws: a project's picture, or its letter on its
// colour, or for what is in no project a dashed square.
type ProjectMark struct {
	// Slug is empty for what is in no project.
	Slug string
	Name string
	// Icon is the version of its image, empty with none.
	Icon string
	// Named is for the one place no name sits beside the mark, which then says it itself.
	Named bool
	// Big is the tile at the head of a card, whose colour comes from the card.
	Big bool
}

// markOf is a project's mark, from the icons a page read once.
func markOf(p store.Project, icons map[int64]store.IconInfo) ProjectMark {
	if p.ID == store.Unassigned {
		return ProjectMark{Name: p.Name}
	}
	return ProjectMark{Slug: p.Slug, Name: p.Name, Icon: icons[p.ID].Version}
}

// projectMarks are the marks of every project by slug, for a page that knows a project by its
// slug alone.  A template reaches them by mark, and what it finds is limited by the slugs it
// shows.
func (s *Server) projectMarks() map[string]ProjectMark {
	projects, err := s.Store.Projects()
	if err != nil {
		s.Log.Error("reading the projects for their marks", "err", err)
		return nil
	}
	icons := s.iconInfos()
	marks := make(map[string]ProjectMark, len(projects))
	for _, p := range projects {
		marks[p.Slug] = markOf(p, icons)
	}
	return marks
}

// markIn looks a mark up by slug.  An empty slug is what is in no project, and a slug with no
// mark, which only a failed read leaves, still draws its letter.
func markIn(marks map[string]ProjectMark, slug string) ProjectMark {
	if m, ok := marks[slug]; ok {
		return m
	}
	return ProjectMark{Slug: slug, Name: slug}
}

// Mark is the tile at the head of a project's card on the projects page.
func (a ProjectAnswer) Mark() ProjectMark {
	return ProjectMark{Slug: a.Slug, Name: a.Name, Icon: a.Icon, Big: true}
}
