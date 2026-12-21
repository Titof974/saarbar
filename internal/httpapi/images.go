package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/images"
	"github.com/canarytech-io/saarbar/internal/store"
)

var (
	errNoImages     = errors.New("this server watches no image")
	errNoSuchImage  = errors.New("no image is watched under that name")
	errNoRegistries = errors.New("this server keeps no registry login")
)

// listWait bounds the reading of the registry's tags a watch made or changed waits for: what
// it does not finish, the next period reads.
const listWait = time.Minute

// imagesOnly answers a request to a server that watches no image, and reports whether it may
// go on.
func (s *Server) imagesOnly(w http.ResponseWriter) bool {
	if s.Images == nil {
		s.fail(w, http.StatusNotFound, errNoImages)
		return false
	}
	return true
}

// imageWatchInput is a watch as the dashboard sends it: the project a new one goes in, and
// the addresses and Google Chat webhooks each branch it adds notifies.
type imageWatchInput struct {
	images.Input
	Project    string   `json:"project"`
	Notify     []string `json:"notify"`
	GoogleChat []string `json:"google_chat"`
}

// handleImageWatches answers the images watched in the projects the caller sees: GET
// /v1/images.
func (s *Server) handleImageWatches(w http.ResponseWriter, r *http.Request) {
	if !s.imagesOnly(w) {
		return
	}
	watches, err := s.Store.ImageWatches(callerOf(r).scope())
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if watches == nil {
		watches = []store.ImageWatch{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"images": watches})
}

// imageWatchOf reads the watch of a name the caller sees, answering the request when there
// is none.
func (s *Server) imageWatchOf(w http.ResponseWriter, r *http.Request, permission string) (store.ImageWatch, bool) {
	watch, err := s.Store.ImageWatchNamed(r.PathValue("name"))
	if !s.found(w, err, errNoSuchImage) {
		return store.ImageWatch{}, false
	}
	return watch, s.allow(w, r, watch.ProjectID, permission, errNoSuchImage)
}

// handleImageWatch answers one image watched: GET /v1/images/{name}.
func (s *Server) handleImageWatch(w http.ResponseWriter, r *http.Request) {
	if !s.imagesOnly(w) {
		return
	}
	if watch, ok := s.imageWatchOf(w, r, store.PermRead); ok {
		writeJSON(w, http.StatusOK, watch)
	}
}

// handlePutImageWatch watches an image under a name, or changes what its watch follows: PUT
// /v1/images/{name}.  The registry's tags are read at once, the answer saying what they gave,
// and the branches added are checked within the scheduler's next look.  Answers 201 for a
// watch made.
func (s *Server) handlePutImageWatch(w http.ResponseWriter, r *http.Request) {
	if !s.imagesOnly(w) {
		return
	}
	var in imageWatchInput
	if !s.decode(w, r, &in) {
		return
	}
	name := r.PathValue("name")
	watch, err := in.Watch(name)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	if watch.Targets, err = imageTargets(in); err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	// A name held is changed by its project's security admins; a new one goes in the
	// project named, or the caller's only one.
	project := int64(0)
	held, ok := s.allowRepository(w, r, name, store.PermBranches)
	switch {
	case held && !ok:
		return
	case !held:
		if project, ok = s.projectToCreate(w, r, in.Project, store.PermBranches); !ok {
			return
		}
	}
	created, err := s.Store.PutImageWatch(project, watch, s.who(r))
	if errors.Is(err, store.ErrNotImageWatch) {
		s.fail(w, http.StatusConflict, err)
		return
	}
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	verb := "changed"
	if created {
		verb = "watched"
	}
	detail := fmt.Sprintf("image %s %s: %s, %s", name, verb, watch.Reference, followed(watch))
	s.Log.Info("image "+verb, "repository", name, "image", watch.Reference, "mode", watch.Mode,
		"pattern", watch.Pattern, "platform", watch.Platform, "by", s.who(r))
	s.audit(store.AuditImages, s.who(r), r, detail)

	stored, err := s.Store.ImageWatchNamed(name)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), listWait)
	defer cancel()
	if _, _, err := s.Images.List(ctx, stored); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if stored, err = s.Store.ImageWatchNamed(name); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	answer := map[string]any{"image": stored}
	s.landed(r, answer, stored.ProjectID)
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, answer)
}

// followed says which tags a watch follows, for the audit log.
func followed(w store.ImageWatch) string {
	switch w.Mode {
	case store.WatchAll:
		return "every tag, for " + w.Platform
	case store.WatchPattern:
		return "the tags matching " + w.Pattern + ", for " + w.Platform
	}
	return w.Mode + " " + w.Pattern + ", for " + w.Platform
}

// imageTargets reads the targets a watch gives the branches it adds.
func imageTargets(in imageWatchInput) ([]store.Target, error) {
	return watchTargets(in.Notify, in.GoogleChat)
}

// watchTargets reads the addresses and the Google Chat webhooks a watch, of an image or of a
// repository's tags, gives the branches it adds.
func watchTargets(notify, googleChat []string) ([]store.Target, error) {
	addresses, err := emailAddresses(notify)
	if err != nil {
		return nil, err
	}
	hooks, err := chatWebhooks(googleChat)
	if err != nil {
		return nil, err
	}
	var targets []store.Target
	for _, a := range addresses {
		targets = append(targets, store.Target{Medium: store.MediumEmail, Address: a})
	}
	for _, u := range hooks {
		targets = append(targets, store.Target{Medium: store.MediumGoogleChat, Address: u})
	}
	return targets, nil
}

// handleDeleteImageWatch stops watching an image: DELETE /v1/images/{name}.  Its branches go,
// with everything recorded against them.
func (s *Server) handleDeleteImageWatch(w http.ResponseWriter, r *http.Request) {
	if !s.imagesOnly(w) {
		return
	}
	watch, ok := s.imageWatchOf(w, r, store.PermBranches)
	if !ok {
		return
	}
	if err := s.Store.DeleteImageWatch(watch.Repository); !s.found(w, err, errNoSuchImage) {
		return
	}
	s.Log.Info("image no longer watched", "repository", watch.Repository, "image", watch.Reference, "by", s.who(r))
	s.audit(store.AuditImages, s.who(r), r, fmt.Sprintf("image %s no longer watched, with its %d branches",
		watch.Repository, len(watch.Branches)))
	w.WriteHeader(http.StatusNoContent)
}

// registriesOnly answers a request an admin did not make, or one to a server that keeps no
// login, and reports whether it may go on.
func (s *Server) registriesOnly(w http.ResponseWriter, r *http.Request) bool {
	if !s.adminOnly(w, r) {
		return false
	}
	if s.Logins == nil {
		s.fail(w, http.StatusNotFound, errNoRegistries)
		return false
	}
	return true
}

// handleRegistryLogins answers the registries' logins, never a secret: GET
// /v1/settings/registries, for an admin.
func (s *Server) handleRegistryLogins(w http.ResponseWriter, r *http.Request) {
	if !s.registriesOnly(w, r) {
		return
	}
	s.answerRegistryLogins(w)
}

func (s *Server) answerRegistryLogins(w http.ResponseWriter) {
	logins, err := s.registryLogins()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"encryption": s.Logins.Sealer != nil, "registries": logins})
}

// unassignedSlug names, among the projects a login is given to, what is in none.
const unassignedSlug = "unassigned"

// registryLogin is a registry's login as the settings answer it, with the projects whose
// images it reads by slug, in order.
type registryLogin struct {
	store.RegistryLogin
	Projects []string `json:"projects"`
}

// registryLogins are the logins kept, each with its projects' slugs.
func (s *Server) registryLogins() ([]registryLogin, error) {
	logins, err := s.Store.RegistryLogins()
	if err != nil {
		return nil, err
	}
	projects, err := s.Store.Projects()
	if err != nil {
		return nil, err
	}
	slugs := map[int64]string{store.Unassigned: unassignedSlug}
	for _, p := range projects {
		slugs[p.ID] = p.Slug
	}
	out := []registryLogin{}
	for _, l := range logins {
		view := registryLogin{RegistryLogin: l, Projects: []string{}}
		for _, id := range l.ProjectIDs {
			if slug, ok := slugs[id]; ok {
				view.Projects = append(view.Projects, slug)
			}
		}
		slices.Sort(view.Projects)
		out = append(out, view)
	}
	return out, nil
}

// registryLoginInput is a registry's login as the settings page sends it, with the projects
// whose images it reads, by slug, "unassigned" for what is in none.
type registryLoginInput struct {
	images.LoginInput
	Projects *[]string `json:"projects"`
}

// projectIDs are the projects slugs name, unassigned's included; store.ErrNotFound for one
// the server does not hold.
func (s *Server) projectIDs(slugs []string) ([]int64, error) {
	ids := []int64{}
	for _, slug := range slugs {
		if slug == unassignedSlug {
			ids = append(ids, store.Unassigned)
			continue
		}
		p, err := s.Store.ProjectBySlug(slug)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", noProject(slug), err)
		}
		ids = append(ids, p.ID)
	}
	return ids, nil
}

// handleSetRegistryLogin keeps a registry's login, once the registry took it: PUT
// /v1/settings/registries/{host}, {"username", "secret", "projects"}.  A secret left out
// keeps the one kept, and projects left out those it was given.
func (s *Server) handleSetRegistryLogin(w http.ResponseWriter, r *http.Request) {
	if !s.registriesOnly(w, r) {
		return
	}
	var body registryLoginInput
	if !s.decode(w, r, &body) {
		return
	}
	in := body.LoginInput
	if body.Projects != nil {
		ids, err := s.projectIDs(*body.Projects)
		if errors.Is(err, store.ErrNotFound) {
			s.fail(w, http.StatusBadRequest, err)
			return
		}
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		in.Projects = &ids
	}
	host, err := s.Logins.Set(r.Context(), r.PathValue("host"), in, s.who(r))
	switch {
	case errors.Is(err, images.ErrInvalid):
		s.fail(w, http.StatusBadRequest, err)
		return
	case errors.Is(err, images.ErrNoKey):
		s.fail(w, http.StatusConflict, err)
		return
	case err != nil:
		// The registry refused the login, or could not be reached to check it.
		s.fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	detail := fmt.Sprintf("the login for %s kept, as %s", host, strings.TrimSpace(in.Username))
	if in.Secret == nil {
		detail += ", its secret unchanged"
	}
	switch {
	case body.Projects == nil:
	case len(*body.Projects) == 0:
		detail += ", for no project"
	default:
		detail += ", for the projects " + strings.Join(*body.Projects, ", ")
	}
	s.Log.Info("registry login kept", "host", host, "by", s.who(r))
	s.audit(store.AuditRegistries, s.who(r), r, detail)
	s.answerRegistryLogins(w)
}

// handleRemoveRegistryLogin removes a registry's login: DELETE
// /v1/settings/registries/{host}.  Its images are read anonymously from then on.
func (s *Server) handleRemoveRegistryLogin(w http.ResponseWriter, r *http.Request) {
	if !s.registriesOnly(w, r) {
		return
	}
	err := s.Logins.Remove(r.PathValue("host"))
	if errors.Is(err, images.ErrInvalid) {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	if !s.found(w, err, errors.New("no login is kept for that registry")) {
		return
	}
	s.Log.Info("registry login removed", "host", r.PathValue("host"), "by", s.who(r))
	s.audit(store.AuditRegistries, s.who(r), r, "the login for "+r.PathValue("host")+" removed")
	s.answerRegistryLogins(w)
}
