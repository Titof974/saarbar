package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/git"
	"github.com/canarytech-io/saarbar/internal/gitaccess"
	"github.com/canarytech-io/saarbar/internal/models"
	"github.com/canarytech-io/saarbar/internal/store"
)

var (
	errNoRepositories = errors.New("this server adds no repository by hand")
	errNoRepository   = errors.New("no repository of that name was added by hand")
)

// repositoriesOnly answers a request an admin did not make, or one to a server that adds no
// repository by hand, and reports whether it may go on.  The repositories added by hand
// hold keys and credentials that reach other systems, so only an admin manages them, as
// only an admin manages the model providers' keys.
func (s *Server) repositoriesOnly(w http.ResponseWriter, r *http.Request) bool {
	if !s.adminOnly(w, r) {
		return false
	}
	if s.Repositories == nil {
		s.fail(w, http.StatusNotFound, errNoRepositories)
		return false
	}
	return true
}

// failRepository answers what reaching or keeping a repository refused, by why.
func (s *Server) failRepository(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, gitaccess.ErrInvalid):
		s.fail(w, http.StatusBadRequest, err)
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, http.StatusNotFound, errNoRepository)
	case errors.Is(err, store.ErrExists), errors.Is(err, gitaccess.ErrNoKey):
		s.fail(w, http.StatusConflict, err)
	case gitaccess.Refused(err):
		// The host answered, and would not let the server read the repository: the key is
		// not yet given to it, or the credentials or the address are wrong.
		s.fail(w, http.StatusBadRequest, fmt.Errorf("the host refused: %w", err))
	default:
		s.fail(w, http.StatusBadGateway, err)
	}
}

// repositoryAnswer is a repository added by hand as the API answers it: never its secret.
type repositoryAnswer struct {
	store.RepositoryAccess
	// KeyFingerprint is the SHA256 fingerprint of the public key, as hosts show deploy keys.
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	// HostKeys are the SSH host's keys found at the first contact, by fingerprint.
	HostKeys []string `json:"host_keys"`
	// Available and Head answer a check of the access: what the repository holds, and the
	// branch its HEAD names.
	Available []string `json:"available,omitempty"`
	Head      string   `json:"head,omitempty"`
}

func answerOf(a store.RepositoryAccess) repositoryAnswer {
	out := repositoryAnswer{RepositoryAccess: a, HostKeys: gitaccess.HostKeyFingerprints(a.HostKeys),
		KeyFingerprint: gitaccess.Fingerprint(a.PublicKey)}
	if out.HostKeys == nil {
		out.HostKeys = []string{}
	}
	return out
}

// handleRepositories lists the repositories added by hand: GET /v1/settings/repositories.
func (s *Server) handleRepositories(w http.ResponseWriter, r *http.Request) {
	if !s.repositoriesOnly(w, r) {
		return
	}
	list, err := s.Store.ManualRepositories()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	answer := []repositoryAnswer{}
	for _, a := range list {
		answer = append(answer, answerOf(a))
	}
	writeJSON(w, http.StatusOK, map[string]any{"repositories": answer, "encryption": s.Repositories.Sealer != nil})
}

// repositoryInput is a repository to add, or how to reach one again.
type repositoryInput struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	Method   string `json:"method"`
	Host     string `json:"host"`
	Username string `json:"username"`
	// Secret is the token or the password, which is checked against the host, then sealed.
	Secret  string `json:"secret"`
	Project string `json:"project"`
}

// handleAddRepository keeps a repository added by hand: POST /v1/settings/repositories.
// Over SSH, a key pair is made and the answer holds its public half, for the host; access
// is checked once the host has it.  Over HTTPS, the credentials are checked against the
// host before anything is kept, and the answer lists the branches to choose from.
func (s *Server) handleAddRepository(w http.ResponseWriter, r *http.Request) {
	if !s.repositoriesOnly(w, r) {
		return
	}
	var in repositoryInput
	if !s.decode(w, r, &in) {
		return
	}
	m, err := gitaccess.ParseMethod(in.Method)
	if err != nil {
		s.failRepository(w, err)
		return
	}
	h, err := gitaccess.ParseHost(in.Host, m)
	if err != nil {
		s.failRepository(w, err)
		return
	}
	address, err := gitaccess.ParseAddress(m, in.Address)
	if err != nil {
		s.failRepository(w, err)
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = address.Name()
	}
	if !gitaccess.ValidName(name) {
		s.failRepository(w, fmt.Errorf("%w: name the repository with letters, digits, dots, dashes "+
			"and underscores, starting with a letter or a digit", gitaccess.ErrInvalid))
		return
	}
	project, ok := s.projectToCreate(w, r, in.Project, store.PermBranches)
	if !ok {
		return
	}
	a := store.RepositoryAccess{Repository: name, Address: address.URL, ProjectID: project, Method: string(m),
		Host: string(h), CreatedBy: s.who(r)}
	var available []string
	var head string
	if m == gitaccess.SSH {
		key, err := gitaccess.NewKey("saarbar@" + name)
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		if a.Secret, err = s.Repositories.Seal(key.Private); err != nil {
			s.failRepository(w, err)
			return
		}
		a.PublicKey = key.Public
	} else {
		if in.Secret == "" {
			s.failRepository(w, fmt.Errorf("%w: give the %s", gitaccess.ErrInvalid, m))
			return
		}
		a.Username = strings.TrimSpace(in.Username)
		if available, head, err = s.Repositories.Probe(r.Context(), m, h, address.URL, a.Username, in.Secret); err != nil {
			s.failRepository(w, err)
			return
		}
		if a.Secret, err = s.Repositories.Seal(in.Secret); err != nil {
			s.failRepository(w, err)
			return
		}
		a.SecretHint = models.Hint(in.Secret)
	}
	kept, err := s.Store.AddManualRepository(a)
	if err != nil {
		s.failRepository(w, err)
		return
	}
	s.Log.Info("repository added by hand", "repository", name, "address", a.Address, "method", m, "host", h, "by", s.who(r))
	s.audit(store.AuditRepositories, s.who(r), r, fmt.Sprintf("repository %s added at %s, reached by %s", name, a.Address, m))
	answer := answerOf(kept)
	answer.Available, answer.Head = available, head
	writeJSON(w, http.StatusCreated, answer)
}

// handleConnectRepository checks that the server reaches a repository added by hand, and
// lists its branches to choose from: POST /v1/settings/repositories/{name}/connect.  Over
// SSH, the host's keys are kept at the first contact.
func (s *Server) handleConnectRepository(w http.ResponseWriter, r *http.Request) {
	if !s.repositoriesOnly(w, r) {
		return
	}
	a, err := s.Store.RepositoryAccessNamed(r.PathValue("name"))
	if err != nil {
		s.failRepository(w, err)
		return
	}
	available, head, err := s.Repositories.BranchesOf(r.Context(), a)
	if err != nil {
		s.failRepository(w, err)
		return
	}
	if a, err = s.Store.RepositoryAccessNamed(a.Repository); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	answer := answerOf(a)
	answer.Available, answer.Head = available, head
	writeJSON(w, http.StatusOK, answer)
}

// repositoryChange is how to reach a repository again.  Each field left out stays.
type repositoryChange struct {
	Host     *string `json:"host"`
	Username *string `json:"username"`
	Secret   *string `json:"secret"`
	// NewKey makes a new key pair, whose public half the host has to be given again.
	NewKey bool `json:"new_key"`
	// ForgetHostKeys trusts the SSH host's keys afresh at the next contact, for a host
	// that changed its keys.
	ForgetHostKeys bool `json:"forget_host_keys"`
}

// handleChangeRepository changes how a repository added by hand is reached: PATCH
// /v1/settings/repositories/{name}.  New credentials are checked against the host before
// they are kept.
func (s *Server) handleChangeRepository(w http.ResponseWriter, r *http.Request) {
	if !s.repositoriesOnly(w, r) {
		return
	}
	a, err := s.Store.RepositoryAccessNamed(r.PathValue("name"))
	if err != nil {
		s.failRepository(w, err)
		return
	}
	var in repositoryChange
	if !s.decode(w, r, &in) {
		return
	}
	m := gitaccess.Method(a.Method)
	var changed []string
	if in.Host != nil {
		h, err := gitaccess.ParseHost(*in.Host, m)
		if err != nil {
			s.failRepository(w, err)
			return
		}
		a.Host = string(h)
		changed = append(changed, "host")
	}
	if m == gitaccess.SSH {
		if in.Username != nil || in.Secret != nil {
			s.failRepository(w, fmt.Errorf("%w: a repository reached over SSH takes a new key, not credentials",
				gitaccess.ErrInvalid))
			return
		}
		if in.NewKey {
			key, err := gitaccess.NewKey("saarbar@" + a.Repository)
			if err != nil {
				s.fail(w, http.StatusInternalServerError, err)
				return
			}
			if a.Secret, err = s.Repositories.Seal(key.Private); err != nil {
				s.failRepository(w, err)
				return
			}
			a.PublicKey = key.Public
			changed = append(changed, "a new key")
		}
		if in.ForgetHostKeys {
			a.HostKeys = ""
			changed = append(changed, "the host keys forgotten")
		}
	} else {
		if in.NewKey || in.ForgetHostKeys {
			s.failRepository(w, fmt.Errorf("%w: a repository reached over HTTPS takes credentials, not a key",
				gitaccess.ErrInvalid))
			return
		}
		if in.Username != nil {
			a.Username = strings.TrimSpace(*in.Username)
			changed = append(changed, "user")
		}
		if in.Secret != nil || in.Username != nil || in.Host != nil {
			// The credentials are checked whole: a new user or host with the secret held,
			// or a new secret.
			secret := ""
			if in.Secret != nil {
				secret = *in.Secret
			} else if auth, err := s.Repositories.AuthOf(a); err != nil {
				s.failRepository(w, err)
				return
			} else {
				secret = auth.Secret
			}
			if secret == "" {
				s.failRepository(w, fmt.Errorf("%w: give the %s", gitaccess.ErrInvalid, m))
				return
			}
			if _, _, err := s.Repositories.Probe(r.Context(), m, gitaccess.Host(a.Host), a.Address, a.Username, secret); err != nil {
				s.failRepository(w, err)
				return
			}
			if in.Secret != nil {
				if a.Secret, err = s.Repositories.Seal(secret); err != nil {
					s.failRepository(w, err)
					return
				}
				a.SecretHint = models.Hint(secret)
				changed = append(changed, "the "+string(m))
			}
		}
	}
	a.UpdatedBy = s.who(r)
	if err := s.Store.UpdateRepositoryAccess(a); err != nil {
		s.failRepository(w, err)
		return
	}
	s.Log.Info("repository access changed", "repository", a.Repository, "changed", changed, "by", s.who(r))
	if len(changed) > 0 {
		s.audit(store.AuditRepositories, s.who(r), r,
			fmt.Sprintf("repository %s given %s", a.Repository, strings.Join(changed, ", ")))
	}
	if a, err = s.Store.RepositoryAccessNamed(a.Repository); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, answerOf(a))
}

// handleRemoveRepository removes a repository added by hand, its branches with their
// history, its key or credentials, and its checkouts: DELETE /v1/settings/repositories/{name}.
func (s *Server) handleRemoveRepository(w http.ResponseWriter, r *http.Request) {
	if !s.repositoriesOnly(w, r) {
		return
	}
	name := r.PathValue("name")
	if err := s.Store.DeleteRepository(name); err != nil {
		s.failRepository(w, err)
		return
	}
	if s.Workdir != "" {
		if err := git.Remove(s.Workdir, name); err != nil {
			s.Log.Error("removing the checkouts", "repository", name, "err", err)
		}
	}
	s.Log.Info("repository added by hand removed", "repository", name, "by", s.who(r))
	s.audit(store.AuditRepositories, s.who(r), r, fmt.Sprintf("repository %s removed", name))
	w.WriteHeader(http.StatusNoContent)
}

// manualBranches checks that a repository added by hand holds the branches named, reading
// them from its host: the organization does not know it.
func (s *Server) manualBranches(w http.ResponseWriter, r *http.Request, a store.RepositoryAccess, branches []string) bool {
	if s.Repositories == nil {
		s.fail(w, http.StatusNotFound, errNoRepositories)
		return false
	}
	held, _, err := s.Repositories.BranchesOf(r.Context(), a)
	if err != nil {
		s.failRepository(w, err)
		return false
	}
	for _, name := range branches {
		if !slices.Contains(held, name) {
			s.fail(w, http.StatusNotFound, fmt.Errorf("%s has no branch %q", a.Repository, name))
			return false
		}
	}
	return true
}
