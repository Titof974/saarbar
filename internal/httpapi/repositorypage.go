package httpapi

import (
	"github.com/canarytech-io/saarbar/internal/gitaccess"
	"github.com/canarytech-io/saarbar/internal/store"
)

// repositorySettingsView is the settings page's section of the repositories added by hand.
type repositorySettingsView struct {
	// Encryption says whether the server has a secret key, without which it keeps no key and
	// no credential, and so adds no repository.
	Encryption bool
	Rows       []repositoryRow
	// Projects are those a repository may be added to.
	Projects []store.Project
	// WatchesTags offers each repository a watch of its tags, on a server that watches them.
	WatchesTags bool
}

// repositoryRow is one repository added by hand, as its row shows it.
type repositoryRow struct {
	repositoryAnswer
	MethodTitle, HostTitle, Credential string
}

var methodTitles = map[string]string{string(gitaccess.SSH): "a deploy key, over SSH",
	string(gitaccess.Token): "a token, over HTTPS", string(gitaccess.Password): "a password, over HTTPS"}

var hostTitles = map[string]string{string(gitaccess.GitHub): "GitHub", string(gitaccess.GitLab): "GitLab",
	string(gitaccess.Gitea): "Gitea", string(gitaccess.Forgejo): "Forgejo"}

// repositorySettings reads the section of the repositories added by hand, nil where the
// server adds none.
func (s *Server) repositorySettings() (*repositorySettingsView, error) {
	if s.Repositories == nil {
		return nil, nil
	}
	view := &repositorySettingsView{Encryption: s.Repositories.Sealer != nil, WatchesTags: s.Tags != nil}
	list, err := s.Store.ManualRepositories()
	if err != nil {
		return nil, err
	}
	for _, a := range list {
		row := repositoryRow{repositoryAnswer: answerOf(a), MethodTitle: methodTitles[a.Method],
			HostTitle: hostTitles[a.Host]}
		switch {
		case a.Method == string(gitaccess.SSH) && row.KeyFingerprint != "":
			row.Credential = "key " + row.KeyFingerprint
		case a.SecretHint != "":
			row.Credential = "kept, encrypted, ending in " + a.SecretHint
		default:
			row.Credential = "kept, encrypted"
		}
		if a.Username != "" {
			row.Credential = "as " + a.Username + ", " + row.Credential
		}
		view.Rows = append(view.Rows, row)
	}
	if view.Projects, err = s.Store.Projects(); err != nil {
		return nil, err
	}
	return view, nil
}
