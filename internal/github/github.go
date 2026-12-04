// Package github answers what an organization holds, which the dashboard offers when a
// branch is added.
package github

import "context"

// Repository is one repository of the organization: the name it is known by, and the
// address the server would clone.
type Repository struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Organization is what the dashboard reads to offer a repository and its branches.  The
// server never takes an address from the caller: a request names a repository, and the
// address comes from here.
type Organization interface {
	// Name is the organization these repositories belong to.
	Name() string
	// Authenticated reports whether the requests carry a token.  Without one only the
	// public repositories are listed.
	Authenticated() bool
	Repositories(ctx context.Context) ([]Repository, error)
	Branches(ctx context.Context, repository string) ([]string, error)
}
