package forgehook

import (
	"encoding/json"
	"fmt"
	"slices"
)

// The payloads below hold only the fields read; a forge sends a great deal more, which is
// left unread rather than refused.

// githubRepository is a repository as GitHub and Gitea describe it.
type githubRepository struct {
	ID       int64  `json:"id"`
	CloneURL string `json:"clone_url"`
	SSHURL   string `json:"ssh_url"`
	HTMLURL  string `json:"html_url"`
}

func (r githubRepository) addresses() []string {
	return addresses(r.CloneURL, r.SSHURL, r.HTMLURL)
}

type githubPush struct {
	Ref        string           `json:"ref"`
	After      string           `json:"after"`
	Deleted    bool             `json:"deleted"`
	Repository githubRepository `json:"repository"`
}

// githubPullRequest is a pull request event as GitHub and Gitea send it.  Gitea names the
// repositories of the head and the base by id beside them, and GitHub only within them.
type githubPullRequest struct {
	Action      string `json:"action"`
	PullRequest struct {
		HTMLURL string `json:"html_url"`
		Head    struct {
			Ref    string            `json:"ref"`
			SHA    string            `json:"sha"`
			RepoID int64             `json:"repo_id"`
			Repo   *githubRepository `json:"repo"`
		} `json:"head"`
		Base struct {
			RepoID int64             `json:"repo_id"`
			Repo   *githubRepository `json:"repo"`
		} `json:"base"`
	} `json:"pull_request"`
	Repository githubRepository `json:"repository"`
}

// repositoryID is the id of a pull request's head or base: the one given beside it, or the
// one within it, zero for one the forge no longer knows, as a deleted fork.
func repositoryID(beside int64, within *githubRepository) int64 {
	if beside != 0 {
		return beside
	}
	if within != nil {
		return within.ID
	}
	return 0
}

// event reads a pull request event of GitHub or Gitea.  wanted are the actions that
// bring commits to check, which the two name differently.
func (p githubPullRequest) event(name string, wanted ...string) Event {
	pr := p.PullRequest
	e := Event{Kind: PullRequest, Name: name, Addresses: p.Repository.addresses(),
		Branch: pr.Head.Ref, Commit: pr.Head.SHA, Page: pr.HTMLURL}
	head, base := repositoryID(pr.Head.RepoID, pr.Head.Repo), repositoryID(pr.Base.RepoID, pr.Base.Repo)
	switch {
	case !slices.Contains(wanted, p.Action):
		e.Kind, e.Ignored = Other, fmt.Sprintf("a pull request %s brings no commit to check", p.Action)
	case head == 0 || head != base:
		// The branch is in another repository, which the server never clones.
		e.Kind, e.Ignored = Other, "the pull request comes from a fork"
	}
	return e
}

func parseGitHub(name string, body []byte) (Event, error) {
	switch name {
	case "ping":
		return Event{Kind: Ping, Name: name}, nil
	case "push":
		var p githubPush
		if err := json.Unmarshal(body, &p); err != nil {
			return Event{}, fmt.Errorf("reading the push: %w", err)
		}
		e := Event{Kind: Push, Name: name, Addresses: p.Repository.addresses()}
		pushed(&e, p.Ref, p.After, p.Deleted)
		return e, nil
	case "pull_request":
		var p githubPullRequest
		if err := json.Unmarshal(body, &p); err != nil {
			return Event{}, fmt.Errorf("reading the pull request: %w", err)
		}
		return p.event(name, "opened", "reopened", "synchronize"), nil
	}
	return ignored(name), nil
}

func parseGitea(name string, body []byte) (Event, error) {
	switch name {
	case "push":
		var p githubPush
		if err := json.Unmarshal(body, &p); err != nil {
			return Event{}, fmt.Errorf("reading the push: %w", err)
		}
		e := Event{Kind: Push, Name: name, Addresses: p.Repository.addresses()}
		pushed(&e, p.Ref, p.After, false)
		return e, nil
	case "pull_request":
		var p githubPullRequest
		if err := json.Unmarshal(body, &p); err != nil {
			return Event{}, fmt.Errorf("reading the pull request: %w", err)
		}
		return p.event(name, "opened", "reopened", "synchronized"), nil
	}
	return ignored(name), nil
}

// gitlabProject is a project as GitLab describes it.
type gitlabProject struct {
	HTTPURL string `json:"git_http_url"`
	SSHURL  string `json:"git_ssh_url"`
	WebURL  string `json:"web_url"`
}

type gitlabPush struct {
	Ref     string        `json:"ref"`
	After   string        `json:"after"`
	Project gitlabProject `json:"project"`
}

type gitlabMergeRequest struct {
	Project          gitlabProject `json:"project"`
	ObjectAttributes struct {
		Action          string `json:"action"`
		SourceBranch    string `json:"source_branch"`
		SourceProjectID int64  `json:"source_project_id"`
		TargetProjectID int64  `json:"target_project_id"`
		URL             string `json:"url"`
		// OldRev is set on an update only when it brought commits, rather than a new
		// title or label.
		OldRev     string `json:"oldrev"`
		LastCommit struct {
			ID string `json:"id"`
		} `json:"last_commit"`
	} `json:"object_attributes"`
}

func parseGitLab(name string, body []byte) (Event, error) {
	switch name {
	case "Push Hook":
		var p gitlabPush
		if err := json.Unmarshal(body, &p); err != nil {
			return Event{}, fmt.Errorf("reading the push: %w", err)
		}
		e := Event{Kind: Push, Name: name, Addresses: addresses(p.Project.HTTPURL, p.Project.SSHURL, p.Project.WebURL)}
		pushed(&e, p.Ref, p.After, false)
		return e, nil
	case "Merge Request Hook":
		var p gitlabMergeRequest
		if err := json.Unmarshal(body, &p); err != nil {
			return Event{}, fmt.Errorf("reading the merge request: %w", err)
		}
		mr := p.ObjectAttributes
		e := Event{Kind: PullRequest, Name: name,
			Addresses: addresses(p.Project.HTTPURL, p.Project.SSHURL, p.Project.WebURL),
			Branch:    mr.SourceBranch, Commit: mr.LastCommit.ID, Page: mr.URL}
		switch {
		case mr.Action != "open" && mr.Action != "reopen" && (mr.Action != "update" || mr.OldRev == ""):
			e.Kind, e.Ignored = Other, "a merge request "+orNothing(mr.Action)+" brings no commit to check"
		case mr.SourceProjectID == 0 || mr.SourceProjectID != mr.TargetProjectID:
			e.Kind, e.Ignored = Other, "the merge request comes from a fork"
		}
		return e, nil
	}
	return ignored(name), nil
}

func orNothing(action string) string {
	if action == "" {
		return "with no action"
	}
	return action
}

// ignored is an event the server does not act on.
func ignored(name string) Event {
	if name == "" {
		return Event{Kind: Other, Ignored: "the delivery names no event"}
	}
	return Event{Kind: Other, Name: name, Ignored: "the server does not act on " + name + " events"}
}
