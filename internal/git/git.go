// Package git maintains one shallow checkout per repository branch.
package git

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Checkout is a working directory holding one branch of one repository.
type Checkout struct {
	Dir    string
	Commit string
	Tags   []string // tags the remote points at Commit
	// HostKeys are the keys an SSH host answered with at the first contact, as known_hosts
	// lines, for the caller to keep and give back; empty otherwise.
	HostKeys string
}

// Fetch brings the checkout of branch under root up to date and returns it.  The
// repository is cloned on the first call.  Only the tip commit is fetched: the scanner
// reads the working tree, not the history.
//
// A commit names what to check out rather than the branch's tip, so that a check answers
// about the state it was asked about even if the branch moves meanwhile.  It is fetched
// directly where the remote allows naming a commit, and otherwise has to be what the branch
// already carries.  Whether the branch contains it is not checked: establishing that needs
// the history a shallow fetch exists to avoid, so the branch says where the caller places
// the commit and the commit says what was scanned.
//
// auth is what the remote is read with: see Auth.
func Fetch(ctx context.Context, root, repository, url, branch, commit string, auth Auth) (Checkout, error) {
	return FetchRef(ctx, root, repository, url, branch, branchRef(branch), commit, auth)
}

// branchRef is the ref a branch's name stands for.  git reads a bare name as a tag's before
// a branch's, so the branch is asked for in full.  A name that is a full ref already, as
// refs/pull/7/head or the HEAD a pipeline on a detached checkout sends, is kept as it is.
func branchRef(name string) string {
	if name == "HEAD" || strings.HasPrefix(name, "refs/") {
		return name
	}
	return "refs/heads/" + name
}

// FetchRef is Fetch of the ref the remote names, as refs/tags/v1.2.0, into the checkout of
// the branch of a name, so that a tag is never taken for a branch of the same name, nor a
// branch for a tag, and its checkout is found by the name as any other is.  The ref is given
// in full: git would read a bare name as a tag's first.
func FetchRef(ctx context.Context, root, repository, url, branch, ref, commit string, auth Auth) (_ Checkout, err error) {
	dir := filepath.Join(root, repository, checkoutDir(branch))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Checkout{}, err
	}
	s, err := auth.open()
	if err != nil {
		return Checkout{}, err
	}
	defer s.close()
	defer func() { err = s.mask(err) }()
	env := s.env
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		if err := run(ctx, dir, env, "init", "--quiet"); err != nil {
			return Checkout{}, err
		}
		if err := run(ctx, dir, env, "remote", "add", "origin", url); err != nil {
			return Checkout{}, err
		}
	}
	// The remote may have moved since the checkout was created.
	if err := run(ctx, dir, env, "remote", "set-url", "origin", url); err != nil {
		return Checkout{}, err
	}
	want := ref
	if commit != "" {
		want = commit
	}
	// --end-of-options: what follows is a remote and a name, whatever they start with.
	if err := run(ctx, dir, env, "fetch", "--depth", "1", "--quiet", "--end-of-options", "origin", want); err != nil {
		if commit == "" {
			return Checkout{}, fmt.Errorf("fetching %s of %s: %w", branch, url, err)
		}
		// The remote refuses to serve a commit by name, so it has to be the one the
		// branch carries.
		if err := run(ctx, dir, env, "fetch", "--depth", "1", "--quiet", "--end-of-options", "origin", ref); err != nil {
			return Checkout{}, fmt.Errorf("fetching %s of %s: %w", branch, url, err)
		}
	}
	if err := run(ctx, dir, env, "checkout", "--detach", "--force", "FETCH_HEAD"); err != nil {
		return Checkout{}, err
	}
	// Files left by a previous checkout would be scanned as if they were part of this
	// branch.
	if err := run(ctx, dir, env, "clean", "-xdfq"); err != nil {
		return Checkout{}, err
	}
	head, err := output(ctx, dir, env, "rev-parse", "HEAD")
	if err != nil {
		return Checkout{}, err
	}
	if commit != "" && head != commit {
		return Checkout{}, fmt.Errorf("%s of %s is at %s, not the commit asked for %s",
			branch, url, head, commit)
	}
	// Tags are read from the remote rather than fetched: naming them costs one exchange
	// of refs, while fetching them would pull the history they point into.
	tags, err := tagsAt(ctx, dir, env, head)
	if err != nil {
		return Checkout{}, err
	}
	return Checkout{Dir: dir, Commit: head, Tags: tags, HostKeys: s.hostKeys(auth.KnownHosts)}, nil
}

// tagsAt names the remote tags pointing at commit.  A lightweight tag resolves to the
// commit directly; an annotated one resolves through its tag object, which the remote
// lists under the same name with a `^{}` suffix.
func tagsAt(ctx context.Context, dir string, env []string, commit string) ([]string, error) {
	out, err := output(ctx, dir, env, "ls-remote", "--tags", "origin")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var tags []string
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		sha, ref, ok := strings.Cut(line, "\t")
		if !ok || sha != commit {
			continue
		}
		name := strings.TrimSuffix(strings.TrimPrefix(ref, "refs/tags/"), "^{}")
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		tags = append(tags, name)
	}
	sort.Strings(tags)
	return tags, nil
}

// Remove drops the checkouts of a repository.
func Remove(root, repository string) error {
	return os.RemoveAll(filepath.Join(root, repository))
}

// RemoveBranch drops the checkout of one branch, leaving the other branches of the
// repository as they are.
func RemoveBranch(root, repository, branch string) error {
	return os.RemoveAll(filepath.Join(root, repository, checkoutDir(branch)))
}

// githubAuth is the environment that has git send token to github.com, as the password of
// a basic authorization, which is how GitHub takes a token over HTTPS.  The header is
// configured for https://github.com/ alone, so no other remote ever receives it.
func githubAuth(token string) []string {
	if token == "" {
		return nil
	}
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	return []string{
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.https://github.com/.extraheader",
		"GIT_CONFIG_VALUE_0=Authorization: Basic " + basic,
	}
}

func command(ctx context.Context, dir string, env []string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	// Prompting for credentials would hang the check until its timeout.
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "GCM_INTERACTIVE=never")
	cmd.Env = append(cmd.Env, env...)
	return cmd
}

func run(ctx context.Context, dir string, env []string, args ...string) error {
	cmd := command(ctx, dir, env, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func output(ctx context.Context, dir string, env []string, args ...string) (string, error) {
	cmd := command(ctx, dir, env, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// sanitize turns a branch name into a single directory name.  Branch names contain
// slashes and would otherwise nest.
func sanitize(branch string) string {
	return strings.NewReplacer("/", "_", string(filepath.Separator), "_").Replace(branch)
}

// maxPlainName is the longest name a directory takes as it is.  With the suffix below it
// stays within the 255 bytes a file system allows.
const maxPlainName = 200

var (
	// plainName is a name that means the same directory to every file system, and that
	// cannot be mistaken for the current or the parent directory.
	plainName = regexp.MustCompile(`^[a-z0-9._-]*[a-z0-9_-][a-z0-9._-]*$`)
	// hashed is the suffix of a name that is not plain.
	hashed = regexp.MustCompile(`-[0-9a-f]{16}$`)
)

// checkoutDir is the directory of a branch's checkout.  Sanitizing alone maps a/b and a_b to
// one directory, and a file system that ignores case does the same to Main and main, so any
// name that is not plain carries a hash of the whole name.  A name that already ends like
// such a hash carries one too, or it could be taken for the hashed form of another.
func checkoutDir(branch string) string {
	if len(branch) <= maxPlainName && plainName.MatchString(branch) && !hashed.MatchString(branch) {
		return branch
	}
	name := sanitize(branch)
	if len(name) > maxPlainName {
		// Cut on a character: some file systems refuse a name that is not valid UTF-8.
		name = strings.ToValidUTF8(name[:maxPlainName], "")
	}
	sum := sha256.Sum256([]byte(branch))
	return name + "-" + hex.EncodeToString(sum[:8])
}
