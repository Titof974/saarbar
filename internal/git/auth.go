package git

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Auth is how git proves to a remote that the server may read it.  The zero value sends
// nothing, which is how a public repository or a local path is read.
//
// A repository of the GitHub organization sends the organization's token; one added by hand
// sends its own credentials over HTTPS, or its own key over SSH, and never the token.
// Whatever it sends reaches git through its environment and a temporary directory, so it
// is written neither into a checkout's configuration nor onto a command line that any
// process on the host may list.
type Auth struct {
	// GitHubToken is sent to https://github.com/ alone, as the organization's
	// repositories are cloned.
	GitHubToken string
	// Origin and Username and Secret send a basic authorization to the one origin,
	// https://host[:port]/, that an HTTPS repository added by hand is at.
	Origin   string
	Username string
	Secret   string
	// SSHKey is the private key, in OpenSSH's PEM form, of a repository reached over SSH.
	SSHKey string
	// KnownHosts are the keys the host was found with before, as known_hosts lines.  Empty,
	// the keys the host first answers with are accepted and returned; given, any other
	// key is refused, as a host that changed its key or one that stands in for it.
	KnownHosts string
	// Restrict allows only the https and ssh transports, for an address a person typed:
	// never a local path, a file, or a transport that runs a command.
	Restrict bool
}

// session is what one sequence of git commands runs with: the environment, and the
// directory holding an SSH key and the hosts it knows, removed when done.
type session struct {
	env        []string
	dir        string
	knownHosts string
	secrets    []string
}

// open prepares a session.  An SSH key is written to a directory only the server's user
// reads, since ssh reads keys from files alone; the directory goes when the session closes.
func (a Auth) open() (*session, error) {
	s := &session{}
	if a.Restrict {
		s.env = append(s.env, "GIT_ALLOW_PROTOCOL=https:ssh")
	}
	switch {
	case a.SSHKey != "":
		dir, err := os.MkdirTemp("", "saarbar-ssh-")
		if err != nil {
			return nil, err
		}
		s.dir = dir
		key := filepath.Join(dir, "key")
		s.knownHosts = filepath.Join(dir, "known_hosts")
		if err := os.WriteFile(key, []byte(strings.TrimSpace(a.SSHKey)+"\n"), 0o600); err != nil {
			s.close()
			return nil, err
		}
		if err := os.WriteFile(s.knownHosts, []byte(a.KnownHosts), 0o600); err != nil {
			s.close()
			return nil, err
		}
		checking := "yes"
		if strings.TrimSpace(a.KnownHosts) == "" {
			checking = "accept-new"
		}
		// -F /dev/null: no configuration of the host's own, which could name another key
		// or a proxy command.  BatchMode: no prompt, which would hang the check.
		s.env = append(s.env, "GIT_SSH_COMMAND=ssh -F /dev/null -i "+quote(key)+
			" -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o LogLevel=ERROR"+
			" -o HashKnownHosts=no -o UpdateHostKeys=no -o StrictHostKeyChecking="+checking+
			" -o UserKnownHostsFile="+quote(s.knownHosts))
		s.secrets = append(s.secrets, a.SSHKey)
	case a.Origin != "":
		basic := base64.StdEncoding.EncodeToString([]byte(a.Username + ":" + a.Secret))
		s.env = append(s.env, header(a.Origin, basic)...)
		s.secrets = append(s.secrets, a.Secret, basic)
	case a.GitHubToken != "":
		s.env = append(s.env, githubAuth(a.GitHubToken)...)
		s.secrets = append(s.secrets, a.GitHubToken)
	}
	return s, nil
}

// header is the environment that has git send a basic authorization to origin alone.
//
// git sends an extra header on every request of a fetch, the ones a redirect leads to
// included, whatever host they reach: so it follows no redirect, and a repository that
// moved is refused rather than handing its credentials to wherever it points.
func header(origin, basic string) []string {
	return []string{
		"GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=http." + origin + ".extraheader",
		"GIT_CONFIG_VALUE_0=Authorization: Basic " + basic,
		"GIT_CONFIG_KEY_1=http.followRedirects",
		"GIT_CONFIG_VALUE_1=false",
	}
}

// hostKeys reads the keys ssh recorded at the first contact, empty when the session had
// none to record or was given them.
func (s *session) hostKeys(given string) string {
	if s.knownHosts == "" || strings.TrimSpace(given) != "" {
		return ""
	}
	b, err := os.ReadFile(s.knownHosts)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (s *session) close() {
	if s.dir != "" {
		os.RemoveAll(s.dir)
	}
}

// minMasked is the shortest secret masked: a shorter one is as likely a part of git's own
// words, which masking it would garble, and is no secret worth the name anyway.
const minMasked = 4

// mask takes every secret of the session out of an error, git's own messages being
// passed on to the check and the log.  None should be there; this keeps it so.
func (s *session) mask(err error) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	masked := text
	for _, secret := range s.secrets {
		if len(secret) >= minMasked {
			masked = strings.ReplaceAll(masked, secret, "***")
		}
	}
	if masked == text {
		return err
	}
	return errors.New(masked)
}

// quote makes a path one word of the shell command git runs ssh through.
func quote(path string) string {
	return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}

// Branches lists the branches of the repository at url, and names the one the remote's
// HEAD points at, which is what a picker offers first.  It reads the refs alone, which is
// also how access is checked: the answer needs exactly the right a check needs.  The host
// keys are those ssh recorded at the first contact, for the caller to keep.
func Branches(ctx context.Context, url string, auth Auth) (branches []string, head, hostKeys string, err error) {
	s, err := auth.open()
	if err != nil {
		return nil, "", "", err
	}
	defer s.close()
	out, err := output(ctx, os.TempDir(), s.env, "ls-remote", "--symref", "--end-of-options", url)
	if err != nil {
		return nil, "", "", s.mask(fmt.Errorf("reading the branches of %s: %w", url, err))
	}
	for line := range strings.SplitSeq(out, "\n") {
		left, ref, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		if target, isLink := strings.CutPrefix(left, "ref: "); isLink {
			if ref == "HEAD" {
				head = strings.TrimPrefix(target, "refs/heads/")
			}
			continue
		}
		if name, isBranch := strings.CutPrefix(ref, "refs/heads/"); isBranch {
			branches = append(branches, name)
		}
	}
	return branches, head, s.hostKeys(auth.KnownHosts), nil
}

// Tags lists the tags of the repository at url, by name, as the remote holds them: one
// exchange of refs, as Branches makes, with no history fetched.  The host keys are those ssh
// recorded at the first contact, for the caller to keep.
func Tags(ctx context.Context, url string, auth Auth) (tags []string, hostKeys string, err error) {
	s, err := auth.open()
	if err != nil {
		return nil, "", err
	}
	defer s.close()
	// --refs leaves out the ^{} lines that name what an annotated tag points to.
	out, err := output(ctx, os.TempDir(), s.env, "ls-remote", "--tags", "--refs", "--end-of-options", url)
	if err != nil {
		return nil, "", s.mask(fmt.Errorf("reading the tags of %s: %w", url, err))
	}
	for line := range strings.SplitSeq(out, "\n") {
		_, ref, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		if name, isTag := strings.CutPrefix(ref, "refs/tags/"); isTag && name != "" {
			tags = append(tags, name)
		}
	}
	return tags, s.hostKeys(auth.KnownHosts), nil
}
