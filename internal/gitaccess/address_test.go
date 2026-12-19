package gitaccess

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestParseAddress(t *testing.T) {
	for _, c := range []struct {
		method                     Method
		address                    string
		hostname, port, path, name string
	}{
		{SSH, "git@gitlab.example.org:acme/widgets.git", "gitlab.example.org", "", "acme/widgets", "widgets"},
		{SSH, "ssh://git@git.example.org:2222/acme/widgets.git", "git.example.org", "2222", "acme/widgets", "widgets"},
		{SSH, "ssh://git.example.org/srv/git/tools", "git.example.org", "", "srv/git/tools", "tools"},
		{SSH, "forgejo@192.0.2.1:/srv/repo.git", "192.0.2.1", "", "srv/repo", "repo"},
		{Token, "https://gitea.example.org/acme/widgets.git", "gitea.example.org", "", "acme/widgets", "widgets"},
		{Password, "https://git.example.org:8443/a/b/c/", "git.example.org", "8443", "a/b/c", "c"},
	} {
		a, err := ParseAddress(c.method, c.address)
		if err != nil {
			t.Errorf("%s %q: %v", c.method, c.address, err)
			continue
		}
		if a.URL != c.address || a.Hostname != c.hostname || a.Port != c.port || a.Path != c.path || a.Name() != c.name {
			t.Errorf("%s %q = %+v, name %q", c.method, c.address, a, a.Name())
		}
	}
}

// What git would read as a local path, a file, an option or another transport is refused,
// and so is an address holding a credential, which has to be given apart.
func TestParseAddressRefuses(t *testing.T) {
	for _, c := range []struct {
		method  Method
		address string
	}{
		{SSH, ""},
		{SSH, "/srv/git/repo"},
		{SSH, "file:///srv/git/repo"},
		{SSH, "ext::sh -c touch% /tmp/x"},
		{SSH, "-oProxyCommand=touch /tmp/x"},
		{SSH, "git@-oProxyCommand=x:repo"},
		{SSH, "ssh://-oProxyCommand=x/repo"},
		{SSH, "ssh://git:pass@git.example.org/repo"},
		{SSH, "git@git.example.org:"},
		{SSH, "git@git.example.org:../../etc"},
		{SSH, "https://git.example.org/acme/widgets"},
		{SSH, "C:repo"},
		{Token, "git@git.example.org:acme/widgets"},
		{Token, "http://git.example.org/acme/widgets"},
		{Token, "https://ana:s3cret@git.example.org/acme/widgets"},
		{Token, "https://token@git.example.org/acme/widgets"},
		{Token, "https://git.example.org/"},
		{Token, "https://git.example.org/acme/widgets?x=1"},
		{Password, "https://git.example.org/acme widgets"},
		{Token, "https://169.254.169.254/acme/widgets"},
		{SSH, "ssh://git@[fe80::1]/acme/widgets"},
		{SSH, "git@169.254.169.254:acme/widgets"},
		{"mail", "https://git.example.org/acme/widgets"},
	} {
		if a, err := ParseAddress(c.method, c.address); err == nil {
			t.Errorf("%s %q was taken: %+v", c.method, c.address, a)
		} else if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s %q: %v is not ErrInvalid", c.method, c.address, err)
		}
	}
}

func TestANameThatCannotBeTakenIsLeftToTheCaller(t *testing.T) {
	a, err := ParseAddress(SSH, "git@git.example.org:acme/.hidden")
	if err != nil {
		t.Fatal(err)
	}
	if a.Name() != "" {
		t.Errorf("name = %q", a.Name())
	}
	for name, want := range map[string]bool{"widgets": true, "a.b-c_d": true, "": false, ".x": false,
		"a/b": false, strings.Repeat("x", 101): false} {
		if ValidName(name) != want {
			t.Errorf("ValidName(%q) = %v", name, !want)
		}
	}
}

func TestOrigin(t *testing.T) {
	for address, want := range map[string]string{
		"https://Git.example.org/a/b":      "https://Git.example.org/",
		"https://git.example.org:8443/a/b": "https://git.example.org:8443/",
		"https://[2001:db8::1]/a/b":        "https://[2001:db8::1]/",
	} {
		a, err := ParseAddress(Token, address)
		if err != nil {
			t.Fatal(err)
		}
		if a.Origin() != want {
			t.Errorf("%s: origin %q, want %q", address, a.Origin(), want)
		}
	}
}

func TestMethodsAndHosts(t *testing.T) {
	for _, s := range []string{"ssh", "token", "password"} {
		if _, err := ParseMethod(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	if _, err := ParseMethod("agent"); !errors.Is(err, ErrInvalid) {
		t.Errorf("an unknown method: %v", err)
	}
	for _, s := range []string{"github", "gitlab", "gitea", "forgejo"} {
		for _, m := range []Method{SSH, Token, Password} {
			if _, err := ParseHost(s, m); err != nil {
				t.Errorf("%s over %s: %v", s, m, err)
			}
		}
	}
	// Over SSH a host may be of another kind, which only loses the links; over HTTPS the
	// kind decides how the token is sent.
	if _, err := ParseHost("", SSH); err != nil {
		t.Errorf("another host over SSH: %v", err)
	}
	for _, m := range []Method{Token, Password} {
		if _, err := ParseHost("", m); !errors.Is(err, ErrInvalid) {
			t.Errorf("another host over %s: %v", m, err)
		}
	}
	if _, err := ParseHost("bitbucket", SSH); !errors.Is(err, ErrInvalid) {
		t.Errorf("an unknown host: %v", err)
	}
}

func TestUsername(t *testing.T) {
	for _, c := range []struct {
		host   Host
		method Method
		given  string
		want   string
	}{
		{GitHub, Token, "ana", "x-access-token"},
		{GitLab, Token, "", "oauth2"},
		{Gitea, Token, "ana", "ana"},
		{Forgejo, Token, " ana ", "ana"},
		{GitHub, Password, "ana", "ana"},
	} {
		got, err := Username(c.host, c.method, c.given)
		if err != nil || got != c.want {
			t.Errorf("%s %s %q = %q, %v", c.host, c.method, c.given, got, err)
		}
	}
	for _, c := range []struct {
		host  Host
		given string
	}{{Gitea, ""}, {Forgejo, "a:b"}} {
		if _, err := Username(c.host, Token, c.given); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s %q: %v", c.host, c.given, err)
		}
	}
	if _, err := Username(GitLab, Password, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("a password without its account: %v", err)
	}
}

func TestLinks(t *testing.T) {
	for _, c := range []struct {
		host           Host
		address        string
		commit, branch string
	}{
		{GitHub, "https://github.com/acme/widgets.git", "https://github.com/acme/widgets/commit/", "https://github.com/acme/widgets/tree/"},
		{GitHub, "git@github.com:acme/widgets.git", "https://github.com/acme/widgets/commit/", "https://github.com/acme/widgets/tree/"},
		{GitLab, "ssh://git@GitLab.example.org:2222/group/sub/widgets.git", "https://gitlab.example.org/group/sub/widgets/-/commit/",
			"https://gitlab.example.org/group/sub/widgets/-/tree/"},
		{Gitea, "https://gitea.example.org:3000/acme/widgets", "https://gitea.example.org:3000/acme/widgets/commit/",
			"https://gitea.example.org:3000/acme/widgets/src/branch/"},
		{Forgejo, "forgejo@git.example.org:acme/widgets.git", "https://git.example.org/acme/widgets/commit/",
			"https://git.example.org/acme/widgets/src/branch/"},
		{Other, "git@git.example.org:acme/widgets.git", "", ""},
		{GitHub, "/srv/git/widgets", "", ""},
		{GitHub, "", "", ""},
	} {
		got := LinksOf(c.host, c.address)
		if got.Commit != c.commit || got.Branch != c.branch {
			t.Errorf("%s %q = %+v", c.host, c.address, got)
		}
	}
}

func TestNewKey(t *testing.T) {
	k, err := NewKey("saarbar@widgets")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(k.Private))
	if err != nil {
		t.Fatalf("the private key does not parse: %v", err)
	}
	public, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(k.Public))
	if err != nil {
		t.Fatalf("the public key does not parse: %v", err)
	}
	if comment != "saarbar@widgets" || public.Type() != ssh.KeyAlgoED25519 {
		t.Errorf("public key %s, comment %q", public.Type(), comment)
	}
	if string(signer.PublicKey().Marshal()) != string(public.Marshal()) {
		t.Error("the halves are of two keys")
	}
	if k.Fingerprint != ssh.FingerprintSHA256(public) || !strings.HasPrefix(k.Fingerprint, "SHA256:") {
		t.Errorf("fingerprint %q", k.Fingerprint)
	}
	other, err := NewKey("")
	if err != nil {
		t.Fatal(err)
	}
	if other.Public == k.Public || strings.Count(other.Public, " ") != 1 {
		t.Errorf("second key %q", other.Public)
	}
}

func TestHostKeyFingerprints(t *testing.T) {
	k, err := NewKey("")
	if err != nil {
		t.Fatal(err)
	}
	lines := "git.example.org " + k.Public + "\n[git.example.org]:2222 " + k.Public + "\nnot a key\n"
	got := HostKeyFingerprints(lines)
	if len(got) != 2 || got[0] != "ssh-ed25519 "+k.Fingerprint {
		t.Errorf("fingerprints %v", got)
	}
	if HostKeyFingerprints("") != nil {
		t.Error("no line gave a fingerprint")
	}
}
