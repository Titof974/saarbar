package gitaccess

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Key is a key pair the server makes for a repository reached over SSH.
type Key struct {
	// Private is the private key in OpenSSH's PEM form, which ssh reads with -i.  It is
	// sealed before it is stored and never leaves the server.
	Private string
	// Public is the public key as an authorized_keys line, which the host is given.
	Public string
	// Fingerprint is the public key's SHA256 fingerprint, as hosts show their deploy keys.
	Fingerprint string
}

// NewKey makes an Ed25519 key pair, whose public half carries comment.  Ed25519 is what
// every host of the four takes as a deploy key, and its keys are short to paste.
func NewKey(comment string) (Key, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Key{}, err
	}
	block, err := ssh.MarshalPrivateKey(private, comment)
	if err != nil {
		return Key{}, err
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		return Key{}, err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPublic)))
	if comment != "" {
		line += " " + comment
	}
	return Key{
		Private:     string(pem.EncodeToMemory(block)),
		Public:      line,
		Fingerprint: ssh.FingerprintSHA256(sshPublic),
	}, nil
}

// Fingerprint is the SHA256 fingerprint of a public key given as an authorized_keys line,
// empty for a line that is none.
func Fingerprint(public string) string {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(public))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(key)
}

// HostKeyFingerprints names the keys of known_hosts lines by their SHA256 fingerprints,
// which is how an admin compares them with what the host publishes.  A line that is not a
// key is left out.
func HostKeyFingerprints(knownHosts string) []string {
	var out []string
	rest := []byte(knownHosts)
	for len(rest) > 0 {
		_, _, key, _, next, err := ssh.ParseKnownHosts(rest)
		if err != nil {
			break
		}
		out = append(out, key.Type()+" "+ssh.FingerprintSHA256(key))
		rest = next
	}
	return out
}
