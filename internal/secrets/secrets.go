// Package secrets seals the credentials the server keeps in its database, such as a model
// provider's API key, with a key the operator gives it and the database never holds.
//
// A sealed value is AES-256-GCM, under a key the operator generates once, and it names
// the key that sealed it, so a value sealed under another key is told apart from one that
// was tampered with, and the key can later be rotated.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// KeySize is the size of a key, in bytes: AES-256.
const KeySize = 32

// version prefixes what Seal writes, so that another scheme can come after this one.
const version = "v1"

// ErrOtherKey is answered by Open for a value another key sealed.
var ErrOtherKey = errors.New("sealed under another key than the server's")

// ErrCorrupt is answered by Open for a value that is not one Seal wrote, or was changed.
var ErrCorrupt = errors.New("not a sealed value, or one that was changed")

// Sealer seals and opens values under one key.  A nil Sealer is a server given no key,
// which seals nothing.
type Sealer struct {
	id   string
	aead cipher.AEAD
}

// ParseKey reads a key as the operator writes it: 32 random bytes in standard base64,
// what `openssl rand -base64 32` prints.  Spaces around it are ignored.
func ParseKey(text string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil {
		return nil, fmt.Errorf("the key is not base64: %w", err)
	}
	if len(key) != KeySize {
		return nil, fmt.Errorf("the key is %d bytes, not %d: make one with openssl rand -base64 %d",
			len(key), KeySize, KeySize)
	}
	return key, nil
}

// Parse returns a sealer under a key as the operator writes it, which ParseKey reads.
func Parse(text string) (*Sealer, error) {
	key, err := ParseKey(text)
	if err != nil {
		return nil, err
	}
	return New(key)
}

// New returns a sealer under the key.
func New(key []byte) (*Sealer, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("the key is %d bytes, not %d", len(key), KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	// The key's id is a digest of it, short enough to store beside each value and long
	// enough that two keys an operator holds are not taken for one another.
	sum := sha256.Sum256(key)
	return &Sealer{id: hex.EncodeToString(sum[:4]), aead: aead}, nil
}

// ID names the key, as each value it seals records.
func (s *Sealer) ID() string { return s.id }

// Seal encrypts a value: v1:<key id>:<nonce and ciphertext in base64>.  The key id is
// bound to the ciphertext, so moving a value to another key's prefix does not open it.
func (s *Sealer) Seal(plain string) (string, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := s.aead.Seal(nonce, nonce, []byte(plain), []byte(s.id))
	return version + ":" + s.id + ":" + base64.StdEncoding.EncodeToString(sealed), nil
}

// Open decrypts what Seal wrote under the same key.
func (s *Sealer) Open(sealed string) (string, error) {
	v, rest, ok := strings.Cut(sealed, ":")
	if !ok || v != version {
		return "", ErrCorrupt
	}
	id, body, ok := strings.Cut(rest, ":")
	if !ok {
		return "", ErrCorrupt
	}
	if id != s.id {
		return "", ErrOtherKey
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil || len(raw) < s.aead.NonceSize() {
		return "", ErrCorrupt
	}
	nonce, text := raw[:s.aead.NonceSize()], raw[s.aead.NonceSize():]
	plain, err := s.aead.Open(nil, nonce, text, []byte(id))
	if err != nil {
		return "", ErrCorrupt
	}
	return string(plain), nil
}

// KeyOf names the key a sealed value was sealed under, empty for what Seal did not write.
func KeyOf(sealed string) string {
	v, rest, ok := strings.Cut(sealed, ":")
	if !ok || v != version {
		return ""
	}
	id, _, ok := strings.Cut(rest, ":")
	if !ok {
		return ""
	}
	return id
}
