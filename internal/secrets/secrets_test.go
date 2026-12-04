package secrets

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// testKey is a key made for the tests, a pattern no one would take for a real one.
func testKey(b byte) []byte { return bytes.Repeat([]byte{b}, KeySize) }

func TestSealOpens(t *testing.T) {
	s, err := New(testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := s.Seal("test-api-key-0000")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "test-api-key") {
		t.Fatalf("sealed = %q, which shows the value", sealed)
	}
	if !strings.HasPrefix(sealed, "v1:"+s.ID()+":") || KeyOf(sealed) != s.ID() {
		t.Errorf("sealed = %q, want it to name key %s", sealed, s.ID())
	}
	plain, err := s.Open(sealed)
	if err != nil || plain != "test-api-key-0000" {
		t.Errorf("Open = %q, %v", plain, err)
	}
	again, _ := s.Seal("test-api-key-0000")
	if again == sealed {
		t.Error("two seals of one value are the same: the nonce is not fresh")
	}
}

func TestOpenRefusesAnotherKeysValue(t *testing.T) {
	a, _ := New(testKey(1))
	b, _ := New(testKey(2))
	sealed, _ := a.Seal("value")
	if _, err := b.Open(sealed); !errors.Is(err, ErrOtherKey) {
		t.Errorf("Open under another key = %v, want ErrOtherKey", err)
	}
	// Relabelled as the other key's, it still does not open: the id is authenticated.
	relabelled := "v1:" + b.ID() + sealed[len("v1:"+a.ID()):]
	if _, err := b.Open(relabelled); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Open of a relabelled value = %v, want ErrCorrupt", err)
	}
}

func TestOpenRefusesWhatSealDidNotWrite(t *testing.T) {
	s, _ := New(testKey(1))
	sealed, _ := s.Seal("value")
	raw, _ := base64.StdEncoding.DecodeString(sealed[len("v1:"+s.ID()+":"):])
	raw[len(raw)-1] ^= 1
	tampered := "v1:" + s.ID() + ":" + base64.StdEncoding.EncodeToString(raw)
	for _, v := range []string{"", "plain", "v2:" + s.ID() + ":AAAA", "v1:" + s.ID(),
		"v1:" + s.ID() + ":not base64!", "v1:" + s.ID() + ":AAAA", tampered} {
		if _, err := s.Open(v); !errors.Is(err, ErrCorrupt) {
			t.Errorf("Open(%q) = %v, want ErrCorrupt", v, err)
		}
	}
	if KeyOf("plain") != "" || KeyOf("v1:nocolon") != "" {
		t.Error("KeyOf names a key for what Seal did not write")
	}
}

func TestParseKey(t *testing.T) {
	text := base64.StdEncoding.EncodeToString(testKey(3)) + "\n"
	key, err := ParseKey(text)
	if err != nil || !bytes.Equal(key, testKey(3)) {
		t.Fatalf("ParseKey = %x, %v", key, err)
	}
	for _, bad := range []string{"not base64!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := ParseKey(bad); err == nil {
			t.Errorf("ParseKey(%q) accepted it", bad)
		}
	}
	if s, err := Parse(text); err != nil || s.ID() == "" {
		t.Errorf("Parse = %v", err)
	}
	if _, err := Parse("not base64!"); err == nil {
		t.Error("Parse accepted what is no key")
	}
	if _, err := New([]byte("short")); err == nil {
		t.Error("New accepted a short key")
	}
}
