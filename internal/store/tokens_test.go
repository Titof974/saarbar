package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// A person's tokens are theirs alone: listed, used and revoked by their login, found by
// their hash, bounded in number, and gone with the person.
func TestPersonalTokens(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.AddUser("ana@example.org", "owner@example.org"); err != nil {
		t.Fatal(err)
	}
	made, err := s.CreatePersonalToken("ana@example.org", "laptop", "hash-1", "sbr_abcd")
	if err != nil || made.ID == 0 || made.CreatedAt == "" {
		t.Fatalf("made = %+v, %v", made, err)
	}
	if _, err := s.CreatePersonalToken("bea@example.org", "ci", "hash-1", "sbr_abcd"); err == nil {
		t.Error("a hash was kept twice")
	}
	found, err := s.PersonalTokenByHash("hash-1")
	if err != nil || found.Login != "ana@example.org" || found.Name != "laptop" || found.LastUsedAt != "" {
		t.Fatalf("found = %+v, %v", found, err)
	}
	if _, err := s.PersonalTokenByHash("hash-2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown hash = %v", err)
	}
	if err := s.TouchPersonalToken(made.ID, time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if found, _ := s.PersonalTokenByHash("hash-1"); found.LastUsedAt != "2026-11-30T09:00:00Z" {
		t.Errorf("last used = %q", found.LastUsedAt)
	}
	// Another person neither lists nor revokes it.
	if theirs, _ := s.PersonalTokens("bea@example.org"); len(theirs) != 0 {
		t.Errorf("bea lists %+v", theirs)
	}
	if err := s.DeletePersonalToken("bea@example.org", made.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("bea revoking ana's token = %v", err)
	}
	for i := 1; i < MaxPersonalTokens; i++ {
		if _, err := s.CreatePersonalToken("ANA@example.org", "more", fmt.Sprintf("more-%d", i), "sbr_more"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreatePersonalToken("ana@example.org", "one too many", "over", "sbr_over"); !errors.Is(err, ErrTooManyTokens) {
		t.Errorf("token %d = %v", MaxPersonalTokens+1, err)
	}
	mine, err := s.PersonalTokens("ana@example.org")
	if err != nil || len(mine) != MaxPersonalTokens || mine[len(mine)-1].ID != made.ID {
		t.Fatalf("ana's tokens = %d, %v", len(mine), err)
	}
	if err := s.DeletePersonalToken("ana@example.org", made.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PersonalTokenByHash("hash-1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a revoked token is found: %v", err)
	}
	if _, err := s.RemoveUser("ana@example.org"); err != nil {
		t.Fatal(err)
	}
	if left, _ := s.PersonalTokens("ana@example.org"); len(left) != 0 {
		t.Errorf("a removed person keeps %d tokens", len(left))
	}
}
