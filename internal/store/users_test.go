package store

import (
	"path/filepath"
	"testing"
)

func TestUsers(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if created, err := s.AddUser("Someone@example.org", "owner@example.org"); err != nil || !created {
		t.Fatalf("adding = %v, %v", created, err)
	}
	if created, _ := s.AddUser("someone@EXAMPLE.org", "other@example.org"); created {
		t.Error("the same login in another case was added twice")
	}
	if ok, _ := s.UserAllowed("SOMEONE@example.org"); !ok {
		t.Error("a login is compared with regard to case")
	}
	users, err := s.Users()
	if err != nil || len(users) != 1 || users[0].Login != "Someone@example.org" || users[0].AddedBy != "owner@example.org" {
		t.Fatalf("users = %+v, %v", users, err)
	}
	if removed, _ := s.RemoveUser("someone@example.org"); !removed {
		t.Error("not removed")
	}
	if removed, _ := s.RemoveUser("someone@example.org"); removed {
		t.Error("removed twice")
	}
	if ok, _ := s.UserAllowed("someone@example.org"); ok {
		t.Error("a removed login is still allowed")
	}
}

func TestValidLogin(t *testing.T) {
	for login, want := range map[string]bool{
		"anna.garcia@example.com": true,
		"Owner@Example.org":       true,
		"nobody":                  false,
		"@example.org":            false,
		"a@":                      false,
		"a b@example.org":         false,
		"a@b@example.org":         false,
		"<x>@example.org":         false,
	} {
		if got := ValidLogin(login); got != want {
			t.Errorf("%q: %v, want %v", login, got, want)
		}
	}
}
