package store

import (
	"errors"
	"testing"
	"time"
)

func TestASessionsLife(t *testing.T) {
	s := open(t)
	now := time.Now().UTC().Truncate(time.Second)
	in := Session{Login: "ana@example.com", Name: "Ana", Provider: "google",
		CreatedAt: now, SeenAt: now, ExpiresAt: now.Add(7 * 24 * time.Hour)}
	if err := s.CreateSession("h1", in); err != nil {
		t.Fatal(err)
	}
	got, err := s.SessionByHash("h1")
	if err != nil || got != in {
		t.Fatalf("session = %+v (%v), want %+v", got, err, in)
	}
	later := now.Add(time.Hour)
	if err := s.TouchSession("h1", later); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.SessionByHash("h1"); !got.SeenAt.Equal(later) {
		t.Errorf("seen at %s, want %s", got.SeenAt, later)
	}
	if err := s.DeleteSession("h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByHash("h1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an ended session is still read: %v", err)
	}
}

func TestSessionsOutliveNeitherTheirTimeNorTheirUser(t *testing.T) {
	s := open(t)
	now := time.Now().UTC()
	old := Session{Login: "bob@example.com", Provider: "google",
		CreatedAt: now.Add(-8 * 24 * time.Hour), SeenAt: now.Add(-8 * 24 * time.Hour), ExpiresAt: now.Add(-time.Hour)}
	if err := s.CreateSession("old", old); err != nil {
		t.Fatal(err)
	}
	// Creating another drops the one whose time is up.
	ana := Session{Login: "ana@example.com", Provider: "google", CreatedAt: now, SeenAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := s.CreateSession("new", ana); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByHash("old"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an expired session was kept: %v", err)
	}
	// Removing a user ends their sessions, whatever case the login is written in.
	if _, err := s.AddUser("ana@example.com", "test"); err != nil {
		t.Fatal(err)
	}
	if removed, err := s.RemoveUser("Ana@Example.com"); err != nil || !removed {
		t.Fatalf("removed = %v (%v)", removed, err)
	}
	if _, err := s.SessionByHash("new"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a removed user's session was kept: %v", err)
	}
}

func TestAuditEventsAreListedNewestFirst(t *testing.T) {
	s := open(t)
	for _, kind := range []string{AuditSignIn, AuditSignOut} {
		if err := s.Audit(kind, "ana@example.com", "198.51.100.7", "google"); err != nil {
			t.Fatal(err)
		}
	}
	events, err := s.AuditEvents(10)
	if err != nil || len(events) != 2 || events[0].Kind != AuditSignOut || events[1].Address != "198.51.100.7" {
		t.Fatalf("events = %+v (%v)", events, err)
	}
}
