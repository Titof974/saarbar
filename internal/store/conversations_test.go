package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestAConversationIsItsOwnersAlone(t *testing.T) {
	s := open(t)
	c, err := s.AddConversation("ana@example.org", "  Which prototype pollution\nvulnerabilities affect our branches, and what fixes them, on every project we hold?  ")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.Title, "Which prototype pollution vulnerabilities") || !strings.HasSuffix(c.Title, "…") ||
		len([]rune(c.Title)) != titleLength {
		t.Errorf("title = %q", c.Title)
	}
	turn := Turn{Question: "Which…?", Focus: "CVE-2020-8203", Repositories: []string{"shop"}, Answer: json.RawMessage(`{"answer":"x"}`)}
	if err := s.AddTurn(c.ID, "ana@example.org", turn); err != nil {
		t.Fatal(err)
	}
	if err := s.AddTurn(c.ID, "ana@example.org", Turn{Question: "And?", Answer: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddTurn(c.ID, "bob@example.org", turn); !errors.Is(err, ErrNotFound) {
		t.Errorf("another's turn = %v, want ErrNotFound", err)
	}
	got, turns, err := s.Conversation(c.ID, "ana@example.org")
	if err != nil || got.Turns != 2 || len(turns) != 2 {
		t.Fatalf("conversation = %+v, %d turns, %v", got, len(turns), err)
	}
	if turns[0].Position != 1 || turns[0].Focus != "CVE-2020-8203" || turns[0].Repositories[0] != "shop" ||
		string(turns[0].Answer) != `{"answer":"x"}` || len(turns[1].Repositories) != 0 {
		t.Errorf("turns = %+v", turns)
	}
	if _, _, err := s.Conversation(c.ID, "bob@example.org"); !errors.Is(err, ErrNotFound) {
		t.Errorf("another's read = %v, want ErrNotFound", err)
	}
	other, _ := s.AddConversation("ana@example.org", "Later")
	list, err := s.Conversations("ana@example.org", 10)
	if err != nil || len(list) != 2 || list[0].ID != other.ID || list[1].Turns != 2 {
		t.Errorf("list = %+v, %v; want the latest first", list, err)
	}
	if list, _ := s.Conversations("bob@example.org", 10); len(list) != 0 {
		t.Errorf("bob's list = %+v", list)
	}
	if err := s.DeleteConversation(c.ID, "bob@example.org"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting another's = %v", err)
	}
	if err := s.DeleteConversation(c.ID, "ana@example.org"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Conversation(c.ID, "ana@example.org"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deleted conversation = %v", err)
	}
	var left int
	s.db.QueryRow(`SELECT COUNT(*) FROM conversation_turn`).Scan(&left)
	if left != 0 {
		t.Errorf("%d turns outlived their conversation", left)
	}
}

func TestAConversationIsBounded(t *testing.T) {
	s := open(t)
	c, _ := s.AddConversation("ana@example.org", "q")
	for range MaxTurns {
		if err := s.AddTurn(c.ID, "ana@example.org", Turn{Question: "q", Answer: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddTurn(c.ID, "ana@example.org", Turn{Question: "q", Answer: json.RawMessage(`{}`)}); !errors.Is(err, ErrFull) {
		t.Errorf("one turn too many = %v, want ErrFull", err)
	}
}
