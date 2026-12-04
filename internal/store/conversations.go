package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

// MaxTurns bounds a conversation: past it, a question starts a new one.  The model is given
// the latest turns alone, so a longer one would only grow the page.
const MaxTurns = 50

// ErrFull is answered when a conversation holds MaxTurns already.
var ErrFull = errors.New("the conversation is full")

// Conversation is a question and its follow-ups, as its owner's history lists it.
type Conversation struct {
	ID        int64  `json:"id"`
	Title     string `json:"title"`
	Turns     int    `json:"turns"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// Turn is one question of a conversation and what it got.
type Turn struct {
	Position int    `json:"position"`
	Question string `json:"question"`
	Focus    string `json:"focus,omitempty"`
	// Repositories are those its evidence came from: the answer is shown only while the
	// owner still sees every one of them.
	Repositories []string `json:"repositories"`
	AskedAt      string   `json:"asked_at"`
	// Answer is the answer whole, as the API gave it.
	Answer json.RawMessage `json:"answer"`
}

// titleLength bounds a conversation's title, in characters: its first question, cut.
const titleLength = 80

// AddConversation starts a conversation, titled by its first question.
func (s *Store) AddConversation(owner, question string) (Conversation, error) {
	title := strings.Join(strings.Fields(question), " ")
	if utf8.RuneCountInString(title) > titleLength {
		title = strings.TrimSpace(string([]rune(title)[:titleLength-1])) + "…"
	}
	now := Now()
	res, err := s.db.Exec(`INSERT INTO conversation (owner, title, created_at, updated_at) VALUES (?, ?, ?, ?)`,
		owner, title, now, now)
	if err != nil {
		return Conversation{}, err
	}
	id, err := res.LastInsertId()
	return Conversation{ID: id, Title: title, CreatedAt: now, UpdatedAt: now}, err
}

// Conversations lists an owner's conversations, the latest first.
func (s *Store) Conversations(owner string, limit int) ([]Conversation, error) {
	rows, err := s.db.Query(`SELECT c.id, c.title, c.created_at, c.updated_at,
		(SELECT COUNT(*) FROM conversation_turn t WHERE t.conversation = c.id)
		FROM conversation c WHERE c.owner = ? ORDER BY c.updated_at DESC, c.id DESC LIMIT ?`, owner, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Conversation{}
	for rows.Next() {
		var c Conversation
		if err := rows.Scan(&c.ID, &c.Title, &c.CreatedAt, &c.UpdatedAt, &c.Turns); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Conversation reads an owner's conversation with its turns, in order: ErrNotFound when it
// is not theirs, as when there is none, so that another's is not told to exist.
func (s *Store) Conversation(id int64, owner string) (Conversation, []Turn, error) {
	var c Conversation
	err := s.db.QueryRow(`SELECT id, title, created_at, updated_at FROM conversation WHERE id = ? AND owner = ?`,
		id, owner).Scan(&c.ID, &c.Title, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Conversation{}, nil, ErrNotFound
	} else if err != nil {
		return Conversation{}, nil, err
	}
	rows, err := s.db.Query(`SELECT position, question, focus, repositories, asked_at, answer
		FROM conversation_turn WHERE conversation = ? ORDER BY position`, id)
	if err != nil {
		return Conversation{}, nil, err
	}
	defer rows.Close()
	turns := []Turn{}
	for rows.Next() {
		var t Turn
		var repositories, answer string
		if err := rows.Scan(&t.Position, &t.Question, &t.Focus, &repositories, &t.AskedAt, &answer); err != nil {
			return Conversation{}, nil, err
		}
		if err := json.Unmarshal([]byte(repositories), &t.Repositories); err != nil {
			return Conversation{}, nil, err
		}
		t.Answer = json.RawMessage(answer)
		turns = append(turns, t)
	}
	c.Turns = len(turns)
	return c, turns, rows.Err()
}

// AddTurn appends a turn to an owner's conversation: ErrNotFound when it is not theirs,
// ErrFull when it holds MaxTurns.
func (s *Store) AddTurn(id int64, owner string, t Turn) error {
	repositories, err := json.Marshal(append([]string{}, t.Repositories...))
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var turns int
	err = tx.QueryRow(`SELECT (SELECT COUNT(*) FROM conversation_turn WHERE conversation = c.id)
		FROM conversation c WHERE c.id = ? AND c.owner = ?`, id, owner).Scan(&turns)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if turns >= MaxTurns {
		return ErrFull
	}
	now := Now()
	if _, err := tx.Exec(`INSERT INTO conversation_turn (conversation, position, question, focus, repositories, asked_at, answer)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, id, turns+1, t.Question, t.Focus, string(repositories), now, string(t.Answer)); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE conversation SET updated_at = ? WHERE id = ?`, now, id); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteConversation removes an owner's conversation and its turns, ErrNotFound when it is
// not theirs.
func (s *Store) DeleteConversation(id int64, owner string) error {
	res, err := s.db.Exec(`DELETE FROM conversation WHERE id = ? AND owner = ?`, id, owner)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}
