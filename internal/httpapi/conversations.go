package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/canarytech-io/saarbar/internal/rag"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Conversant answers a question that follows earlier ones, the earliest first.
type Conversant interface {
	Converse(ctx context.Context, scope store.Scope, question, focus string, history []rag.Exchange) (rag.Answer, error)
}

// ownerLocal owns the conversations of a server that authenticates no one: whoever reaches
// its loopback address is the one person there is.
const ownerLocal = "local"

// conversationOwner says whose conversations the caller keeps: a person by their login, or
// the one person of a server that authenticates no one.  A token is nobody in particular,
// and an integration a program: neither keeps any.
func (s *Server) conversationOwner(r *http.Request) (string, bool) {
	c := callerOf(r)
	switch {
	case c.integration || c.request:
		return "", false
	case c.login != "":
		return strings.ToLower(c.login), true
	case s.Token == "":
		return ownerLocal, true
	}
	return "", false
}

// askAnswer is an answer, with the conversation it was kept in.
type askAnswer struct {
	rag.Answer
	Conversation int64 `json:"conversation,omitempty"`
}

// repositoriesOf are the repositories an answer's evidence came from: a finding's and a VEX
// statement's branch belong to one, the rest is public intelligence.
func repositoriesOf(a rag.Answer) []string {
	var out []string
	for _, it := range a.Context.Items {
		kind, rest, _ := strings.Cut(it.Source, ":")
		if kind != "branch" && kind != "vex" {
			continue
		}
		repository, _, _ := strings.Cut(rest, "/")
		if repository != "" && !slices.Contains(out, repository) {
			out = append(out, repository)
		}
	}
	return out
}

// sees reports whether the caller still sees every repository given, a repository gone
// counting as one it does not.
func (s *Server) sees(r *http.Request, repositories []string) (bool, error) {
	scope := callerOf(r).scope()
	for _, name := range repositories {
		project, err := s.Store.RepositoryProject(name)
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		} else if err != nil {
			return false, err
		}
		if !scope.Has(project) {
			return false, nil
		}
	}
	return true, nil
}

// history is what a follow-up carries of a conversation: the turns the caller still sees.
func (s *Server) history(r *http.Request, turns []store.Turn) ([]rag.Exchange, error) {
	var out []rag.Exchange
	for _, t := range turns {
		ok, err := s.sees(r, t.Repositories)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		var a rag.Answer
		if err := json.Unmarshal(t.Answer, &a); err != nil {
			return nil, err
		}
		out = append(out, rag.Exchange{Question: t.Question, Answer: a.Answer, Threats: a.Context.Threats})
	}
	return out, nil
}

// keep appends an answer to the caller's conversation, starting one when there is none, and
// answers its id.  The answer was paid for, so failing to keep it is logged, not refused.
func (s *Server) keep(r *http.Request, owner string, id int64, question, focus string, a rag.Answer) int64 {
	if id == 0 {
		c, err := s.Store.AddConversation(owner, question)
		if err != nil {
			s.Log.Error("starting a conversation", "err", err)
			return 0
		}
		id = c.ID
	}
	raw, err := json.Marshal(a)
	if err == nil {
		err = s.Store.AddTurn(id, owner, store.Turn{Question: question, Focus: focus, Repositories: repositoriesOf(a), Answer: raw})
	}
	if err != nil {
		s.Log.Error("keeping a turn of a conversation", "conversation", id, "err", err)
		return 0
	}
	return id
}

// conversationID reads the conversation's id from the path, answering the request when it
// is none.
func (s *Server) conversationID(w http.ResponseWriter, r *http.Request) (int64, string, bool) {
	owner, keeps := s.conversationOwner(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if !keeps || err != nil {
		s.fail(w, http.StatusNotFound, errors.New("no such conversation"))
		return 0, "", false
	}
	return id, owner, true
}

// handleConversations lists the caller's conversations, the latest first: GET
// /v1/conversations.  A caller that keeps none gets an empty list, saying so.
func (s *Server) handleConversations(w http.ResponseWriter, r *http.Request) {
	owner, keeps := s.conversationOwner(r)
	list := []store.Conversation{}
	if keeps {
		var err error
		if list, err = s.Store.Conversations(owner, 100); err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"kept": keeps, "conversations": list})
}

// shownTurn is a turn as its owner reads it: its answer, or why it is hidden.
type shownTurn struct {
	store.Turn
	Hidden string `json:"hidden,omitempty"`
}

// handleConversation answers one of the caller's conversations with its turns: GET
// /v1/conversations/{id}.  A turn whose evidence came from a repository the caller no
// longer sees keeps its question and hides its answer.
func (s *Server) handleConversation(w http.ResponseWriter, r *http.Request) {
	id, owner, ok := s.conversationID(w, r)
	if !ok {
		return
	}
	c, turns, err := s.Store.Conversation(id, owner)
	if errors.Is(err, store.ErrNotFound) {
		s.fail(w, http.StatusNotFound, errors.New("no such conversation"))
		return
	} else if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	shown := make([]shownTurn, len(turns))
	for i, t := range turns {
		shown[i].Turn = t
		visible, err := s.sees(r, t.Repositories)
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		if !visible {
			shown[i].Answer, shown[i].Repositories = nil, nil
			shown[i].Hidden = "its evidence came from a project you no longer see"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"conversation": c, "turns": shown})
}

// handleDeleteConversation removes one of the caller's conversations: DELETE
// /v1/conversations/{id}.
func (s *Server) handleDeleteConversation(w http.ResponseWriter, r *http.Request) {
	id, owner, ok := s.conversationID(w, r)
	if !ok {
		return
	}
	switch err := s.Store.DeleteConversation(id, owner); {
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, http.StatusNotFound, errors.New("no such conversation"))
	case err != nil:
		s.fail(w, http.StatusInternalServerError, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
