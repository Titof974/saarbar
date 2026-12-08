package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/canarytech-io/saarbar/internal/rag"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Asker answers questions about the threats from the evidence.
type Asker interface {
	Ask(ctx context.Context, scope store.Scope, question, focus string) (rag.Answer, error)
}

// maxQuestion bounds a question, in bytes.
const maxQuestion = 2000

// handleAsk answers a question: POST /v1/ask with {"question": …, "threat": …}, the threat
// optional, naming the one the question is about.  A person's question is kept in a
// conversation, the one "conversation" names when it follows earlier questions, whose
// questions and answers the model then reads first; the answer says which it was kept in.
func (s *Server) handleAsk(w http.ResponseWriter, r *http.Request) {
	if s.Ask == nil {
		s.fail(w, http.StatusNotFound, errors.New("questions are not answered here"))
		return
	}
	// Asking comes with reading a project, as the permissions say.  Someone let in who reads
	// none would be answered from nothing, and would spend the model's budget, which every
	// reader shares.
	if !callerOf(r).readsAny() {
		s.fail(w, http.StatusForbidden, errors.New("asking needs a role on a project: ask an admin for one"))
		return
	}
	var body struct {
		Question     string `json:"question"`
		Threat       string `json:"threat"`
		Conversation int64  `json:"conversation"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	body.Question, body.Threat = strings.TrimSpace(body.Question), strings.TrimSpace(body.Threat)
	switch {
	case body.Question == "":
		s.fail(w, http.StatusBadRequest, errors.New("question is required"))
		return
	case len(body.Question) > maxQuestion:
		s.fail(w, http.StatusBadRequest, errors.New("a question is at most 2000 bytes"))
		return
	}
	owner, keeps := s.conversationOwner(r)
	var history []rag.Exchange
	if body.Conversation != 0 {
		if !keeps {
			s.fail(w, http.StatusBadRequest, errors.New("this caller keeps no conversation: ask without one"))
			return
		}
		_, turns, err := s.Store.Conversation(body.Conversation, owner)
		switch {
		case errors.Is(err, store.ErrNotFound):
			s.fail(w, http.StatusNotFound, errors.New("no such conversation"))
			return
		case err != nil:
			s.fail(w, http.StatusInternalServerError, err)
			return
		case len(turns) >= store.MaxTurns:
			s.fail(w, http.StatusConflict, errors.New("the conversation is full: start a new one"))
			return
		}
		if history, err = s.history(r, turns); err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
	}
	scope := callerOf(r).scope()
	var answer rag.Answer
	var err error
	if c, ok := s.Ask.(Conversant); ok && len(history) > 0 {
		answer, err = c.Converse(r.Context(), scope, body.Question, body.Threat, history)
	} else {
		answer, err = s.Ask.Ask(r.Context(), scope, body.Question, body.Threat)
	}
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	out := askAnswer{Answer: answer}
	if keeps {
		out.Conversation = s.keep(r, owner, body.Conversation, body.Question, body.Threat, answer)
	}
	s.Log.Info("question answered", "query", answer.QueryID, "evidence", len(answer.Context.Items),
		"citations", len(answer.Citations), "ungrounded", len(answer.Ungrounded), "model", answer.Model,
		"conversation", out.Conversation, "follows", len(history), "by", s.who(r))
	writeJSON(w, http.StatusOK, out)
}

type askView struct {
	// Threat and Question are what the address gives, ?threat= and ?q=, for a link from
	// another page to open the page on a question written for the reader to send.
	Threat, Question string
	pageHead
}

// handleAskDashboard is a page to ask from.
func (s *Server) handleAskDashboard(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	view := askView{Threat: q.Get("threat"), Question: q.Get("q"), pageHead: s.pageHead()}
	if len(view.Question) > maxQuestion {
		view.Question = ""
	}
	if s.Ask == nil {
		view.Warning = "Questions are not answered here."
	}
	s.render(w, r, "ask.html", view)
}
