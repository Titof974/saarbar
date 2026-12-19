package httpapi

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
)

// A router is the mux with the patterns it was given, so that the API page can be held to
// what the server answers.
type router struct {
	*http.ServeMux
	patterns []string
}

func newRouter() *router { return &router{ServeMux: http.NewServeMux()} }

func (m *router) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.HandleFunc(pattern, h)
}

func (m *router) Handle(pattern string, h http.Handler) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.Handle(pattern, h)
}

// An MCPTool is a tool `saarbar mcp` serves, as a client is told it.
type MCPTool struct {
	Name, Description string
	// ReadOnly is whether the tool only reads; the others ask for something to be done.
	ReadOnly bool
	Params   []MCPParam
}

// An MCPParam is one of a tool's parameters.
type MCPParam struct {
	Name, Description string
	Required          bool
}

// A Skill is a Claude Code skill the server carries: what its SKILL.md declares at its
// head, and the file whole.
type Skill struct {
	Name, Description, ArgumentHint string
	// Tools are the MCP tools its procedure calls, as far as it names them.
	Tools []string
	Text  string
}

// skills reads the skills of fsys, one directory each holding a SKILL.md.  None is none.
func (s *Server) skills() ([]Skill, error) {
	if s.Skills == nil {
		return nil, nil
	}
	files, err := fs.Glob(s.Skills, "*/SKILL.md")
	if err != nil {
		return nil, err
	}
	var skills []Skill
	for _, f := range files {
		raw, err := fs.ReadFile(s.Skills, f)
		if err != nil {
			return nil, err
		}
		skill, err := parseSkill(string(raw))
		if err != nil {
			return nil, fmt.Errorf("skill %s: %w", f, err)
		}
		// The directory is what the skill is installed and served as.
		skill.Name = path.Dir(f)
		for _, t := range s.MCPTools {
			if strings.Contains(skill.Text, "`"+t.Name+"`") {
				skill.Tools = append(skill.Tools, t.Name)
			}
		}
		skills = append(skills, skill)
	}
	return skills, nil
}

// parseSkill reads the head of a SKILL.md, the lines between its two "---", as the
// key: value pairs Claude Code reads there.  A file saved with CRLF is read as one with LF,
// as Claude Code reads it, rather than refused for having no head.
func parseSkill(text string) (Skill, error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	rest, ok := strings.CutPrefix(text, "---\n")
	if !ok {
		return Skill{}, errors.New("no head")
	}
	head, _, ok := strings.Cut(rest, "\n---\n")
	if !ok {
		return Skill{}, errors.New("the head is not closed")
	}
	skill := Skill{Text: text}
	for line := range strings.SplitSeq(head, "\n") {
		key, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		if unquoted, err := strconv.Unquote(value); err == nil {
			value = unquoted
		}
		switch key {
		case "description":
			skill.Description = value
		case "argument-hint":
			skill.ArgumentHint = value
		}
	}
	return skill, nil
}

// handleSkills lists the skills the server carries: GET /v1/skills.
func (s *Server) handleSkills(w http.ResponseWriter, r *http.Request) {
	skills, err := s.skills()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	type listed struct {
		Name         string `json:"name"`
		Description  string `json:"description"`
		ArgumentHint string `json:"argument_hint,omitempty"`
		Path         string `json:"path"`
	}
	answer := []listed{}
	for _, k := range skills {
		answer = append(answer, listed{k.Name, k.Description, k.ArgumentHint, "/v1/skills/" + k.Name})
	}
	writeJSON(w, http.StatusOK, map[string]any{"skills": answer})
}

// handleSkill serves a skill's SKILL.md, as Markdown: GET /v1/skills/{name}.
func (s *Server) handleSkill(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var raw []byte
	err := fs.ErrNotExist
	if s.Skills != nil && fs.ValidPath(name) && !strings.Contains(name, "/") {
		raw, err = fs.ReadFile(s.Skills, name+"/SKILL.md")
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.fail(w, http.StatusNotFound, errors.New("no such skill"))
		return
	case err != nil:
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Write(raw)
}

type apiView struct {
	// Origin is the address the examples call, which the page replaces with the one the
	// browser reached.
	Origin  string
	Connect connectView
	Groups  []RouteGroup
	Tools   []MCPTool
	Skills  []Skill
	pageHead
}

// connectView is what the "mcp-connect" block shows of how an agent connects, on the API
// page and in the settings alike.
type connectView struct {
	Origin string
	// SignedIn is a person signed in, who makes the tokens an agent connects with; Open is
	// a server asking for no token, which an agent on the same machine connects to bare.
	SignedIn, Open bool
}

func (s *Server) connectView(r *http.Request) connectView {
	return connectView{Origin: s.pageOrigin(r), SignedIn: via(r) == viaSession, Open: s.Token == ""}
}

// handleAPIDashboard is the API page: the routes, the MCP server and the skills, with how
// to call each.
func (s *Server) handleAPIDashboard(w http.ResponseWriter, r *http.Request) {
	skills, err := s.skills()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.render(w, r, "api.html", apiView{Origin: s.pageOrigin(r), Connect: s.connectView(r),
		Groups: apiRoutes, Tools: s.MCPTools, Skills: skills, pageHead: s.pageHead()})
}

// pageOrigin is the address a page's commands name: the public one for someone signed in,
// who can only be there, and otherwise the one the request reached, which on the main
// listener is where its token is meant to be used.
func (s *Server) pageOrigin(r *http.Request) string {
	if via(r) == viaSession {
		return s.machineAddress(r)
	}
	return origin(r)
}

// origin is the address the request reached, as well as the server can tell: behind a
// proxy, the host the proxy passes on.
func origin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}
