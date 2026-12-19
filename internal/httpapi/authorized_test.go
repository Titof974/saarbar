package httpapi

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
)

// openHandlers are the handlers that ask nothing of who calls, each with why it may.  The
// listener has let their caller in all the same, but for the signing in.
var openHandlers = map[string]string{
	"handleAPIDashboard":      "lists the routes, the tools and the skills, the same for everyone",
	"handleArticleFeed":       "the articles are everyone's",
	"handleAskDashboard":      "an empty page, which asks the API",
	"handleBuild":             "names the running build",
	"handleGlossaryDashboard": "a text",
	"handleGraphDashboard":    "an empty page, which asks the API",
	"handleLogin":             "is how someone comes to be known",
	"handleLogout":            "ends the session it is sent with",
	"handleRoles":             "a role is granted by name, so whoever grants one reads them",
	"handleSignInCallback":    "is how someone comes to be known",
	"handleSignInStart":       "is how someone comes to be known",
	"handleSkill":             "a text",
	"handleSkills":            "lists texts",
	"handleUsersDashboard":    "leads to the access page, which asks",
}

// Every handler asks who calls and what they may do, itself or through what it calls.  One
// that does not is named in openHandlers, so that a new one is a decision and not an
// oversight.
func TestEveryHandlerAsksWhoCalls(t *testing.T) {
	asks := map[string]bool{"callerOf": true, "adminOnly": true, "ownerOnly": true, "tokenOwner": true, "machineCalling": true}
	calls := map[string]map[string]bool{}
	fset := gotoken.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(f fs.FileInfo) bool { return !strings.HasSuffix(f.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range pkgs["httpapi"].Files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			called := map[string]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.Ident:
					called[n.Name] = true
				case *ast.SelectorExpr:
					// A method of the server's; another package's of the same name is not.
					if x, ok := n.X.(*ast.Ident); ok && x.Name == "s" {
						called[n.Sel.Name] = true
					}
					ast.Inspect(n.X, func(m ast.Node) bool {
						if id, ok := m.(*ast.Ident); ok {
							called[id.Name] = true
						}
						return true
					})
					return false
				}
				return true
			})
			calls[fn.Name.Name] = called
		}
	}
	var reaches func(name string, seen map[string]bool) bool
	reaches = func(name string, seen map[string]bool) bool {
		if asks[name] {
			return true
		}
		if seen[name] {
			return false
		}
		seen[name] = true
		for c := range calls[name] {
			if _, ours := calls[c]; (ours || asks[c]) && reaches(c, seen) {
				return true
			}
		}
		return false
	}
	handlers := 0
	for _, name := range slices.Sorted(maps.Keys(calls)) {
		if !strings.HasPrefix(name, "handle") {
			continue
		}
		handlers++
		_, open := openHandlers[name]
		if asked := reaches(name, map[string]bool{}); !asked && !open {
			t.Errorf("%s does not ask who calls: it is to, or to be named here with why not", name)
		} else if asked && open {
			t.Errorf("%s asks who calls, and is named as one that does not", name)
		}
	}
	if handlers < 100 {
		t.Errorf("%d handlers were read: the rule no longer finds them", handlers)
	}
}
