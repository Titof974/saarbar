package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// plainClients are the files that make an HTTP client reaching any address, and how many:
// each asks only an address of the configuration file, or one written in the code.
var plainClients = map[string]int{
	"cmd/saarbar/loops.go":               2, // the advisories' and the exploitation's sources
	"cmd/saarbar/subsystems.go":          3, // the kernel's advisories, the research's searches, and the browser service
	"internal/dependencytrack/client.go": 1,
	"internal/github/client.go":          1,
	"internal/httpapi/oidc.go":           1, // the sign-in's issuer
	"internal/mcp/server.go":             1, // `saarbar mcp`, which runs beside its agent
	// The channels' own hosts, and the webhooks' the configuration allows: those a page
	// allows are posted to through fetch.Outward.
	"internal/notify/post.go": 1,
}

// An address someone types into a page is asked through a transport that refuses what the
// server alone reaches.  A client made without naming its transport has no such rule, so a
// new one is named here, once what it asks is known to be no one's to choose.
func TestAClientNamesWhatItMayReach(t *testing.T) {
	made := map[string]int{}
	fset := token.NewFileSet()
	for _, root := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			name := strings.TrimPrefix(filepath.ToSlash(path), "../../")
			of := func(e ast.Expr, names ...string) bool {
				sel, ok := e.(*ast.SelectorExpr)
				if !ok {
					return false
				}
				pkg, ok := sel.X.(*ast.Ident)
				for _, n := range names {
					if ok && pkg.Name == "http" && sel.Sel.Name == n {
						return true
					}
				}
				return false
			}
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					if of(n, "DefaultClient", "DefaultTransport", "Get", "Post", "Head", "PostForm") {
						t.Errorf("%s: http.%s reaches any address", fset.Position(n.Pos()), n.Sel.Name)
					}
				case *ast.CompositeLit:
					if !of(n.Type, "Client") {
						return true
					}
					for _, e := range n.Elts {
						if kv, ok := e.(*ast.KeyValueExpr); ok {
							if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "Transport" {
								return true
							}
						}
					}
					made[name]++
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for name, n := range made {
		if n != plainClients[name] {
			t.Errorf("%s makes %d clients that name no transport, %d known", name, n, plainClients[name])
		}
	}
	for name, n := range plainClients {
		if made[name] == 0 {
			t.Errorf("%s makes none of the %d clients named here", name, n)
		}
	}
}
