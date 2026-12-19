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

// openedFiles are the files that open a path by its name, how many times, and why each may:
// whoever commits to a repository chooses what is in its checkout, a link to anywhere on the
// server's machine among it.
var openedFiles = map[string]int{
	// Paths of the configuration, or of the server's own.
	"internal/config/load.go": 2, "internal/evaluation/evaluation.go": 1, "internal/git/auth.go": 1,
	"internal/httpapi/build.go": 1, "internal/logging/logging.go": 1, "internal/registry/archive.go": 1,
	// Files of a checkout, which the walk that found them says are regular.
	"internal/ignores/ignores.go": 1, "internal/vex/file.go": 1,
}

// A file of a checkout is opened only once known to be a regular one, as openInCheckout of
// internal/scanner does.  A new place that opens a path is named here once that is seen to.
func TestAFileIsOpenedOnlyWhereItIsKnown(t *testing.T) {
	opened := map[string]int{}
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
			ast.Inspect(file, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok {
					if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "os" {
						switch sel.Sel.Name {
						case "Open", "OpenFile", "ReadFile":
							opened[strings.TrimPrefix(filepath.ToSlash(path), "../../")]++
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for name, n := range opened {
		if n != openedFiles[name] {
			t.Errorf("%s opens %d paths, %d known", name, n, openedFiles[name])
		}
	}
	for name, n := range openedFiles {
		if opened[name] == 0 {
			t.Errorf("%s opens none of the %d paths named here", name, n)
		}
	}
}
