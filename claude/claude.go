// Package claude holds the Claude Code skills that use `saarbar mcp`.  They are built into
// the server as well, which serves them so that they can be installed without a checkout.
package claude

import (
	"embed"
	"io/fs"
)

//go:embed skills/*/SKILL.md
var files embed.FS

// Skills holds each skill's SKILL.md, under <name>/.
var Skills = func() fs.FS {
	skills, err := fs.Sub(files, "skills")
	if err != nil {
		panic(err) // a constant name, which is valid
	}
	return skills
}()
