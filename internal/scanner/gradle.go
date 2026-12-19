package scanner

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// A Gradle lockfile names, on each package's line, the configurations that resolve it:
// the classpaths of the app's variants, and those of the tools that build and test it,
// such as Android lint, ktlint, KSP or an annotation processor.  The scanner keeps none of
// them, so the server reads them, and puts a package no shipped classpath resolves in the
// dependency group dev, as npm does a development dependency: installed to build or test
// the project, not shipped with it.
const devGroup = "dev"

// gradleLockfile ends the name of every lockfile Gradle writes.
const gradleLockfile = "gradle.lockfile"

// notShipped are words that, in the name of a configuration, make its classpath one that
// tests, measures or builds the project rather than one shipped with it.
var notShipped = []string{"test", "benchmark", "lint", "ksp", "kapt", "annotationprocessor"}

// buildTooling are the directories of a Gradle build that hold its own logic, whose
// packages build the project whatever their configurations say.
var buildTooling = []string{"buildSrc", "build-logic"}

// shipped reports whether one of the configurations is a runtime classpath of a variant
// that ships: debug counts, since a debug build runs on devices too.
func shipped(configurations []string) bool {
	return slices.ContainsFunc(configurations, func(c string) bool {
		c = strings.ToLower(c)
		return strings.HasSuffix(c, "runtimeclasspath") &&
			!slices.ContainsFunc(notShipped, func(word string) bool { return strings.Contains(c, word) })
	})
}

// buildOnly reports whether a lockfile, by its path in the checkout, speaks only for how
// the project is built: the settings' and build script's own, or one of the build's logic.
func buildOnly(lockfile string) bool {
	switch filepath.Base(lockfile) {
	case "settings-gradle.lockfile", "buildscript-gradle.lockfile":
		return true
	}
	return slices.ContainsFunc(strings.Split(filepath.ToSlash(lockfile), "/"), func(dir string) bool {
		return slices.Contains(buildTooling, dir)
	})
}

// openInCheckout opens a file of a checkout by its path there, or its whole path.  Whoever
// commits to the repository chooses what is in it, so only a regular file is opened, never
// what a link leads to nor a pipe, and none outside the checkout.
func openInCheckout(dir, path string) (*os.File, error) {
	if filepath.IsAbs(path) {
		relative, err := filepath.Rel(dir, path)
		if err != nil {
			return nil, err
		}
		path = relative
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is no regular file", path)
	}
	return root.Open(path)
}

// readGradleLockfile maps each package of a checkout's lockfile, as group:artifact:version,
// to the configurations that resolve it.
func readGradleLockfile(dir, path string) (map[string][]string, error) {
	f, err := openInCheckout(dir, path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	configurations := map[string][]string{}
	lines := bufio.NewScanner(f)
	lines.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		coordinates, names, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") || strings.Count(coordinates, ":") != 2 {
			continue
		}
		configurations[coordinates] = strings.Split(names, ",")
	}
	return configurations, lines.Err()
}

// markBuildOnly puts in the group dev the packages of the checkout's Gradle lockfiles that
// no shipped classpath resolves.  A lockfile it cannot read leaves its packages as the
// scanner gave them: taking a shipped package for a tool would hide it, and the reverse
// only leaves a tool among what ships, as before.
func markBuildOnly(dir string, packages []store.Package) {
	lockfiles := map[string]map[string][]string{}
	for i := range packages {
		p := &packages[i]
		if p.Ecosystem != "Maven" || !strings.HasSuffix(p.SourcePath, gradleLockfile) || slices.Contains(p.Groups, devGroup) {
			continue
		}
		if !buildOnly(p.SourcePath) {
			configurations, read := lockfiles[p.SourcePath]
			if !read {
				configurations, _ = readGradleLockfile(dir, p.SourcePath)
				lockfiles[p.SourcePath] = configurations
			}
			names, found := configurations[p.Name+":"+p.Version]
			if !found || shipped(names) {
				continue
			}
		}
		p.Groups = append(p.Groups, devGroup)
		slices.Sort(p.Groups)
	}
}
