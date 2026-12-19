package scanner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// gradleCheckout writes the Gradle lockfiles given, by path, into a checkout, and a scanner
// that reports every line of them as a Maven package of its file, without the
// configurations, as osv-scanner does.
func gradleCheckout(t *testing.T, lockfiles map[string]string) (*Scanner, string) {
	t.Helper()
	dir := t.TempDir()
	var results []string
	for path, body := range lockfiles {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		var packages []string
		for line := range strings.Lines(body) {
			coordinates, _, ok := strings.Cut(strings.TrimSpace(line), "=")
			parts := strings.Split(coordinates, ":")
			if !ok || strings.HasPrefix(line, "#") || len(parts) != 3 {
				continue
			}
			packages = append(packages, `{"package":{"name":"`+parts[0]+":"+parts[1]+
				`","version":"`+parts[2]+`","ecosystem":"Maven"}}`)
		}
		results = append(results, `{"source":{"path":"`+full+`","type":"lockfile"},"packages":[`+
			strings.Join(packages, ",")+`]}`)
	}
	output := filepath.Join(t.TempDir(), "output.json")
	if err := os.WriteFile(output, []byte(`{"results":[`+strings.Join(results, ",")+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(t.TempDir(), "osv-scanner")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\ncat '"+output+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return New(fake), dir
}

// groupsOf finds a package of a lockfile in a report and says its dependency groups.
func groupsOf(t *testing.T, packages []store.Package, lockfile, name string) []string {
	t.Helper()
	i := slices.IndexFunc(packages, func(p store.Package) bool { return p.SourcePath == lockfile && p.Name == name })
	if i < 0 {
		t.Fatalf("%s is not in %s: %+v", name, lockfile, packages)
	}
	return packages[i].Groups
}

const appLockfile = `# This is a Gradle generated file for dependency locking.
# Manual edits can break the build and are not advised.
# This file is expected to be part of source control.
com.squareup.okio:okio:3.18.2=debugRuntimeClasspath,releaseCompileClasspath,releaseRuntimeClasspath
org.bouncycastle:bcprov-jdk18on:1.80.2=androidLintTool
empty=
`

// A package of a Gradle lockfile that a shipped classpath resolves comes in no group; one
// only the tools resolve, lint here, comes in dev.
func TestAGradlePackageOnlyToolsUseIsDev(t *testing.T) {
	s, dir := gradleCheckout(t, map[string]string{"app/gradle.lockfile": appLockfile})
	report, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if groups := groupsOf(t, report.Packages, "app/gradle.lockfile", "com.squareup.okio:okio"); len(groups) != 0 {
		t.Errorf("okio, which the release ships, is in %v", groups)
	}
	if groups := groupsOf(t, report.Packages, "app/gradle.lockfile", "org.bouncycastle:bcprov-jdk18on"); !slices.Equal(groups, []string{"dev"}) {
		t.Errorf("bcprov, which only lint uses, is in %v, want dev", groups)
	}
}

// Each kind of configuration, by its name: a runtime classpath ships unless it tests,
// measures or builds; nothing else ships.
func TestWhichGradleConfigurationsShip(t *testing.T) {
	for _, c := range []struct {
		configurations string
		ships          bool
	}{
		{"releaseRuntimeClasspath", true},
		{"bidderReleaseRuntimeClasspath", true},
		{"debugRuntimeClasspath", true},
		{"runtimeClasspath", true},
		{"releaseCompileClasspath", false},
		{"androidLintTool", false},
		{"ktlint", false},
		{"releaseLintChecksClasspath", false},
		{"kspReleaseKotlinProcessorClasspath,_agp_internal_release_kspClasspath", false},
		{"hiltAnnotationProcessorDebugUnitTest", false},
		{"debugUnitTestRuntimeClasspath,debugAndroidTestRuntimeClasspath,testRuntimeClasspath", false},
		{"benchmarkReleaseRuntimeClasspath", false},
		{"androidLintTool,releaseRuntimeClasspath", true},
	} {
		if got := shipped(strings.Split(c.configurations, ",")); got != c.ships {
			t.Errorf("%s ships = %v, want %v", c.configurations, got, c.ships)
		}
	}
}

// The lockfiles of the build itself, the settings', the build script's, and those under
// buildSrc or build-logic, speak only for how the project is built, whatever a line says.
func TestTheBuildsOwnLockfilesAreDev(t *testing.T) {
	const runtime = "org.jdom:jdom2:2.0.6=runtimeClasspath\n"
	lockfiles := map[string]string{
		"settings-gradle.lockfile":                    runtime,
		"app/buildscript-gradle.lockfile":             runtime,
		"build-logic/convention/gradle.lockfile":      runtime,
		"buildSrc/gradle.lockfile":                    runtime,
		"core/data/gradle.lockfile":                   runtime,
		"build-logic-is-not-a-prefix/gradle.lockfile": runtime,
	}
	s, dir := gradleCheckout(t, lockfiles)
	report, err := s.Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for lockfile := range lockfiles {
		want := []string{"dev"}
		if strings.HasPrefix(lockfile, "core/") || strings.HasPrefix(lockfile, "build-logic-is") {
			want = nil
		}
		if groups := groupsOf(t, report.Packages, lockfile, "org.jdom:jdom2"); !slices.Equal(groups, want) {
			t.Errorf("%s: jdom2 is in %v, want %v", lockfile, groups, want)
		}
	}
}

// A package the lockfile does not name, or a lockfile the server cannot read, is left as
// the scanner gave it: taking what ships for a tool would hide it.
func TestAGradlePackageNotFoundInItsLockfileIsLeftAlone(t *testing.T) {
	packages := []store.Package{
		{Ecosystem: "Maven", Name: "org.jdom:jdom2", Version: "2.0.6", SourcePath: "gone/gradle.lockfile"},
		{Ecosystem: "Maven", Name: "org.jdom:jdom2", Version: "9.9.9", SourcePath: "app/gradle.lockfile"},
		{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0", SourcePath: "package-lock.json"},
		{Ecosystem: "Maven", Name: "junit:junit", Version: "4.13.2", SourcePath: "app/gradle.lockfile", Groups: []string{"dev"}},
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "app"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app", "gradle.lockfile"),
		[]byte("org.jdom:jdom2:2.0.6=androidLintTool\njunit:junit:4.13.2=testRuntimeClasspath\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	markBuildOnly(dir, packages)
	for i, want := range [][]string{nil, nil, nil, {"dev"}} {
		if !slices.Equal(packages[i].Groups, want) {
			t.Errorf("%s %s of %s is in %v, want %v", packages[i].Name, packages[i].Version,
				packages[i].SourcePath, packages[i].Groups, want)
		}
	}
}

// A lockfile that is a link, or that a linked directory leads to outside the checkout, is
// not read: whoever commits to a repository does not choose which of the server's files it
// opens.  Nor is one that is no file, which would hold the check up.
func TestAGradleLockfileIsReadInItsCheckoutAlone(t *testing.T) {
	outside, dir := t.TempDir(), t.TempDir()
	const lint = "org.jdom:jdom2:2.0.6=androidLintTool\n"
	for _, path := range []string{filepath.Join(outside, "gradle.lockfile"), filepath.Join(dir, "gradle.lockfile")} {
		if err := os.WriteFile(path, []byte(lint), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, sub := range []string{"linked", "pipe", "within"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for from, to := range map[string]string{
		"linked/gradle.lockfile": filepath.Join(outside, "gradle.lockfile"),
		"within/gradle.lockfile": "../gradle.lockfile",
		"directory":              outside,
	} {
		if err := os.Symlink(to, filepath.Join(dir, from)); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe", "gradle.lockfile"), 0o600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]string{
		"gradle.lockfile":                         {"dev"},
		filepath.Join(dir, "gradle.lockfile"):     {"dev"},
		"linked/gradle.lockfile":                  nil,
		"within/gradle.lockfile":                  nil,
		"directory/gradle.lockfile":               nil,
		"pipe/gradle.lockfile":                    nil,
		filepath.Join(outside, "gradle.lockfile"): nil,
	} {
		packages := []store.Package{{Ecosystem: "Maven", Name: "org.jdom:jdom2", Version: "2.0.6", SourcePath: path}}
		done := make(chan struct{})
		go func() { defer close(done); markBuildOnly(dir, packages) }()
		select {
		case <-done:
			if !slices.Equal(packages[0].Groups, want) {
				t.Errorf("%s: jdom2 is in %v, want %v", path, packages[0].Groups, want)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: still reading", path)
		}
	}
}

// With the real scanner, a package only lint resolves is dev, and one the release ships is
// in no group.
func TestTheRealScannerReadsAGradleLockfilesConfigurations(t *testing.T) {
	path, err := exec.LookPath("osv-scanner")
	if err != nil {
		t.Skip("osv-scanner not installed")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "app"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app", "gradle.lockfile"), []byte(appLockfile), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := New(path).Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if groups := groupsOf(t, report.Packages, "app/gradle.lockfile", "org.bouncycastle:bcprov-jdk18on"); !slices.Equal(groups, []string{"dev"}) {
		t.Errorf("bcprov is in %v, want dev", groups)
	}
	if groups := groupsOf(t, report.Packages, "app/gradle.lockfile", "com.squareup.okio:okio"); len(groups) != 0 {
		t.Errorf("okio is in %v, want no group", groups)
	}
}

// A checkout gone, or a path that cannot be told to be in it, opens nothing.
func TestNoFileIsOpenedWithoutItsCheckout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gradle.lockfile")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Join(t.TempDir(), "gone"), "relative"} {
		if f, err := openInCheckout(dir, path); err == nil {
			f.Close()
			t.Errorf("%s was opened from %s", path, dir)
		}
	}
}
