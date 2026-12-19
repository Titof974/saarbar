package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// What the images are built from is named by what it holds and not by a tag or a version
// alone, which whoever publishes it may move to something else: the bases by their digest,
// the scanner's source by its commit, and Python's packages by their hashes.
func TestTheImagesAreBuiltFromWhatIsPinned(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile("../../" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	digest := regexp.MustCompile(`^FROM (--platform=\S+ )?\S+:\S+@sha256:[0-9a-f]{64}( AS \S+)?$`)
	for _, name := range []string{"Dockerfile", "browser/Dockerfile"} {
		bases := 0
		for line := range strings.Lines(read(name)) {
			if line = strings.TrimSpace(line); strings.HasPrefix(line, "FROM ") {
				bases++
				if !digest.MatchString(line) {
					t.Errorf("%s: %q names no digest", name, line)
				}
			}
		}
		if bases == 0 {
			t.Errorf("%s names no base", name)
		}
	}
	if image := read("Dockerfile"); !regexp.MustCompile(`(?m)^ARG OSV_SCANNER_COMMIT=[0-9a-f]{40}$`).MatchString(image) ||
		!strings.Contains(image, `test "$(git rev-parse HEAD)" = "$OSV_SCANNER_COMMIT"`) {
		t.Error("the scanner's source is not held to a commit")
	}
	if !strings.Contains(read("browser/Dockerfile"), "pip install --no-cache-dir --require-hashes -r requirements.txt") {
		t.Error("the browser image installs packages without their hashes")
	}
	// Each package is one version with a hash, and what requirements.in asks for is among them.
	packages := read("browser/requirements.txt")
	for _, entry := range regexp.MustCompile(`(?m)^[A-Za-z0-9]`).Split(strings.ReplaceAll(packages, "\\\n", " "), -1)[1:] {
		if line, _, _ := strings.Cut(entry, "\n"); !strings.Contains(line, "==") || !strings.Contains(line, "--hash=sha256:") {
			t.Errorf("browser/requirements.txt: %.60q has no version or no hash", line)
		}
	}
	for line := range strings.Lines(read("browser/requirements.in")) {
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' && !strings.Contains(packages, "\n"+line+" ") {
			t.Errorf("browser/requirements.txt lacks %s: run scripts/pin-browser.sh", line)
		}
	}
}

// The scanner of the image is built holding its connections to the outside, since a
// repository's manifest names addresses it asks.
func TestTheImagesScannerIsHeldToTheOutside(t *testing.T) {
	raw, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"COPY internal/fetch/outward.go internal/fetch/scanner.go ", "fetch.ScannerTransport(os.Getenv)"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("Dockerfile lacks %q", want)
		}
	}
}
