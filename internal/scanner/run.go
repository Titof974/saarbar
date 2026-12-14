package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Scanner runs the osv-scanner binary.
type Scanner struct {
	Path string
	// EmptyConfig names a configuration file holding no suppressions.  Passing it
	// overrides the configuration the scanner would otherwise find beside a lockfile
	// and apply without saying so, which it does for some lockfiles of a checkout and
	// not others depending on where the file sits.  The suppressions are read and
	// applied by the server instead, so that a suppressed finding is reported with the
	// reason and the date rather than silently dropped.
	EmptyConfig string
	// Licenses asks the scanner for each package's licences, which it reads from deps.dev.
	// A scan that fails with them is made again without, so that deps.dev being out of
	// reach costs the licences and not the check.
	Licenses bool
}

// New returns a scanner using the binary at path.
func New(path string) *Scanner { return &Scanner{Path: path} }

// Exit statuses osv-scanner distinguishes.  Finding vulnerabilities is a result, not a
// failure; finding nothing to scan is a failure, because a monitored repository is expected
// to declare its dependencies somewhere.
const (
	vulnerabilitiesFound = 1
	noPackageSources     = 128
)

// ErrNothingToScan is reported when the checkout holds no manifest or lockfile any
// supported ecosystem recognizes.
var ErrNothingToScan = errors.New("no dependency manifest or lockfile found in the checkout")

// NoDependencies is reported when the scanner read lockfiles in the checkout and found no
// package in any: a project that declares its dependencies and has none, as an iOS app
// whose Package.resolved pins nothing.  The scanner exits as when there is nothing to scan,
// and says on its standard error which files it read, so it is also ErrNothingToScan, for
// a caller to whom an empty file is as good as none.
type NoDependencies struct {
	// Lockfiles are the files read, relative to the checkout.
	Lockfiles []string
}

func (e *NoDependencies) Error() string {
	return "the lockfiles list no dependency: " + strings.Join(e.Lockfiles, ", ")
}

func (e *NoDependencies) Is(target error) bool { return target == ErrNothingToScan }

// scannedEmpty is the line osv-scanner writes for each file it read and found nothing in.
var scannedEmpty = regexp.MustCompile(`(?m)^Scanned (.+) file and found 0 packages$`)

// emptyLockfiles lists the files the scanner says it read and found no package in.
func emptyLockfiles(stderr, dir string) []string {
	var files []string
	for _, m := range scannedEmpty.FindAllStringSubmatch(stderr, -1) {
		files = append(files, relativize(m[1], dir))
	}
	return files
}

// Version reports the scanner version, which the results depend on.
func (s *Scanner) Version(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, s.Path, "--version").Output()
	if err != nil {
		return "", fmt.Errorf("%s --version: %w", s.Path, err)
	}
	// The first line reads "osv-scanner version: X.Y.Z".
	line, _, _ := strings.Cut(string(out), "\n")
	if _, v, ok := strings.Cut(line, ":"); ok {
		return strings.TrimSpace(v), nil
	}
	return strings.TrimSpace(line), nil
}

// Report is what a scan of a checkout produced.
type Report struct {
	Findings []store.Finding
	// Packages is every package the scan found installed, vulnerable or not.
	Packages []store.Package
	// Raw is the scanner's output without the packages it found no vulnerability in,
	// which the inventory holds instead.
	Raw []byte
	// LicensesError is why a scan asked for licences holds none: the scan with them
	// failed, and this one was made without.
	LicensesError error
}

// Scan scans a checkout and returns its findings, its packages and the raw output.  With
// Licenses, a scan that fails for another reason than a checkout with nothing to scan is made
// again without them, and the report says why it holds none.
func (s *Scanner) Scan(ctx context.Context, dir string) (Report, error) {
	return s.withLicenses(ctx, func(licenses bool) (Report, error) {
		// --all-packages lists the packages without vulnerabilities as well, which is what
		// the inventory is made of.  The findings are read from the same output.
		report, err := s.run(ctx, dir, licenses, "scan", "source", "--recursive", ".")
		if err == nil {
			markBuildOnly(dir, report.Packages)
		}
		return report, err
	})
}

// ScanImage scans an image written as the tarball `docker save` makes.  The paths it reports
// are the image's own, from its root.
func (s *Scanner) ScanImage(ctx context.Context, archive string) (Report, error) {
	return s.withLicenses(ctx, func(licenses bool) (Report, error) {
		return s.run(ctx, "", licenses, "scan", "image", "--archive", archive)
	})
}

// withLicenses makes a scan with the licences when asked, and again without them when that
// fails for another reason than nothing to scan.
func (s *Scanner) withLicenses(ctx context.Context, scan func(licenses bool) (Report, error)) (Report, error) {
	if !s.Licenses {
		return scan(false)
	}
	report, err := scan(true)
	if err == nil || errors.Is(err, ErrNothingToScan) || ctx.Err() != nil {
		return report, err
	}
	report, again := scan(false)
	if again == nil {
		report.LicensesError = err
	}
	return report, again
}

// run runs the scanner with the command given, its last argument what is scanned, in dir.
func (s *Scanner) run(ctx context.Context, dir string, licenses bool, command ...string) (Report, error) {
	target := command[len(command)-1]
	args := append(command[:len(command)-1:len(command)-1], "--format", "json", "--all-packages")
	if s.EmptyConfig != "" {
		args = append(args, "--config", s.EmptyConfig)
	}
	if licenses {
		// With no allowlist, the scanner lists each package's licences and judges none.
		args = append(args, "--licenses")
	}
	cmd := exec.CommandContext(ctx, s.Path, append(args, target)...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		switch exit.ExitCode() {
		case vulnerabilitiesFound:
			err = nil
		case noPackageSources:
			if files := emptyLockfiles(stderr.String(), dir); len(files) > 0 {
				return Report{}, &NoDependencies{Lockfiles: files}
			}
			return Report{}, ErrNothingToScan
		}
	}
	if err != nil {
		return Report{}, fmt.Errorf("%s: %w: %s", s.Path, err, tail(stderr.String()))
	}
	raw := stdout.Bytes()
	findings, err := Parse(raw, dir)
	if err != nil {
		return Report{}, err
	}
	packages, err := Inventory(raw, dir)
	if err != nil {
		return Report{}, err
	}
	trimmed, err := withoutCleanPackages(raw)
	if err != nil {
		return Report{}, err
	}
	return Report{Findings: findings, Packages: packages, Raw: trimmed}, nil
}

// relativize strips the checkout directory from a reported lockfile path, so a finding
// names the file inside the repository.
func relativize(path, dir string) string {
	if dir == "" {
		return path
	}
	rel, err := filepath.Rel(dir, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return path
	}
	return rel
}

func tail(s string) string {
	s = strings.TrimSpace(s)
	const max = 500
	if len(s) > max {
		return "..." + s[len(s)-max:]
	}
	return s
}
