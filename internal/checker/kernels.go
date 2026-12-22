package checker

import (
	"cmp"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/canarytech-io/saarbar/internal/kernel"
	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/store"
)

// scanDocument scans an SBOM written under name in dir, without the kernels it lists, whose
// advisories are too many and too large to scan.  They are in the inventory all the same,
// which says what is installed, and of their flaws those known to be exploited are looked up
// one by one.  The document is written back whole afterwards: what it
// states of its vulnerabilities is read from it, and may be stated of the kernel.
func (c *Checker) scanDocument(ctx context.Context, dir, name string, body []byte) (scanner.Report, *store.KernelScan, error) {
	stripped, kernels, err := kernel.Strip(body)
	if err != nil {
		return scanner.Report{}, nil, err
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, stripped, 0o600); err != nil {
		return scanner.Report{}, nil, err
	}
	report, err := c.Scanner.Scan(ctx, dir)
	switch {
	case errors.Is(err, scanner.ErrNothingToScan) && len(kernels) > 0:
		// An SBOM that lists the kernel alone.
		report = scanner.Report{Raw: []byte(`{"results":[]}`)}
	case errors.Is(err, scanner.ErrNothingToScan):
		return scanner.Report{}, nil, errors.New("the scanner found no package it can match in the SBOM: none carries a purl")
	case err != nil:
		return scanner.Report{}, nil, err
	}
	if len(kernels) == 0 {
		return report, nil, nil
	}
	for i := range kernels {
		kernels[i].SourcePath = name
	}
	findings, exploited, err := c.Kernels.Findings(ctx, kernels)
	if err != nil {
		return scanner.Report{}, nil, err
	}
	report.Findings = append(report.Findings, findings...)
	report.Packages = append(report.Packages, kernels...)
	slices.SortStableFunc(report.Packages, byName)
	report.Packages = slices.CompactFunc(report.Packages, func(a, b store.Package) bool { return byName(a, b) == 0 })
	return report, &store.KernelScan{Exploited: exploited}, os.WriteFile(path, body, 0o600)
}

// byName orders packages as an inventory is: by ecosystem, name, version and lockfile.
func byName(a, b store.Package) int {
	return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name),
		cmp.Compare(a.Version, b.Version), cmp.Compare(a.SourcePath, b.SourcePath))
}
