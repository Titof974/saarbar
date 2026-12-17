package checker

import (
	"context"
	"errors"
	"os"

	"github.com/canarytech-io/saarbar/internal/machines"
	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/store"
)

// scanPackageDatabase scans an RPM machine from rpm's database it reported with its SBOM.
// The scanner matches no rpm purl an SBOM names, but reads rpm's database in an image as it
// does any distribution's: the image is built of the database and the os-release recorded
// with it, apart from the directory the suppressions are read from.
func (c *Checker) scanPackageDatabase(ctx context.Context, db store.PackageDatabase) (scanner.Report, error) {
	dir, err := os.MkdirTemp("", "saarbar-machine-")
	if err != nil {
		return scanner.Report{}, err
	}
	defer os.RemoveAll(dir)
	archive, err := machines.WriteImage(dir, db.OSRelease, machines.Database{Path: db.Path, Gzip: db.Body,
		Size: db.Size, Digest: db.Digest})
	if err != nil {
		return scanner.Report{}, err
	}
	report, err := c.Scanner.ScanImage(ctx, archive)
	if errors.Is(err, scanner.ErrNothingToScan) {
		return scanner.Report{}, errors.New("the scanner found no package it can match in the rpm database the machine reported")
	}
	return report, err
}
