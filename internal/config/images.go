package config

import (
	"fmt"

	"github.com/canarytech-io/saarbar/internal/registry"
)

// DefaultImagesMaxDiskGiB is what the images pulled may take together on disk unless
// configured otherwise.
const DefaultImagesMaxDiskGiB = 20

// Images configures how container images are read from their registries.
type Images struct {
	// InsideRegistries are the registries on the server's own network or machine that it
	// reads, as localhost:5000 or harbor.example.org, and their token services where they
	// answer at another host or port.  Any other address inside is refused: whoever watches
	// an image names its registry, and should not thereby read what the server alone
	// reaches.  This is said here rather than on the settings page because it is a
	// statement about the server's own network, which only whoever runs it can make.
	InsideRegistries []string `yaml:"inside_registries"`
	// MaxDiskGiB bounds, in GiB, the disk the images pulled take together, the oldest used
	// deleted to make room for another.  It is a pointer so that zero, which keeps no image
	// once it is scanned, is told from a key left out, which is the default.
	MaxDiskGiB *int `yaml:"max_disk_gib"`
}

// MaxDisk is the bound on the images pulled, in bytes: zero keeps none once scanned.
func (i Images) MaxDisk() int64 {
	if i.MaxDiskGiB == nil {
		return DefaultImagesMaxDiskGiB << 30
	}
	return int64(*i.MaxDiskGiB) << 30
}

// validate reads each registry as a login's host is read, so that the two are named alike.
func (i Images) validate() error {
	for n, h := range i.InsideRegistries {
		host, err := registry.ParseHost(h)
		if err != nil {
			return fmt.Errorf("images.inside_registries[%d]: %w", n, err)
		}
		i.InsideRegistries[n] = host
	}
	if i.MaxDiskGiB != nil && *i.MaxDiskGiB < 0 {
		return fmt.Errorf("images.max_disk_gib: %d is negative: give the GiB the images pulled may take, "+
			"or 0 to keep none once scanned", *i.MaxDiskGiB)
	}
	return nil
}
