package httpapi

import (
	"strings"

	"github.com/canarytech-io/saarbar/internal/kernel"
	"github.com/canarytech-io/saarbar/internal/store"
)

// kernelsOf answers the kernels a check left out of its scan, which whoever reads its
// findings is to be told: none found is not none there.  Only an SBOM's are left out.
func (s *Server) kernelsOf(b store.Branch, check store.Check) ([]store.Package, error) {
	if b.Source != store.SourceSBOM || check.Status != store.StatusSucceeded {
		return nil, nil
	}
	packages, err := s.Store.Packages(check.ID)
	return kernel.Of(packages), err
}

// kernelNames says which kernels were left out, "linux 6.8.0-124.124, linux 6.8.0-155.155".
func kernelNames(kernels []store.Package) string {
	names := make([]string, len(kernels))
	for i, k := range kernels {
		names[i] = k.Name + " " + k.Version
	}
	return strings.Join(names, ", ")
}
