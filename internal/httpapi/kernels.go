package httpapi

import (
	"fmt"
	"strings"

	"github.com/canarytech-io/saarbar/internal/kernel"
	"github.com/canarytech-io/saarbar/internal/store"
)

// unscanned is the kernels a check left out of its scan, which whoever reads its findings is
// to be told: none found is not none there.  Exploited is how many flaws of the kernel known
// to be exploited were looked up on them instead, 0 when the server reads no list of them.
type unscanned struct {
	Kernels   []store.Package `json:"kernels_not_scanned,omitempty"`
	Exploited int             `json:"exploited_kernel_flaws_checked,omitempty"`
}

// kernelsOf answers the kernels a check left out, the zero value for one that left out none.
func (s *Server) kernelsOf(check store.Check) (unscanned, error) {
	scan, err := s.Store.KernelScanOf(check.ID)
	if err != nil || scan == nil {
		return unscanned{}, err
	}
	packages, err := s.Store.Packages(check.ID)
	return unscanned{Kernels: kernel.Of(packages), Exploited: scan.Exploited}, err
}

// Names says which kernels were left out, "linux 6.8.0-124.124, linux 6.8.0-155.155".
func (u unscanned) Names() string {
	names := make([]string, len(u.Kernels))
	for i, k := range u.Kernels {
		names[i] = k.Name + " " + k.Version
	}
	return strings.Join(names, ", ")
}

// Looked says what was looked up on them instead, empty for nothing.
func (u unscanned) Looked() string {
	if u.Exploited == 0 {
		return ""
	}
	return fmt.Sprintf("only its %d flaws known to be exploited are looked up", u.Exploited)
}
