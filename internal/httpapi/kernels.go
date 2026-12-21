package httpapi

import (
	"errors"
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
	// Readings is what is known of every flaw of these kernels, read apart from the checks and
	// no part of their findings.  None is where the server watches no advisory.
	Readings []store.KernelReading `json:"kernel_flaws,omitempty"`
}

// kernelsOf answers the kernels a check left out, the zero value for one that left out none.
func (s *Server) kernelsOf(check store.Check) (unscanned, error) {
	scan, err := s.Store.KernelScanOf(check.ID)
	if err != nil || scan == nil {
		return unscanned{}, err
	}
	packages, err := s.Store.Packages(check.ID)
	if err != nil {
		return unscanned{}, err
	}
	left := unscanned{Kernels: kernel.Of(packages), Exploited: scan.Exploited}
	if s.AdvisoryPeriod == 0 {
		return left, nil
	}
	for _, k := range left.Kernels {
		// One reported a moment ago is not read yet: it is answered all the same, with nothing
		// known of it, so that its reader is told it will be.
		reading, err := s.Store.KernelReadingOf(k)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return unscanned{}, err
		}
		left.Readings = append(left.Readings, reading)
	}
	return left, nil
}

// firstLoad reports whether the first reading of an Ubuntu kernel is due or under way, which
// downloads several gigabytes: whoever waits for it is warned.  Debian's advisories are small.
func firstLoad(k store.KernelReading) bool {
	return k.ReadAt == "" && k.Error == "" && strings.HasPrefix(k.Ecosystem, "Ubuntu")
}

// readingLine says what is known of every flaw of a kernel, in a few words.
func readingLine(k store.KernelReading) string {
	name := k.Package + " " + k.Version
	switch {
	case k.ReadAt != "":
		return fmt.Sprintf("%s: %d flaws fixed since, %d with no fix yet", name, findingsTotal(k.Fixable), findingsTotal(k.Unfixed))
	case k.Error != "":
		return name + ": its flaws could not be read, and will be tried again"
	case k.Flaws == 0:
		return name + ": its flaws are about to be read"
	}
	return fmt.Sprintf("%s: reading its flaws, %d of %d", name, k.Read, k.Flaws)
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
