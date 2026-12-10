package quality

import (
	"slices"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Cache keeps the assessment of every project for a while, so that the pages and the API
// asking for it do not each read a year of articles and every threat again.  A source's
// record moves over days, so a score some seconds old says the same.  The threats of a
// narrower scope are still read at each asking.
type Cache struct {
	Store *store.Store
	// TTL is how long an assessment is kept; zero, DefaultTTL.
	TTL time.Duration

	mu    sync.Mutex
	made  time.Time
	every *Assessment
}

// DefaultTTL is how long an assessment is kept unless set.
const DefaultTTL = time.Minute

// Assess is Assess for a scope, from the assessment kept when it is recent enough.  A
// nil cache keeps nothing.
func (c *Cache) Assess(s *store.Store, scope store.Scope, at time.Time) (*Assessment, error) {
	if c == nil {
		return Assess(s, scope, at)
	}
	every, err := c.everyProject(at)
	if err != nil {
		return nil, err
	}
	a := *every
	if !scope.All() {
		if a.Threats, err = c.Store.Threats(scope, store.ThreatQuery{Past: true}); err != nil {
			return nil, err
		}
		return &a, nil
	}
	// Each caller has threats of its own: those that score them set their branches'
	// maturity in place, which another caller holding the same would read meanwhile.
	a.Threats = make([]store.Threat, len(every.Threats))
	for i, t := range every.Threats {
		t.Branches = slices.Clone(t.Branches)
		a.Threats[i] = t
	}
	return &a, nil
}

// everyProject is the assessment of every project kept, made again once older than the TTL.
// One caller makes it while the others wait for it, rather than each making its own.
func (c *Cache) everyProject(at time.Time) (*Assessment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ttl := c.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if c.every != nil && at.Sub(c.made) < ttl && !at.Before(c.made) {
		return c.every, nil
	}
	a, err := Assess(c.Store, store.Everywhere, at)
	if err != nil {
		return nil, err
	}
	c.every, c.made = a, at
	return a, nil
}
