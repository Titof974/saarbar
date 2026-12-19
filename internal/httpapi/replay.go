package httpapi

import (
	"crypto/sha256"
	"sync"
	"time"
)

// A delivery acted on is remembered deliveryKept, and maxDeliveries of them at most.
const (
	deliveryKept  = 24 * time.Hour
	maxDeliveries = 10000
)

// seenDeliveries remembers the deliveries acted on, so that one captured is not sent again
// to some effect.  A delivery is known by its body, which its forge signed: the id it carries
// is in a header, signed by nothing, which whoever repeats it may change.  It is held in
// memory, and a restart forgets it: what a repeated delivery does is have a commit of a
// branch held already checked once more.
type seenDeliveries struct {
	mu sync.Mutex
	at map[[sha256.Size]byte]time.Time
	// order is the deliveries from the oldest, to forget them by.
	order [][sha256.Size]byte
}

func deliveryKey(forge string, body []byte) [sha256.Size]byte {
	return sha256.Sum256(append([]byte(forge+"\n"), body...))
}

// claim remembers a delivery about to be acted on, and reports false when it was already.
func (d *seenDeliveries) claim(forge string, body []byte, now time.Time) bool {
	key := deliveryKey(forge, body)
	d.mu.Lock()
	defer d.mu.Unlock()
	for len(d.order) > 0 {
		at, held := d.at[d.order[0]]
		if held && now.Sub(at) < deliveryKept && len(d.order) < maxDeliveries {
			break
		}
		delete(d.at, d.order[0])
		d.order = d.order[1:]
	}
	if _, seen := d.at[key]; seen {
		return false
	}
	if d.at == nil {
		d.at = map[[sha256.Size]byte]time.Time{}
	}
	d.at[key] = now
	d.order = append(d.order, key)
	return true
}

// release forgets a delivery that came to nothing, so that its forge may make it again.
func (d *seenDeliveries) release(forge string, body []byte) {
	key := deliveryKey(forge, body)
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.at, key)
	for i := len(d.order) - 1; i >= 0; i-- {
		if d.order[i] == key {
			d.order = append(d.order[:i], d.order[i+1:]...)
			return
		}
	}
}
