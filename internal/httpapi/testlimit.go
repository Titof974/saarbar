package httpapi

import (
	"slices"
	"sync"
	"time"
)

// A target is sent one test every testEvery, and one caller has testsPerCaller sent in that
// time.  Nobody confirmed that a target wants the message: without a bound, whoever may
// set a branch's targets could flood anyone from the server's own mail account.
const (
	testEvery      = time.Minute
	testsPerCaller = 10
)

// testLimit remembers the tests sent in the last testEvery, the oldest first.  It is held in
// memory: a restart forgets a minute.
type testLimit struct {
	mu   sync.Mutex
	sent []testSent
}

type testSent struct {
	by, target string
	at         time.Time
}

// take counts a test about to be sent, or answers how long to wait before it may be.  It is
// counted before it is sent, so that two asked at once are not both let through.
func (l *testLimit) take(by, target string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sent = slices.DeleteFunc(l.sent, func(t testSent) bool { return now.Sub(t.at) >= testEvery })
	var theirs []testSent
	for _, t := range l.sent {
		if t.target == target {
			return testEvery - now.Sub(t.at)
		}
		if t.by == by {
			theirs = append(theirs, t)
		}
	}
	if len(theirs) >= testsPerCaller {
		return testEvery - now.Sub(theirs[0].at)
	}
	l.sent = append(l.sent, testSent{by: by, target: target, at: now})
	return 0
}
