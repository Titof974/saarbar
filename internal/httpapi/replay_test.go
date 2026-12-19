package httpapi

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// A delivery acted on is not acted on again, by either listener: whoever captured one could
// otherwise send it for ever, and have a pull request checked at a commit long replaced.
func TestADeliveryIsActedOnOnce(t *testing.T) {
	for _, c := range []struct{ forge, event, body string }{
		{"github", "push", githubPush("main")},
		{"github", "pull_request", githubPullRequest("synchronize")},
		{"gitea", "push", githubPush("main")},
	} {
		w := hookServer(t)
		secret := w.readFor(t, c.forge, []string{"github.com"})
		if status, answer := deliverAgain(t, w.main, c.forge, c.event, secret, c.body); status != http.StatusAccepted {
			t.Fatalf("%s's %s = %d %v", c.forge, c.event, status, answer)
		}
		status, answer := deliverAgain(t, w.public, c.forge, c.event, secret, c.body)
		if why, _ := answer["ignored"].(string); status != http.StatusOK || !strings.Contains(why, "already") {
			t.Errorf("%s's %s again = %d %v", c.forge, c.event, status, answer)
		}
		if w.trigger.calls != 1 {
			t.Errorf("%s's %s queued %d checks, want 1", c.forge, c.event, w.trigger.calls)
		}
	}
}

// What was ignored may be delivered again, once what it was ignored for is put right, as a
// forge's own redelivery does.
func TestADeliveryIgnoredMayComeAgain(t *testing.T) {
	w := hookServer(t)
	secret := w.read(t, "github")
	body := githubPush("later")
	if _, answer := deliverAgain(t, w.main, "github", "push", secret, body); answer["ignored"] == nil {
		t.Fatalf("a push to a branch nobody added = %v", answer)
	}
	seed(t, w.store, "widgets", "git@github.com:acme/widgets.git", "later")
	if status, answer := deliverAgain(t, w.main, "github", "push", secret, body); status != http.StatusAccepted {
		t.Errorf("once the branch is added = %d %v", status, answer)
	}
}

// GitLab's deliveries are not signed and two pushes may read alike, so none is taken for
// another's replay: whoever holds its token needs no delivery to repeat.
func TestGitLabsDeliveriesAreNotTakenForReplays(t *testing.T) {
	w := hookServer(t)
	secret := w.readFor(t, "gitlab", []string{"github.com"})
	body := `{"ref":"refs/heads/main","after":"` + hookCommit + `","project":{"git_http_url":"https://github.com/acme/widgets.git"}}`
	for range 2 {
		if status, answer := deliverAgain(t, w.main, "gitlab", "Push Hook", secret, body); status != http.StatusAccepted {
			t.Errorf("a push = %d %v", status, answer)
		}
	}
}

func TestDeliveriesAreForgottenInTime(t *testing.T) {
	var d seenDeliveries
	now := time.Now()
	one, two := []byte("one"), []byte("two")
	if !d.claim("github", one, now) || d.claim("github", one, now.Add(deliveryKept-time.Second)) {
		t.Error("a delivery is not held for its time")
	}
	if !d.claim("gitea", one, now) {
		t.Error("one forge's delivery is taken for another's")
	}
	if !d.claim("github", one, now.Add(deliveryKept)) {
		t.Error("a delivery is held past its time")
	}
	d.release("github", one)
	if !d.claim("github", one, now.Add(deliveryKept)) {
		t.Error("a delivery released is still held")
	}
	// Past the most kept, the oldest gives way.
	for i := range maxDeliveries {
		d.claim("github", []byte{byte(i), byte(i >> 8), 'x'}, now.Add(deliveryKept))
	}
	if len(d.at) > maxDeliveries || len(d.order) > maxDeliveries {
		t.Errorf("%d deliveries kept, %d at most", len(d.at), maxDeliveries)
	}
	if !d.claim("github", two, now.Add(deliveryKept)) || !d.claim("github", one, now.Add(deliveryKept)) {
		t.Error("the oldest delivery did not give way")
	}
}
