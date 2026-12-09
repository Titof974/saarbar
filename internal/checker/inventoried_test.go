package checker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/store"
)

// inventoried remembers the checks it was given, and fails as told.
type inventoried struct {
	checks []int64
	fail   error
}

func (i *inventoried) MatchInventory(_ context.Context, checkID int64, _ store.Branch) error {
	i.checks = append(i.checks, checkID)
	return i.fail
}

func TestTheInventoryOfASucceededCheckAloneIsMatched(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	b, err := s.EnsureSBOMBranch(store.Unassigned, "api-image", "production")
	if err != nil {
		t.Fatal(err)
	}
	matched := &inventoried{fail: errors.New("the store is busy")}
	c := &Checker{Store: s, Scanner: scanner.New(fakeScanner(t)), Workdir: t.TempDir(), Inventoried: matched,
		Timeout: 30 * time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	// A failed check holds no inventory to match.
	failed, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), failed, b); err == nil {
		t.Fatal("checking a subject without an SBOM succeeded")
	}
	if len(matched.checks) != 0 {
		t.Fatalf("a failed check's inventory was matched: %v", matched.checks)
	}

	body := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)
	if err := s.PutSBOM(b.ID, store.SBOM{Format: "cyclonedx", SpecVersion: "1.6",
		Digest: store.Digest(body), UploadedAt: store.Now(), Body: body}); err != nil {
		t.Fatal(err)
	}
	// An imported SBOM's inventory is matched, and a matching that fails leaves the check
	// succeeded.
	id, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err != nil {
		t.Fatalf("the check failed with its matching: %v", err)
	}
	if len(matched.checks) != 1 || matched.checks[0] != id {
		t.Errorf("matched %v, want check %d", matched.checks, id)
	}
	if got, _ := s.Check(id); got.Status != store.StatusSucceeded {
		t.Errorf("check = %s", got.Status)
	}
}
