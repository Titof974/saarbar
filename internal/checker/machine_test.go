package checker

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/store"
)

// An RPM machine is checked from the image built of rpm's database it reported, never from
// its SBOM, whose rpm purls the scanner matches none of.  An SBOM uploaded in its place since
// is scanned as any.
func TestRunChecksAnRPMMachineFromItsDatabase(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	b, err := s.CreateMachine(store.Unassigned, "db-01", "production", "hash", "sbrm_abcd", "sam@example.org")
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("SQLite format 3\x00")
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(raw)
	zw.Close()
	sum := sha256.Sum256(raw)
	body := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)
	doc := store.SBOM{Format: "cyclonedx", SpecVersion: "1.6", Digest: store.Digest(body), UploadedAt: store.Now(), Body: body}
	if err := s.PutMachineReport(b.ID, doc, &store.PackageDatabase{Path: "/var/lib/rpm/rpmdb.sqlite", Body: gz.Bytes(),
		Size: int64(len(raw)), Digest: hex.EncodeToString(sum[:]), OSRelease: "ID=\"rocky\"\nVERSION_ID=\"9.0\"\n"}, store.MachineKernel{}, nil); err != nil {
		t.Fatal(err)
	}
	// The scanner answers a scan of an image, and fails a scan of a directory.
	c := &Checker{Store: s, Scanner: scanner.New(imageScanner(t)), Workdir: t.TempDir(),
		Timeout: 30 * time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	id, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err != nil {
		t.Fatal(err)
	}
	got, err := s.Check(id)
	if err != nil || got.Revision == nil || *got.Revision != doc.Digest {
		t.Errorf("check = %+v, %v, want the SBOM's digest as its revision", got, err)
	}
	if findings, _ := s.Findings(id, ""); len(findings) != 1 || findings[0].OSVID != "ALPINE-CVE-2023-42363" {
		t.Errorf("findings = %+v", findings)
	}

	// A database that is not what was recorded fails the check, saying so.
	if err := s.PutMachineReport(b.ID, doc, &store.PackageDatabase{Path: "/var/lib/rpm/rpmdb.sqlite", Body: gz.Bytes(),
		Size: int64(len(raw)), Digest: "0", OSRelease: "ID=\"rocky\"\n"}, store.MachineKernel{}, nil); err != nil {
		t.Fatal(err)
	}
	id, _ = s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err == nil || !strings.Contains(err.Error(), "were recorded") {
		t.Errorf("a database unlike its record: %v", err)
	}

	// An SBOM uploaded in the report's place is scanned as an SBOM.
	other := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":2}`)
	if err := s.PutSBOM(b.ID, store.SBOM{Format: "cyclonedx", SpecVersion: "1.6", Digest: store.Digest(other),
		UploadedAt: store.Now(), Body: other}); err != nil {
		t.Fatal(err)
	}
	id, _ = s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err == nil || strings.Contains(err.Error(), "were recorded") {
		t.Errorf("an uploaded SBOM, which the scanner here fails to scan as a directory: %v", err)
	}
}
