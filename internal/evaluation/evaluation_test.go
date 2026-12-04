package evaluation

import (
	"testing"

	"github.com/canarytech-io/saarbar/internal/maturity"
)

// TestTheCorpus measures the intelligence against the labeled corpus and holds it to the
// targets: a confirmed impact is truly affected at least 95% of the time, at least 90% of
// the truly affected high and critical cases are flagged, and none truly affected is said
// unaffected.  The source families and the retrieval are held to floors, what the corpus
// measured last, so that a change making them worse fails; a change making them better
// raises the floor.  go test -v prints the report, which names the corpus version.
func TestTheCorpus(t *testing.T) {
	c, err := Load("../../testdata/evaluation")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Run(c, maturity.DefaultHighQuality, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + r.String())
	a := r.Applicability
	if a.Precision < 0.95 || a.Recall < 0.90 || len(a.FalseReassurance) > 0 {
		t.Errorf("applicability: precision %.3f, recall %.3f, false reassurance %v", a.Precision, a.Recall, a.FalseReassurance)
	}
	// The targets are for what a release claims; within the corpus every alert is labeled,
	// and a false one is a defect whatever the share.
	if len(a.FalseAlerts) > 0 {
		t.Errorf("applicability: false alerts %v", a.FalseAlerts)
	}
	if r.Families.Precision < 1 || r.Families.Recall < 0.71 {
		t.Errorf("families: precision %.3f, recall %.3f, false joins %v", r.Families.Precision, r.Families.Recall,
			r.Families.FalseJoins)
	}
	if r.Retrieval.RecallAtK < 0.93 || r.Retrieval.MRR < 0.93 || r.Retrieval.FalseEvidence > 0 {
		t.Errorf("retrieval: recall@%d %.3f, false evidence %d", K, r.Retrieval.RecallAtK, r.Retrieval.FalseEvidence)
	}
}
