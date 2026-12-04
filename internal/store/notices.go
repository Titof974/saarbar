package store

import (
	"slices"
)

// Kinds of a threat notice: what a target was told of a threat on a branch, or why not.
const (
	// NoticeAlert was sent at once; NoticePrecautionary too, of a threat not yet confirmed.
	NoticeAlert         = "alert"
	NoticePrecautionary = "precautionary"
	// NoticeChange re-notified a material change, naming the notice before it.
	NoticeChange = "change"
	// NoticeDigest waits for, or went out in, the daily digest.
	NoticeDigest = "digest"
	// NoticeFeed and NoticeQuiet record a state no message told: one the policy leaves
	// in the feed, a change that is not material.  NoticeBaseline is the state a target
	// was found in when the ledger began, or when it was added.
	NoticeFeed     = "feed"
	NoticeQuiet    = "quiet"
	NoticeBaseline = "baseline"
	// NoticeSuppressed records a state no message told because the checkout's
	// configuration suppresses the threat wherever it concerns the branch.  It replaces
	// what was waiting, and a lapsed suppression is a change from it.
	NoticeSuppressed = "suppressed"
	// NoticeWithdrawn was a digest line that a later state replaced before the digest went.
	NoticeWithdrawn = "withdrawn"
)

// ThreatNotice is one entry of the ledger of what a target was told of a threat on a branch.
type ThreatNotice struct {
	ID       int64    `json:"id"`
	TargetID int64    `json:"target_id"`
	BranchID int64    `json:"branch_id"`
	Threat   string   `json:"threat"`
	Names    []string `json:"names"`
	Severity string   `json:"severity"`
	Summary  string   `json:"summary,omitempty"`
	Maturity string   `json:"maturity"`
	Impact   string   `json:"impact"`
	Rule     string   `json:"rule"`
	Kind     string   `json:"kind"`
	// PreviousID is the notice a change was measured against, 0 for the first.
	PreviousID int64  `json:"previous_id,omitempty"`
	CreatedAt  string `json:"created_at"`
	// SentAt is when its message went, empty while a digest line waits or for a notice
	// no message tells; Error is why the message failed.
	SentAt string `json:"sent_at,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Told reports whether a message told the target of the threat in this state.
func (n ThreatNotice) Told() bool {
	switch n.Kind {
	case NoticeAlert, NoticePrecautionary, NoticeChange:
		return n.Error == ""
	case NoticeDigest:
		return n.SentAt != "" && n.Error == ""
	}
	return false
}

// AddNotices appends notices to the ledger, setting their ids.
func (s *Store) AddNotices(ns []ThreatNotice) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i, n := range ns {
		names, err := toJSON(n.Names)
		if err != nil {
			return err
		}
		var previous any
		if n.PreviousID != 0 {
			previous = n.PreviousID
		}
		res, err := tx.Exec(`INSERT INTO threat_notice (target_id, branch_id, threat, names, severity, summary,
			maturity, impact, rule, kind, previous_id, created_at, sent_at, error)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			n.TargetID, n.BranchID, n.Threat, names, n.Severity, n.Summary, n.Maturity, n.Impact,
			n.Rule, n.Kind, previous, n.CreatedAt, nullable(n.SentAt), nullable(n.Error))
		if err != nil {
			return err
		}
		if ns[i].ID, err = res.LastInsertId(); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const noticeCols = `id, target_id, branch_id, threat, names, severity, summary, maturity, impact, rule, kind,
	coalesce(previous_id, 0), created_at, coalesce(sent_at, ''), coalesce(error, '')`

func (s *Store) notices(where string, args ...any) ([]ThreatNotice, error) {
	return queryAll(s.db, func(row rowScanner) (ThreatNotice, error) {
		var n ThreatNotice
		var names string
		if err := row.Scan(&n.ID, &n.TargetID, &n.BranchID, &n.Threat, &names, &n.Severity, &n.Summary,
			&n.Maturity, &n.Impact, &n.Rule, &n.Kind, &n.PreviousID, &n.CreatedAt, &n.SentAt, &n.Error); err != nil {
			return n, err
		}
		FromJSON(names, &n.Names)
		return n, nil
	}, `SELECT `+noticeCols+` FROM threat_notice WHERE `+where+` ORDER BY id`, args...)
}

// Notices returns the ledger of a target, oldest first.
func (s *Store) Notices(targetID int64) ([]ThreatNotice, error) {
	return s.notices(`target_id = ?`, targetID)
}

// BranchNotices returns the ledger of every target of a branch, oldest first.
func (s *Store) BranchNotices(branchID int64) ([]ThreatNotice, error) {
	return s.notices(`branch_id = ?`, branchID)
}

// NoticeBranches returns the branches some target was told, or not told, of a threat on.
func (s *Store) NoticeBranches() ([]int64, error) {
	return queryAll(s.db, scanColumn[int64], `SELECT DISTINCT branch_id FROM threat_notice ORDER BY branch_id`)
}

// PendingDigest returns the digest lines recorded before a time and not sent yet.
func (s *Store) PendingDigest(before string) ([]ThreatNotice, error) {
	return s.notices(`kind = ? AND sent_at IS NULL AND created_at < ?`, NoticeDigest, before)
}

// WithdrawNotices takes digest lines out of the digest, still unsent.
func (s *Store) WithdrawNotices(ids []int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		if _, err := tx.Exec(`UPDATE threat_notice SET kind = ? WHERE id = ? AND kind = ? AND sent_at IS NULL`,
			NoticeWithdrawn, id, NoticeDigest); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// NoticesSent records that the notices' message went at a time, or failed.
func (s *Store) NoticesSent(ids []int64, at string, sendErr error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var failure any
	if sendErr != nil {
		failure = sendErr.Error()
	}
	for _, id := range ids {
		if _, err := tx.Exec(`UPDATE threat_notice SET sent_at = ?, error = ? WHERE id = ?`, at, failure, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LatestNotice returns the last notice of a threat on a branch, the threat found by any
// of its names, and false when there is none.
func LatestNotice(ns []ThreatNotice, branchID int64, names []string) (ThreatNotice, bool) {
	for i := len(ns) - 1; i >= 0; i-- {
		n := ns[i]
		if n.BranchID == branchID && slices.ContainsFunc(n.Names, func(x string) bool { return slices.Contains(names, x) }) {
			return n, true
		}
	}
	return ThreatNotice{}, false
}
