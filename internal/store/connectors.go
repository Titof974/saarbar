package store

import (
	"slices"
)

// ConnectorFinding is a vulnerability a connector's platform reports in a component of a
// branch, with its own analysis of it.
type ConnectorFinding struct {
	Connector     string   `json:"connector"`
	BranchID      int64    `json:"-"`
	Repository    string   `json:"repository,omitempty"`
	Branch        string   `json:"branch,omitempty"`
	Vulnerability string   `json:"vulnerability"`
	Source        string   `json:"source"`
	Names         []string `json:"names"`
	Component     string   `json:"component"`
	Version       string   `json:"version"`
	Purl          string   `json:"purl,omitempty"`
	Severity      string   `json:"severity"`
	Analysis      string   `json:"analysis,omitempty"`
	Suppressed    bool     `json:"suppressed,omitempty"`
	SyncedAt      string   `json:"synced_at"`
}

// Of reports whether the finding is of the threat known by any of the names.
func (f ConnectorFinding) Of(names []string) bool {
	wanted := keys(names)
	return slices.ContainsFunc(f.Names, func(n string) bool { return slices.Contains(wanted, n) })
}

// ReplaceConnectorFindings records what a connector's platform reports of a branch, in
// place of what it reported before.
func (s *Store) ReplaceConnectorFindings(connector string, branchID int64, fs []ConnectorFinding) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM connector_finding WHERE connector = ? AND branch_id = ?`, connector, branchID); err != nil {
		return err
	}
	at := Now()
	for _, f := range fs {
		names, err := toJSON(keys(f.Names))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO connector_finding (connector, branch_id, vulnerability, source, names,
			component, version, purl, severity, analysis, suppressed, synced_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			connector, branchID, f.Vulnerability, f.Source, names, f.Component, f.Version, f.Purl, f.Severity,
			f.Analysis, f.Suppressed, at); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ConnectorFindings returns what the connectors report, of one branch, or of every branch
// of the scope.
func (s *Store) ConnectorFindings(scope Scope, branchID int64) ([]ConnectorFinding, error) {
	where, args := scope.filter("p.project_id")
	q := `SELECT f.connector, f.branch_id, p.name, b.name, f.vulnerability, f.source, f.names, f.component,
		f.version, f.purl, f.severity, f.analysis, f.suppressed, f.synced_at
		FROM connector_finding f JOIN branch b ON b.id = f.branch_id JOIN repository p ON p.id = b.repository_id
		WHERE 1 = 1` + where
	if branchID != 0 {
		q += ` AND f.branch_id = ?`
		args = append(args, branchID)
	}
	return queryAll(s.db, func(row rowScanner) (ConnectorFinding, error) {
		var f ConnectorFinding
		var names string
		if err := row.Scan(&f.Connector, &f.BranchID, &f.Repository, &f.Branch, &f.Vulnerability, &f.Source, &names,
			&f.Component, &f.Version, &f.Purl, &f.Severity, &f.Analysis, &f.Suppressed, &f.SyncedAt); err != nil {
			return f, err
		}
		FromJSON(names, &f.Names)
		return f, nil
	}, q+` ORDER BY f.id`, args...)
}
