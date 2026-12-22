package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// Machine is a machine that reports the packages installed on it: a virtual machine or a
// server, which the server can neither clone nor pull.  It is the branch of an SBOM subject,
// checked from the SBOM written from its last report.  Its token is never kept: a hash finds
// it, and the hint, its first characters, tells it apart on the page.
type Machine struct {
	Branch      Branch `json:"branch"`
	TokenHint   string `json:"token_hint"`
	CreatedBy   string `json:"created_by"`
	CreatedAt   string `json:"created_at"`
	TokenMadeBy string `json:"token_made_by"`
	TokenMadeAt string `json:"token_made_at"`
	// Report is the SBOM written from what the machine last reported, without its body;
	// nil before the first report.
	Report *SBOM `json:"report,omitempty"`
	// Kernel is what it said of its kernel with that report, nil where it said nothing.
	Kernel *MachineKernel `json:"kernel,omitempty"`
}

// MachineKernel is the kernel a machine runs and the newest installed on it, by release.
// Newest is empty where it cannot be told, and RebootDue is whether it is another than the
// one that runs.
type MachineKernel struct {
	Running   string `json:"running"`
	Newest    string `json:"newest_installed,omitempty"`
	RebootDue bool   `json:"reboot_due"`
}

// kernelOf makes a machine's kernel of its columns, nil for a machine that said nothing.
func kernelOf(running, newest string) *MachineKernel {
	if running == "" {
		return nil
	}
	return &MachineKernel{Running: running, Newest: newest, RebootDue: newest != "" && newest != running}
}

// KernelOfMachine is what a machine last said of its kernel, nil for one that said nothing
// and for a branch that is no machine.
func (s *Store) KernelOfMachine(branchID int64) (*MachineKernel, error) {
	var running, newest string
	err := s.db.QueryRow(`SELECT running_kernel, newest_kernel FROM machine WHERE branch_id = ?`, branchID).
		Scan(&running, &newest)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return kernelOf(running, newest), err
}

// AuditMachines is a machine made, or given a new token.
const AuditMachines = "machines"

// CreateMachine makes a machine: a new branch of an SBOM subject, its repository created in
// the project given when absent, and the hash of the token it reports with.  A branch that
// exists already, of whatever source, answers ErrExists, so that no one turns what another
// uploads into a machine of theirs; a repository git clones answers ErrNotSBOMSubject.
func (s *Store) CreateMachine(project int64, repository, branch, hash, hint, by string) (Branch, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Branch{}, err
	}
	defer tx.Rollback()
	repositoryID, err := sbomRepository(tx, project, repository)
	if err != nil {
		return Branch{}, err
	}
	res, err := tx.Exec(`INSERT INTO branch (repository_id, name, source) VALUES (?, ?, ?)
		ON CONFLICT(repository_id, name) DO NOTHING`, repositoryID, branch, SourceSBOM)
	if err != nil {
		return Branch{}, err
	}
	if added, err := affected(res); err != nil {
		return Branch{}, err
	} else if !added {
		return Branch{}, fmt.Errorf("%s/%s: %w", repository, branch, ErrExists)
	}
	b, err := scanBranch(tx.QueryRow(`SELECT `+branchCols+` FROM branch b JOIN repository p ON p.id = b.repository_id
		WHERE b.repository_id = ? AND b.name = ?`, repositoryID, branch))
	if err != nil {
		return Branch{}, err
	}
	now := Now()
	if _, err := tx.Exec(`INSERT INTO machine (branch_id, token_hash, token_hint, created_by, created_at,
		token_made_by, token_made_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, b.ID, hash, hint, by, now, by, now); err != nil {
		return Branch{}, err
	}
	return b, tx.Commit()
}

// MachineTokenHash is the hash of the token a branch reports with, ErrNotFound for a branch
// that is no machine.
func (s *Store) MachineTokenHash(branchID int64) (string, error) {
	var hash string
	err := s.db.QueryRow(`SELECT token_hash FROM machine WHERE branch_id = ?`, branchID).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return hash, err
}

// ReplaceMachineToken gives a machine a new token, which the one before stops at once.
func (s *Store) ReplaceMachineToken(branchID int64, hash, hint, by string) error {
	res, err := s.db.Exec(`UPDATE machine SET token_hash = ?, token_hint = ?, token_made_by = ?,
		token_made_at = ? WHERE branch_id = ?`, hash, hint, by, Now(), branchID)
	if err != nil {
		return err
	}
	return changed(res)
}

// Machines lists the machines of a scope's projects, by repository then branch, each with
// what it last reported.
func (s *Store) Machines(scope Scope) ([]Machine, error) {
	inScope, args := scope.filter("p.project_id")
	return queryList(s.db, func(row rowScanner) (Machine, error) {
		var m Machine
		var format, spec, name, version, digest, at, by sql.NullString
		var components, identified sql.NullInt64
		var running, newest string
		err := row.Scan(&m.Branch.ID, &m.Branch.RepositoryID, &m.Branch.Repository, &m.Branch.RepoURL,
			&m.Branch.Name, &m.Branch.PeriodS, &m.Branch.Disabled, &m.Branch.Source, &m.Branch.ProjectID,
			&m.Branch.Project, &m.TokenHint, &m.CreatedBy, &m.CreatedAt, &m.TokenMadeBy, &m.TokenMadeAt,
			&running, &newest,
			&format, &spec, &name, &version, &components, &identified, &digest, &at, &by)
		m.Kernel = kernelOf(running, newest)
		if format.Valid {
			m.Report = &SBOM{Format: format.String, SpecVersion: spec.String, Name: name.String,
				Version: version.String, Components: int(components.Int64), Identified: int(identified.Int64),
				Digest: digest.String, UploadedAt: at.String, UploadedBy: by.String}
		}
		return m, err
	}, `SELECT `+branchCols+`, m.token_hint, m.created_by, m.created_at, m.token_made_by, m.token_made_at,
		m.running_kernel, m.newest_kernel,
		d.format, d.spec, d.name, d.version, d.components, d.identified, d.digest, d.uploaded_at, d.uploaded_by
		FROM machine m
		JOIN branch b ON b.id = m.branch_id
		JOIN repository p ON p.id = b.repository_id
		LEFT JOIN sbom d ON d.branch_id = b.id
		WHERE 1 = 1`+inScope+`
		ORDER BY p.name, b.name`, args...)
}
