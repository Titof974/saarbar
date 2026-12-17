package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
)

// SBOM is the SBOM an SBOM subject is checked from, as it was uploaded.
type SBOM struct {
	Format      string `json:"format"`
	SpecVersion string `json:"spec_version"`
	// Name and Version are what the SBOM describes, as it says.
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	// Components counts the packages the SBOM lists, and Identified those a purl names.
	Components int `json:"components"`
	Identified int `json:"identified"`
	// Digest is the SHA-256 of the body, which a check of it records as its revision.
	Digest     string `json:"digest"`
	UploadedAt string `json:"uploaded_at"`
	UploadedBy string `json:"uploaded_by,omitempty"`
	Body       []byte `json:"-"`
	// VEX is the OpenVEX document uploaded beside it, nil where none was.
	VEX *VEXUpload `json:"vex,omitempty"`
}

// VEXUpload is an OpenVEX document uploaded for an SBOM subject.
type VEXUpload struct {
	Statements int    `json:"statements"`
	Issuer     string `json:"issuer,omitempty"`
	Digest     string `json:"digest"`
	UploadedAt string `json:"uploaded_at"`
	UploadedBy string `json:"uploaded_by,omitempty"`
	Body       []byte `json:"-"`
}

// Digest is how an SBOM's body is named: its SHA-256, in hexadecimal.
func Digest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// ErrNotSBOMSubject reports a repository or branch that is not an SBOM subject, which an
// upload cannot turn into one.
var ErrNotSBOMSubject = errors.New("not an SBOM subject")

// EnsureSBOMBranch returns the SBOM subject a repository and branch name, creating either
// when absent, a repository created in the project given.  The repository of one has no
// address; a repository git clones, an image watched, or a branch of another source, is
// refused.
func (s *Store) EnsureSBOMBranch(project int64, repository, branch string) (Branch, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Branch{}, err
	}
	defer tx.Rollback()
	repositoryID, err := sbomRepository(tx, project, repository)
	if err != nil {
		return Branch{}, err
	}
	var source string
	err = tx.QueryRow(`SELECT source FROM branch WHERE repository_id = ? AND name = ?`,
		repositoryID, branch).Scan(&source)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.Exec(`INSERT INTO branch (repository_id, name, source) VALUES (?, ?, ?)`,
			repositoryID, branch, SourceSBOM); err != nil {
			return Branch{}, err
		}
	case err != nil:
		return Branch{}, err
	case source != SourceSBOM:
		return Branch{}, fmt.Errorf("%s/%s: %w", repository, branch, ErrNotSBOMSubject)
	}
	b, err := scanBranch(tx.QueryRow(`SELECT `+branchCols+` FROM branch b JOIN repository p ON p.id = b.repository_id
		WHERE b.repository_id = ? AND b.name = ?`, repositoryID, branch))
	if err != nil {
		return Branch{}, err
	}
	return b, tx.Commit()
}

// sbomRepository returns the id of the repository an SBOM subject's branches belong to,
// creating it in the project given when absent.  A repository git clones is refused, and so
// is an image watched, whose branches are its tags: neither an upload nor a machine is one.
func sbomRepository(tx *sql.Tx, project int64, repository string) (int64, error) {
	var repositoryID int64
	var address string
	var image bool
	err := tx.QueryRow(`SELECT id, repo_url, EXISTS (SELECT 1 FROM image_watch WHERE repository_id = repository.id)
		FROM repository WHERE name = ?`, repository).Scan(&repositoryID, &address, &image)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res, err := tx.Exec(`INSERT INTO repository (name, repo_url, project_id) VALUES (?, '', ?)`, repository, project)
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	case err != nil:
		return 0, err
	case address != "":
		return 0, fmt.Errorf("%s: %w: it is the git repository at %s", repository, ErrNotSBOMSubject, address)
	case image:
		return 0, fmt.Errorf("%s: %w: it is an image watched", repository, ErrNotSBOMSubject)
	}
	return repositoryID, nil
}

// PutSBOM records the SBOM a subject is checked from, replacing the one before.
func (s *Store) PutSBOM(branchID int64, doc SBOM) error {
	return putSBOM(s.db, branchID, doc)
}

func putSBOM(db execer, branchID int64, doc SBOM) error {
	_, err := db.Exec(`INSERT INTO sbom (branch_id, format, spec, name, version, components,
		identified, digest, uploaded_at, uploaded_by, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(branch_id) DO UPDATE SET format = excluded.format, spec = excluded.spec,
		name = excluded.name, version = excluded.version, components = excluded.components,
		identified = excluded.identified, digest = excluded.digest,
		uploaded_at = excluded.uploaded_at, uploaded_by = excluded.uploaded_by, body = excluded.body`,
		branchID, doc.Format, doc.SpecVersion, nullable(doc.Name), nullable(doc.Version),
		doc.Components, doc.Identified, doc.Digest, doc.UploadedAt, nullable(doc.UploadedBy), doc.Body)
	return err
}

// SBOMOf returns the SBOM a subject is checked from and the VEX uploaded beside it, their
// bodies included when asked.
func (s *Store) SBOMOf(branchID int64, body bool) (SBOM, error) {
	var doc SBOM
	var name, version, by, vexDigest, vexAt, vexBy, vexIssuer sql.NullString
	var statements sql.NullInt64
	var vexBody []byte
	columns := "NULL, NULL"
	if body {
		columns = "body, vex"
	}
	err := s.db.QueryRow(`SELECT format, spec, name, version, components, identified, digest,
		uploaded_at, uploaded_by, vex_statements, vex_digest, vex_uploaded_at, vex_uploaded_by, vex_issuer, `+columns+`
		FROM sbom WHERE branch_id = ?`, branchID).Scan(
		&doc.Format, &doc.SpecVersion, &name, &version, &doc.Components, &doc.Identified,
		&doc.Digest, &doc.UploadedAt, &by, &statements, &vexDigest, &vexAt, &vexBy, &vexIssuer, &doc.Body, &vexBody)
	if errors.Is(err, sql.ErrNoRows) {
		return SBOM{}, ErrNotFound
	}
	doc.Name, doc.Version, doc.UploadedBy = name.String, version.String, by.String
	if vexDigest.Valid {
		doc.VEX = &VEXUpload{Statements: int(statements.Int64), Issuer: vexIssuer.String, Digest: vexDigest.String,
			UploadedAt: vexAt.String, UploadedBy: vexBy.String, Body: vexBody}
	}
	return doc, err
}

// PutVEX records the OpenVEX document uploaded for an SBOM subject, replacing the one
// before; nil removes it.  The subject has to have its SBOM.
func (s *Store) PutVEX(branchID int64, v *VEXUpload) error {
	var res sql.Result
	var err error
	if v == nil {
		res, err = s.db.Exec(`UPDATE sbom SET vex = NULL, vex_statements = NULL, vex_digest = NULL,
			vex_uploaded_at = NULL, vex_uploaded_by = NULL, vex_issuer = NULL WHERE branch_id = ?`, branchID)
	} else {
		res, err = s.db.Exec(`UPDATE sbom SET vex = ?, vex_statements = ?, vex_digest = ?,
			vex_uploaded_at = ?, vex_uploaded_by = ?, vex_issuer = ? WHERE branch_id = ?`,
			v.Body, v.Statements, v.Digest, v.UploadedAt, nullable(v.UploadedBy), nullable(v.Issuer), branchID)
	}
	if err != nil {
		return err
	}
	return changed(res)
}
