package store

import (
	"database/sql"
	"errors"
	"strings"
)

// MachineModules is the modules of the kernel a machine runs, each list by name.
type MachineModules struct {
	Loaded []string `json:"loaded"`
	// Blocked are those modprobe is told never to load, whether they are loaded or not.
	Blocked []string `json:"blocked,omitempty"`
	// Installed are those the kernel can load, and Builtin those that are part of it: some
	// thousands, which no page lists.
	Installed []string `json:"-"`
	Builtin   []string `json:"-"`
}

// MachineModulesOf is the modules a machine last reported, nil for one that reported none and
// for a branch that is no machine.
func (s *Store) MachineModulesOf(branchID int64) (*MachineModules, error) {
	var loaded, installed, builtin, blocked string
	err := s.db.QueryRow(`SELECT loaded, installed, builtin, blocked FROM machine_modules WHERE branch_id = ?`, branchID).
		Scan(&loaded, &installed, &builtin, &blocked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &MachineModules{Loaded: strings.Fields(loaded), Installed: strings.Fields(installed),
		Builtin: strings.Fields(builtin), Blocked: strings.Fields(blocked)}, nil
}

// putMachineModules records the modules of a machine's report, or that it reported none.
func putMachineModules(tx *sql.Tx, branchID int64, m *MachineModules) error {
	if m == nil {
		_, err := tx.Exec(`DELETE FROM machine_modules WHERE branch_id = ?`, branchID)
		return err
	}
	_, err := tx.Exec(`INSERT OR REPLACE INTO machine_modules (branch_id, loaded, installed, builtin, blocked)
		VALUES (?, ?, ?, ?, ?)`, branchID, strings.Join(m.Loaded, " "), strings.Join(m.Installed, " "),
		strings.Join(m.Builtin, " "), strings.Join(m.Blocked, " "))
	return err
}
