package store

import (
	"errors"
	"fmt"
)

// ErrNotFound is returned when a repository or branch is not stored.
var ErrNotFound = errors.New("not found")

// ErrExists is returned when what is created already is: a project whose slug is taken.
var ErrExists = errors.New("already exists")

// ErrInUse is returned when what is deleted is still used: a project with repositories, a
// role granted.
var ErrInUse = errors.New("in use")

// ErrAmbiguous is returned when a repository-level route names a repository that has more than
// one enabled branch.
type ErrAmbiguous struct{ Branches []string }

func (e *ErrAmbiguous) Error() string {
	return fmt.Sprintf("repository has %d branches, name one", len(e.Branches))
}
