package store

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func storedIcon(t *testing.T, s *Store, slug string) (Project, ProjectIcon) {
	t.Helper()
	p, err := s.AddProject(slug, "", "ana")
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("\x89PNG\r\n\x1a\n not really an image")
	return p, ProjectIcon{Type: "image/png", Digest: Digest(body), Source: IconUpload, SetAt: Now(), Body: body}
}

func TestAProjectIconIsKeptAndRead(t *testing.T) {
	s := open(t)
	p, icon := storedIcon(t, s, "databridge")
	if err := s.PutProjectIcon(p.ID, icon); err != nil {
		t.Fatal(err)
	}
	got, err := s.ProjectIcon(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != icon.Type || got.Digest != icon.Digest || got.Source != IconUpload || got.Address != "" ||
		got.SetAt != icon.SetAt || !bytes.Equal(got.Body, icon.Body) {
		t.Errorf("read back %+v, saved %+v", got, icon)
	}
	if len(got.Version()) != 16 || !strings.HasPrefix(got.Digest, got.Version()) {
		t.Errorf("version %q is not the first 16 digits of %q", got.Version(), got.Digest)
	}
}

func TestAProjectWithNoIconHasNone(t *testing.T) {
	s := open(t)
	p, _ := storedIcon(t, s, "databridge")
	if _, err := s.ProjectIcon(p.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a project with no icon: %v", err)
	}
	// Removing what is not there is no failure.
	if err := s.DeleteProjectIcon(p.ID); err != nil {
		t.Errorf("removing no icon: %v", err)
	}
}

// One row a project, replaced whole: nothing of the address of a Gravatar stays on an upload
// that follows it.
func TestSavingAgainReplacesTheIconWhole(t *testing.T) {
	s := open(t)
	p, icon := storedIcon(t, s, "databridge")
	first := icon
	first.Source, first.Address = IconGravatar, "https://www.gravatar.com/avatar/0000"
	if err := s.PutProjectIcon(p.ID, first); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ProjectIcon(p.ID); err != nil || got.Address != first.Address || got.Source != IconGravatar {
		t.Fatalf("after a Gravatar: %+v, %v", got, err)
	}
	second := icon
	second.Body = []byte("\xff\xd8\xff another")
	second.Type, second.Digest = "image/jpeg", Digest(second.Body)
	if err := s.PutProjectIcon(p.ID, second); err != nil {
		t.Fatal(err)
	}
	got, err := s.ProjectIcon(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Address != "" || got.Source != IconUpload || got.Type != "image/jpeg" || !bytes.Equal(got.Body, second.Body) {
		t.Errorf("after an upload: %+v", got)
	}
	var rows int
	if err := s.db.QueryRow(`SELECT count(*) FROM project_icon`).Scan(&rows); err != nil || rows != 1 {
		t.Errorf("%d rows, %v, want one", rows, err)
	}
}

func TestRemovingAnIconLeavesTheLetter(t *testing.T) {
	s := open(t)
	p, icon := storedIcon(t, s, "databridge")
	if err := s.PutProjectIcon(p.ID, icon); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProjectIcon(p.ID); err != nil {
		t.Fatal(err)
	}
	if infos, err := s.IconInfos(); err != nil || len(infos) != 0 {
		t.Errorf("after removing it: %+v, %v", infos, err)
	}
}

// The foreign key is all that removes an icon: DeleteProject names no such table.
func TestDeletingAProjectRemovesItsIcon(t *testing.T) {
	s := open(t)
	p, icon := storedIcon(t, s, "databridge")
	kept, other := storedIcon(t, s, "acme")
	for project, i := range map[int64]ProjectIcon{p.ID: icon, kept.ID: other} {
		if err := s.PutProjectIcon(project, i); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteProject(p.ID); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := s.db.QueryRow(`SELECT count(*) FROM project_icon WHERE project = ?`, p.ID).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("%d rows of a deleted project, %v", rows, err)
	}
	if _, err := s.ProjectIcon(kept.ID); err != nil {
		t.Errorf("the other project's icon went too: %v", err)
	}
}

func TestIconInfosGiveEverythingButTheBody(t *testing.T) {
	s := open(t)
	p, icon := storedIcon(t, s, "databridge")
	bare, _ := storedIcon(t, s, "acme")
	icon.Source, icon.Address = IconGravatar, "https://www.gravatar.com/avatar/0000"
	if err := s.PutProjectIcon(p.ID, icon); err != nil {
		t.Fatal(err)
	}
	infos, err := s.IconInfos()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := infos[p.ID], (IconInfo{Version: icon.Version(), Type: "image/png", Source: IconGravatar,
		Address: icon.Address}); got != want {
		t.Errorf("infos = %+v, want %+v", got, want)
	}
	if _, ok := infos[bare.ID]; ok {
		t.Error("a project with no icon has its information")
	}
}

// Reading the project table never touches an icon, so an older binary, and every list, is left
// as it was.
func TestTheProjectTableKnowsNothingOfIcons(t *testing.T) {
	s := open(t)
	rows, err := s.db.Query(`SELECT name FROM pragma_table_info('project')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var column string
		if err := rows.Scan(&column); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(column, "icon") {
			t.Errorf("project has a column %s", column)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}
