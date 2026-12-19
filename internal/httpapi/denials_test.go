package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
)

// What a reader of a project sees and may not change is refused 403 and left as it was;
// someone of another project is answered as if it did not exist.
func TestAReaderChangesNeitherABranchNorItsVEX(t *testing.T) {
	w := isolation(t)
	const vexDocument = `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": []}`
	for _, c := range []struct{ method, path string }{
		{"POST", "/v1/vulns/shop/main/disable"},
		{"POST", "/v1/vulns/shop/main/enable"},
		{"PUT", "/v1/vulns/shop/main/vex"},
		{"DELETE", "/v1/vulns/shop/main/vex"},
	} {
		// The branch starts each time as what the request would change it from.
		disabled := strings.HasSuffix(c.path, "/enable")
		if err := w.store.SetBranchDisabled(mustBranch(t, w.store, "shop", "main").ID, disabled); err != nil {
			t.Fatal(err)
		}
		for login, want := range map[string]int{reader: http.StatusForbidden, outsider: http.StatusNotFound} {
			if code, body := w.as(t, login, c.method, c.path, json.RawMessage(vexDocument)); code != want {
				t.Errorf("%s: %s %s = %d, want %d: %s", login, c.method, c.path, code, want, body)
			}
		}
		if b := mustBranch(t, w.store, "shop", "main"); b.Disabled != disabled {
			t.Errorf("%s %s changed the branch: disabled = %v", c.method, c.path, b.Disabled)
		}
	}
}

// The connectors are an admin's to read, whatever roles someone holds in a project.
func TestOnlyAnAdminReadsTheConnectors(t *testing.T) {
	w := isolation(t)
	if code, body := w.as(t, projAdmn, "GET", "/v1/connectors", nil); code != http.StatusForbidden {
		t.Errorf("a project's admin = %d: %s", code, body)
	}
	if code, body := w.as(t, owner, "GET", "/v1/connectors", nil); code != http.StatusOK {
		t.Errorf("an owner = %d: %s", code, body)
	}
}

// What the organization holds, private repositories among it, is listed to who may add a
// branch somewhere and to no one else.
func TestTheOrganizationIsListedToWhoAddsBranches(t *testing.T) {
	w := isolation(t)
	w.ts = w.who.serve(t, &Server{Store: w.store, DefaultPeriod: time.Hour, Org: org{}, Owners: []string{owner},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	for _, path := range []string{"/v1/organization/repositories", "/v1/organization/repositories/widgets/branches"} {
		if code, body := w.as(t, reader, "GET", path, nil); code != http.StatusForbidden || strings.Contains(body, "acme/widgets") {
			t.Errorf("a reader: GET %s = %d: %s", path, code, body)
		}
		if code, body := w.as(t, projAdmn, "GET", path, nil); code != http.StatusOK {
			t.Errorf("a project's admin: GET %s = %d: %s", path, code, body)
		}
	}
}

// A role taken back leaves its person among the users, who are let in and see nothing: an
// admin removes them from the users to keep them out.
func TestARoleTakenBackLeavesAUserWhoSeesNothing(t *testing.T) {
	w := isolation(t)
	grants, err := w.store.Grants(0, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range grants {
		if g.Login != reader {
			continue
		}
		if code, body := w.as(t, owner, "DELETE", "/v1/grants/"+itoa(g.ID), nil); code != http.StatusNoContent {
			t.Fatalf("taking the role back = %d: %s", code, body)
		}
	}
	if code, body := w.as(t, reader, "GET", "/v1/vulns", nil); code != http.StatusOK || strings.Contains(body, "shop") {
		t.Errorf("the branches, once the role is gone = %d: %s", code, body)
	}
	if code, body := w.as(t, owner, "DELETE", "/v1/users/"+reader, nil); code >= 300 {
		t.Fatalf("removing the user = %d: %s", code, body)
	}
	if code, _ := w.as(t, reader, "GET", "/v1/vulns", nil); code != http.StatusUnauthorized {
		t.Errorf("a user removed = %d, want 401", code)
	}
}
