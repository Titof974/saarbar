package dependencytrack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/periodic"
	"github.com/canarytech-io/saarbar/internal/sbom"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/vex"
)

// Name is the connector's name, as its findings and its status give it.
const Name = "dependency-track"

// Checker queues a check of a branch, as the scheduler does.
type Checker interface {
	Request(ctx context.Context, b store.Branch, commit, pullRequest string) (int64, bool, error)
}

// Connector synchronises a Dependency-Track into the server.
type Connector struct {
	Client *Client
	Store  *store.Store
	Checks Checker
	// Prefix names the SBOM subjects of the projects: <prefix><project>, the version as the
	// branch.
	Prefix string
	// Issuer is the author of the OpenVEX document made of the audit decisions: vex.issuers
	// lists it for them to suppress.
	Issuer string
	// Tags keeps the projects carrying one of them; empty keeps every active project.
	Tags    []string
	Period  time.Duration
	Log     *slog.Logger
	Metrics *metrics.Set

	mu     sync.Mutex
	status Status
}

// Status is how the connector stands: what it can do, the version it talks to, how fresh
// what it holds is, and what failed.
type Status struct {
	Name         string        `json:"name"`
	Capabilities Capabilities  `json:"capabilities"`
	URL          string        `json:"url"`
	Version      string        `json:"version,omitempty"`
	Healthy      bool          `json:"healthy"`
	LastSync     string        `json:"last_sync,omitempty"`
	LastSuccess  string        `json:"last_success,omitempty"`
	Error        string        `json:"error,omitempty"`
	Projects     int           `json:"projects"`
	Updated      int           `json:"updated,omitempty"`
	Failed       []string      `json:"failed,omitempty"`
	Comparison   []Comparison  `json:"comparison,omitempty"`
	Period       time.Duration `json:"-"`
}

// Capabilities declare what the connector does, and does not.
type Capabilities struct {
	Operations  []string `json:"operations"`
	Unsupported []string `json:"unsupported"`
	Reads       []string `json:"reads"`
	Versions    string   `json:"versions"`
	Auth        string   `json:"authentication"`
	Permissions []string `json:"permissions"`
}

var capabilities = Capabilities{
	Operations:  []string{"getCapabilities", "validateConfiguration", "healthCheck", "normalize", "sync"},
	Unsupported: []string{"handleEvent", "export", "writeBack"},
	Reads:       []string{"projects", "project versions", "components", "dependency relationships (in the BOM)", "findings", "audit decisions (as VEX)"},
	Versions:    "4.x, 5.x (REST API v1)",
	Auth:        "API key (X-Api-Key)",
	Permissions: []string{"VIEW_PORTFOLIO", "VIEW_VULNERABILITY"},
}

// Comparison is what Dependency-Track and the server's own check find of one subject:
// what only one of them finds is worth a look.
type Comparison struct {
	Subject       string   `json:"subject"`
	Both          int      `json:"both"`
	OnlyThere     []string `json:"only_dependency_track,omitempty"`
	OnlyHere      []string `json:"only_saarbar,omitempty"`
	SuppressedDTs int      `json:"suppressed_in_dependency_track,omitempty"`
}

// Status returns how the connector stands.
func (c *Connector) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.status
	s.Name, s.Capabilities, s.URL, s.Period = Name, capabilities, c.Client.URL, c.Period
	return s
}

// Run synchronises at once, then on every period, until the context ends.
func (c *Connector) Run(ctx context.Context) {
	periodic.Run(ctx, c.Period, func() {
		if err := c.Sync(ctx); err != nil {
			c.Log.Error("synchronising Dependency-Track", "err", err)
		}
	})
}

var invalid = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
var invalidVersion = regexp.MustCompile(`[^A-Za-z0-9._/@+-]+`)

// Subject is the SBOM subject a project version becomes.
func (c *Connector) Subject(p Project) (string, string) {
	name := c.Prefix + strings.Trim(invalid.ReplaceAllString(p.Name, "-"), "-._")
	version := strings.Trim(invalidVersion.ReplaceAllString(p.Version, "-"), "-._/@+")
	if version == "" {
		version = "latest"
	}
	return name[:min(len(name), 100)], version[:min(len(version), 128)]
}

// Sync reads every active project of the Dependency-Track (of the tags configured), and for
// each brings its BOM, its audit decisions and its findings over, asking for a check of the
// subjects whose BOM or decisions changed.  A project failing leaves the others be.
func (c *Connector) Sync(ctx context.Context) error {
	st := Status{LastSync: store.Now()}
	err := c.sync(ctx, &st)
	if err != nil {
		st.Error = err.Error()
	} else {
		st.Healthy, st.LastSuccess = len(st.Failed) == 0, st.LastSync
		if len(st.Failed) > 0 {
			st.Error = fmt.Sprintf("%d projects failed: %s", len(st.Failed), strings.Join(st.Failed, "; "))
		}
	}
	c.mu.Lock()
	if st.LastSuccess == "" {
		st.LastSuccess = c.status.LastSuccess
	}
	if st.Version == "" {
		st.Version = c.status.Version
	}
	c.status = st
	c.mu.Unlock()
	if c.Metrics != nil {
		c.Metrics.ConnectorSyncs.Inc(Name, metrics.Result(cmpErr(err, st.Failed)))
	}
	return err
}

func cmpErr(err error, failed []string) error {
	if err == nil && len(failed) > 0 {
		return errors.New("some projects failed")
	}
	return err
}

func (c *Connector) sync(ctx context.Context, st *Status) error {
	version, err := c.Client.Version(ctx)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}
	st.Version = version
	api, err := c.Client.Adapter(version)
	if err != nil {
		return err
	}
	projects, err := api.Projects(ctx)
	if err != nil {
		return err
	}
	for _, p := range projects {
		if p.Active != nil && !*p.Active || !c.tagged(p) {
			continue
		}
		st.Projects++
		updated, cmp, err := c.project(ctx, api, p)
		if err != nil {
			c.Log.Warn("synchronising a Dependency-Track project", "project", p.Name, "version", p.Version, "err", err)
			st.Failed = append(st.Failed, fmt.Sprintf("%s %s: %v", p.Name, p.Version, err))
			continue
		}
		if updated {
			st.Updated++
		}
		st.Comparison = append(st.Comparison, cmp)
	}
	return nil
}

func (c *Connector) tagged(p Project) bool {
	if len(c.Tags) == 0 {
		return true
	}
	return slices.ContainsFunc(p.Tags, func(t struct {
		Name string `json:"name"`
	}) bool {
		return slices.ContainsFunc(c.Tags, func(want string) bool { return strings.EqualFold(want, t.Name) })
	})
}

// project brings one project over, reporting whether its BOM or its decisions changed.
func (c *Connector) project(ctx context.Context, api API, p Project) (bool, Comparison, error) {
	repository, branch := c.Subject(p)
	cmp := Comparison{Subject: repository + "/" + branch}
	body, err := api.BOM(ctx, p.UUID)
	if err != nil {
		return false, cmp, fmt.Errorf("the BOM: %w", err)
	}
	doc, err := sbom.Read(body)
	if err != nil {
		return false, cmp, fmt.Errorf("the BOM: %w", err)
	}
	b, err := c.Store.EnsureSBOMBranch(store.Unassigned, repository, branch)
	if err != nil {
		return false, cmp, err
	}
	findings, err := api.Findings(ctx, p.UUID)
	if err != nil {
		return false, cmp, fmt.Errorf("the findings: %w", err)
	}

	changed := false
	stored, err := c.Store.SBOMOf(b.ID, false)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, cmp, err
	}
	if digest := store.Digest(body); errors.Is(err, store.ErrNotFound) || stored.Digest != digest {
		if err := c.Store.PutSBOM(b.ID, store.SBOM{Format: doc.Format, SpecVersion: doc.SpecVersion, Name: doc.Name,
			Version: doc.Version, Components: doc.Components, Identified: doc.Identified, Digest: digest,
			UploadedAt: store.Now(), UploadedBy: Name, Body: body}); err != nil {
			return false, cmp, err
		}
		changed = true
	}

	decisions := c.openVEX(findings)
	switch {
	case decisions == nil && stored.VEX != nil && stored.VEX.UploadedBy == Name:
		if err := c.Store.PutVEX(b.ID, nil); err != nil {
			return false, cmp, err
		}
		changed = true
	case decisions != nil && (stored.VEX == nil || stored.VEX.Digest != store.Digest(decisions)):
		n, issuer, err := vex.Read(decisions)
		if err != nil {
			return false, cmp, fmt.Errorf("the audit decisions as VEX: %w", err)
		}
		if err := c.Store.PutVEX(b.ID, &store.VEXUpload{Statements: n, Issuer: issuer, Digest: store.Digest(decisions),
			UploadedAt: store.Now(), UploadedBy: Name, Body: decisions}); err != nil {
			return false, cmp, err
		}
		changed = true
	}

	kept := make([]store.ConnectorFinding, 0, len(findings))
	for _, f := range findings {
		component := f.Component.Name
		if f.Component.Group != "" {
			component = f.Component.Group + "/" + component
		}
		kept = append(kept, store.ConnectorFinding{Connector: Name, Vulnerability: f.Vulnerability.VulnID,
			Source: f.Vulnerability.Source, Names: f.Names(), Component: component, Version: f.Component.Version,
			Purl: f.Component.Purl, Severity: strings.ToLower(f.Vulnerability.Severity), Analysis: f.Analysis.State,
			Suppressed: f.Analysis.Suppressed})
	}
	if err := c.Store.ReplaceConnectorFindings(Name, b.ID, kept); err != nil {
		return false, cmp, err
	}
	if changed && !b.Disabled {
		qctx, cancel := context.WithTimeout(ctx, time.Second)
		_, _, err := c.Checks.Request(qctx, b, "", "")
		cancel()
		if err != nil {
			c.Log.Warn("asking for a check of a Dependency-Track project", "subject", cmp.Subject, "err", err)
		}
	}
	cmp, err = c.compare(cmp, b.ID, kept)
	return changed, cmp, err
}

// compare sets what Dependency-Track finds of a subject beside what the last check of it
// does, by the vulnerabilities' identifiers.
func (c *Connector) compare(cmp Comparison, branchID int64, theirs []store.ConnectorFinding) (Comparison, error) {
	threats, err := c.Store.Threats(store.Everywhere, store.ThreatQuery{BranchID: branchID})
	if err != nil {
		return cmp, err
	}
	for _, f := range theirs {
		if f.Suppressed {
			cmp.SuppressedDTs++
			continue
		}
		if slices.ContainsFunc(threats, func(t store.Threat) bool { return slices.ContainsFunc(f.Names, t.Named) }) {
			cmp.Both++
		} else if !slices.Contains(cmp.OnlyThere, f.Vulnerability) {
			cmp.OnlyThere = append(cmp.OnlyThere, f.Vulnerability)
		}
	}
	for _, t := range threats {
		if !slices.ContainsFunc(theirs, func(f store.ConnectorFinding) bool { return f.Of(t.Names) }) {
			cmp.OnlyHere = append(cmp.OnlyHere, t.ID)
		}
	}
	return cmp, nil
}

// statuses map Dependency-Track's analysis states to OpenVEX's; NOT_SET says nothing.
var statuses = map[string]string{
	"NOT_AFFECTED":   vex.NotAffected,
	"FALSE_POSITIVE": vex.NotAffected,
	"RESOLVED":       vex.Fixed,
	"EXPLOITABLE":    vex.Affected,
	"IN_TRIAGE":      vex.UnderInvestigation,
}

// openVEX is the audit decisions of a project as an OpenVEX document authored by the
// configured issuer, nil when there is none.  Its timestamp is fixed, so that the same
// decisions make the same document, and a synchronisation changes nothing they did not.
func (c *Connector) openVEX(findings []Finding) []byte {
	type product struct {
		ID string `json:"@id"`
	}
	type vulnerability struct {
		Name    string   `json:"name"`
		Aliases []string `json:"aliases,omitempty"`
	}
	type statement struct {
		Vulnerability   vulnerability `json:"vulnerability"`
		Products        []product     `json:"products"`
		Status          string        `json:"status"`
		ImpactStatement string        `json:"impact_statement,omitempty"`
		ActionStatement string        `json:"action_statement,omitempty"`
	}
	var statements []statement
	for _, f := range findings {
		status, ok := statuses[f.Analysis.State]
		if !ok || f.Component.Purl == "" {
			continue
		}
		names := f.Names()
		s := statement{Vulnerability: vulnerability{Name: names[0], Aliases: names[1:]},
			Products: []product{{ID: f.Component.Purl}}, Status: status}
		switch status {
		case vex.NotAffected:
			s.ImpactStatement = "Dependency-Track analysis: " + strings.ToLower(strings.ReplaceAll(f.Analysis.State, "_", " "))
		case vex.Affected:
			s.ActionStatement = "Dependency-Track analysis: exploitable"
		}
		statements = append(statements, s)
	}
	if len(statements) == 0 {
		return nil
	}
	body, _ := json.MarshalIndent(map[string]any{
		"@context":   "https://openvex.dev/ns/v0.2.0",
		"@id":        "https://saarbar/dependency-track/vex",
		"author":     c.Issuer,
		"timestamp":  "2000-01-01T00:00:00Z",
		"version":    1,
		"statements": statements,
	}, "", " ")
	return body
}
