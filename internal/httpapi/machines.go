package httpapi

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/machines"
	"github.com/canarytech-io/saarbar/internal/sbom"
	"github.com/canarytech-io/saarbar/internal/store"
)

// machinePrefix starts every machine's token, so that a scanner of leaked secrets can know
// one, and machineHint is how much of it the page shows to tell it apart.
const (
	machinePrefix = "sbrm_"
	machineHint   = len(machinePrefix) + 4
)

// maxReport bounds a machine's report.  A server's few thousand packages make a few hundred
// kilobytes; an RPM machine also sends rpm's database, compressed, which runs to a few tens
// of megabytes on a large server.
const maxReport = 64 << 20

// defaultEnvironment is the branch of a machine made without naming one.
const defaultEnvironment = "production"

// isMachineCall reports whether a request is a machine's own: reading its script, or sending
// its report.  No credential of the listener lets it in.  The token of the machine its path
// names does, which its handler checks.
func isMachineCall(r *http.Request) bool {
	rest, ok := strings.CutPrefix(r.URL.Path, "/v1/machines/")
	parts := strings.Split(rest, "/")
	return ok && len(parts) == 3 && (parts[2] == "script" || parts[2] == "report")
}

// machineView is a machine as the API answers it and the page shows it: what makes it one,
// what it last reported, and its last check.  The page also says what the reader may do.
type machineView struct {
	store.Machine
	Latest *store.Check `json:"latest,omitempty"`
	// The kernels its last check left out of its scan.
	unscanned
	// Modules are the modules of the kernel it runs, nil where it reported none.
	Modules *store.MachineModules `json:"modules,omitempty"`
	// MayToken and MayRemove say whether the reader may give it a new token, and remove it.
	MayToken  bool `json:"-"`
	MayRemove bool `json:"-"`
}

// machinesOf lists the machines a caller sees, each with its last check.
func (s *Server) machinesOf(c caller) ([]machineView, error) {
	list, err := s.Store.Machines(c.scope())
	if err != nil {
		return nil, err
	}
	summaries, err := s.Store.Summaries(c.scope(), store.SourceSBOM)
	if err != nil {
		return nil, err
	}
	latest := make(map[int64]*store.Check, len(summaries))
	for _, sm := range summaries {
		latest[sm.Branch.ID] = sm.Latest
	}
	out := make([]machineView, len(list))
	for i, m := range list {
		out[i] = machineView{Machine: m, Latest: latest[m.Branch.ID],
			MayToken:  c.may(m.Branch.ProjectID, store.PermSBOM),
			MayRemove: c.may(m.Branch.ProjectID, store.PermBranches)}
		if out[i].Modules, err = s.Store.MachineModulesOf(m.Branch.ID); err != nil {
			return nil, err
		}
		if check := latest[m.Branch.ID]; check != nil {
			if out[i].unscanned, err = s.kernelsOf(*check); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func (s *Server) handleMachines(w http.ResponseWriter, r *http.Request) {
	list, err := s.machinesOf(callerOf(r))
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"machines": list})
}

// madeMachine is a machine's token as it is made: the only answer holding the token, and the
// commands that hold it for the machine to run.
type madeMachine struct {
	Machine string `json:"machine"`
	Token   string `json:"token"`
	// Command reports once; Daily, run as root, also installs the job that reports every day.
	Command   string `json:"command"`
	Daily     string `json:"daily_command"`
	ScriptURL string `json:"script_url"`
	// Warning says why the commands put the token at risk, when they reach the server over
	// http; it is empty otherwise.
	Warning string `json:"warning,omitempty"`
}

// made answers a machine's new token, with the commands that hold it.
func (s *Server) made(r *http.Request, b store.Branch, token string) madeMachine {
	script := s.machineURL(r, b) + "/script"
	return madeMachine{Machine: b.Repository + "/" + b.Name, Token: token, ScriptURL: script,
		Command: machines.Command(script, token, false), Daily: machines.Command(script, token, true),
		Warning: inClear(script)}
}

// machineAddress is where a machine reaches the server: its public address when it has one,
// which a proxy that does not say it was asked over https cannot turn into an http one, and
// otherwise the address the request reached.
func (s *Server) machineAddress(r *http.Request) string {
	if s.Public != nil && s.Public.URL != nil {
		return strings.TrimRight(s.Public.URL.String(), "/")
	}
	return origin(r)
}

// machineURL is the address of a machine's routes.
func (s *Server) machineURL(r *http.Request, b store.Branch) string {
	return s.machineAddress(r) + "/v1/machines/" + url.PathEscape(b.Repository) + "/" + url.PathEscape(b.Name)
}

// inClear says why commands reaching the server at an address put the machine's token at
// risk: over http, anyone on the way reads it, and the daily job sends it every day.  A
// loopback address crosses no network, and https none in clear: they are said nothing.
func inClear(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" {
		return ""
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); host == "localhost" || err == nil && ip.Unmap().IsLoopback() {
		return ""
	}
	return "These commands reach the server over http: the machine's token crosses the network in clear, " +
		"and the daily job sends it so every day.  Set public.url in the configuration, " +
		"or have the reverse proxy send X-Forwarded-Proto: https."
}

// handleAddMachine makes a machine, and answers its token and the commands it reports with.
// Its name is a new branch of an SBOM subject: of a new repository, in the project the
// request names, or of one the caller may upload SBOMs to.
func (s *Server) handleAddMachine(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string `json:"name"`
		Environment string `json:"environment"`
		Project     string `json:"project"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	name, environment := strings.TrimSpace(body.Name), cmp.Or(strings.TrimSpace(body.Environment), defaultEnvironment)
	switch {
	case !subjectRE.MatchString(name):
		s.fail(w, http.StatusBadRequest, errors.New(
			"a machine's name is at most 100 letters, digits, '.', '_' and '-', starting with a letter or a digit"))
		return
	case !subjectRE.MatchString(environment):
		s.fail(w, http.StatusBadRequest, errors.New(
			"a machine's environment is at most 100 letters, digits, '.', '_' and '-', starting with a letter or a digit"))
		return
	}
	project := int64(0)
	held, ok := s.allowRepository(w, r, name, store.PermSBOM)
	switch {
	case held && !ok:
		return
	case !held:
		if project, ok = s.projectToCreate(w, r, body.Project, store.PermSBOM); !ok {
			return
		}
	}
	token := machinePrefix + randomID()
	b, err := s.Store.CreateMachine(project, name, environment, hashID(token), token[:machineHint], s.who(r))
	switch {
	case errors.Is(err, store.ErrExists):
		s.fail(w, http.StatusConflict, fmt.Errorf("%s/%s is monitored already: name the machine otherwise", name, environment))
		return
	case errors.Is(err, store.ErrNotSBOMSubject):
		s.fail(w, http.StatusConflict, err)
		return
	case err != nil:
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info("machine made", "repository", b.Repository, "branch", b.Name, "by", s.who(r))
	s.audit(store.AuditMachines, s.who(r), r, "made "+b.Repository+"/"+b.Name)
	answer := map[string]any{"made": s.made(r, b, token)}
	if holder, err := s.Store.RepositoryProject(b.Repository); err != nil {
		s.Log.Error("reading where a machine landed", "repository", b.Repository, "err", err)
	} else {
		s.landed(r, answer, holder)
	}
	writeJSON(w, http.StatusCreated, answer)
}

// handleMachineToken gives a machine a new token, which the one before stops at once, and
// answers it with the commands that hold it.
func (s *Server) handleMachineToken(w http.ResponseWriter, r *http.Request) {
	b, ok := s.branchAs(w, r, r.PathValue("repository"), r.PathValue("branch"), store.PermSBOM)
	if !ok {
		return
	}
	token := machinePrefix + randomID()
	err := s.Store.ReplaceMachineToken(b.ID, hashID(token), token[:machineHint], s.who(r))
	if !s.found(w, err, fmt.Errorf("%s/%s is no machine: it is checked from what is uploaded for it", b.Repository, b.Name)) {
		return
	}
	s.Log.Info("machine token made", "repository", b.Repository, "branch", b.Name, "by", s.who(r))
	s.audit(store.AuditMachines, s.who(r), r, "new token for "+b.Repository+"/"+b.Name)
	writeJSON(w, http.StatusOK, map[string]any{"made": s.made(r, b, token)})
}

// machineCalling finds the machine a request's path names, and answers for it unless the
// request carries that machine's token.  A machine unknown and a token wrong answer alike,
// so that no one learns which machines exist without holding one's token.
func (s *Server) machineCalling(w http.ResponseWriter, r *http.Request) (store.Branch, string, bool) {
	token, _ := bearerOf(r)
	b, err := s.Store.FindBranch(r.PathValue("repository"), r.PathValue("branch"))
	var hash string
	if err == nil {
		hash, err = s.Store.MachineTokenHash(b.ID)
	}
	switch {
	case err == nil && token != "" && equal(hashID(token), hash):
		return b, token, true
	case err == nil || errors.Is(err, store.ErrNotFound):
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		s.machineFail(w, r, http.StatusUnauthorized, errors.New("no machine of that name holds this token: "+
			"it was given a new one, or removed.  Copy the command again from the machines page"))
	default:
		s.machineFail(w, r, http.StatusInternalServerError, err)
	}
	return store.Branch{}, "", false
}

// handleMachineScript answers the script a machine reports with, its token written in.
func (s *Server) handleMachineScript(w http.ResponseWriter, r *http.Request) {
	b, token, ok := s.machineCalling(w, r)
	if !ok {
		return
	}
	text := machines.Script(machines.Reporter{Machine: b.Repository + "/" + b.Name, Token: token,
		ReportURL: s.machineURL(r, b) + "/report",
		Page:      s.machineAddress(r) + "/dashboard/" + url.PathEscape(b.Repository) + "/" + url.PathEscape(b.Name)})
	// It holds the token: no cache is to keep it.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	io.WriteString(w, text)
}

// handleMachineReport records what a machine reported as the SBOM it is checked from, and
// checks it, waiting for the check as an upload does.  The script asks for plain text, which
// it shows whoever ran it.
func (s *Server) handleMachineReport(w http.ResponseWriter, r *http.Request) {
	b, _, ok := s.machineCalling(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReport))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		s.machineFail(w, r, http.StatusRequestEntityTooLarge, fmt.Errorf("a report is at most %d MiB", maxReport>>20))
		return
	}
	if err != nil {
		s.machineFail(w, r, http.StatusBadRequest, err)
		return
	}
	report, err := machines.Read(body)
	if err != nil {
		s.machineFail(w, r, http.StatusUnprocessableEntity, err)
		return
	}
	raw, err := report.SBOM()
	var doc sbom.Document
	if err == nil {
		doc, err = sbom.Read(raw)
	}
	if err != nil {
		s.machineFail(w, r, http.StatusInternalServerError, err)
		return
	}
	stored, err := s.putMachineReport(b, report, raw, doc)
	if err != nil {
		s.machineFail(w, r, http.StatusInternalServerError, err)
		return
	}
	answer := map[string]any{"repository": b.Repository, "branch": b.Name, "sbom": stored}
	status, err := s.checkChanged(r.Context(), b, answer)
	if err != nil {
		s.machineFail(w, r, http.StatusInternalServerError, err)
		return
	}
	if !wantsText(r) {
		writeJSON(w, status, answer)
		return
	}
	var left unscanned
	if check, ok := answer["check"].(store.Check); ok {
		if left, err = s.kernelsOf(check); err != nil {
			s.machineFail(w, r, http.StatusInternalServerError, err)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	io.WriteString(w, reportSummary(s.machineAddress(r), b, report, stored, answer, left))
}

// putMachineReport records the SBOM written from a machine's report, and with it rpm's
// database an RPM machine is scanned from, which the os-release it is scanned with goes with.
func (s *Server) putMachineReport(b store.Branch, report machines.Report, raw []byte, doc sbom.Document) (store.SBOM, error) {
	by := "machine " + cmp.Or(report.Hostname, b.Repository)
	stored := storedSBOM(raw, doc, by)
	kernel := store.MachineKernel{Running: report.Running, Newest: report.NewestKernel()}
	var modules *store.MachineModules
	if m := report.Modules; m != nil {
		modules = &store.MachineModules{Loaded: m.Loaded, Installed: m.Installed, Builtin: m.Builtin, Blocked: m.Blocked}
	}
	var db *store.PackageDatabase
	if report.Database != nil {
		osRelease, err := report.OSRelease()
		if err != nil {
			return store.SBOM{}, err
		}
		db = &store.PackageDatabase{Path: report.Database.Path, Body: report.Database.Gzip,
			Size: report.Database.Size, Digest: report.Database.Digest, OSRelease: osRelease}
	}
	if err := s.Store.PutMachineReport(b.ID, stored, db, kernel, modules); err != nil {
		return store.SBOM{}, err
	}
	s.Log.Info("machine reported", "repository", b.Repository, "branch", b.Name, "components", doc.Components,
		"package_database", db != nil, "by", by)
	stored.Body = nil
	return stored, nil
}

// reportSummary is what the script shows whoever ran it: what was sent, what the check
// found, which kernels it left out, whether a reboot is due, and where to read it.
func reportSummary(address string, b store.Branch, report machines.Report, stored store.SBOM, answer map[string]any,
	left unscanned) string {
	var out strings.Builder
	fmt.Fprintf(&out, "saarbar: %s/%s reported %d packages of %s, built from %d source packages.\n",
		b.Repository, b.Name, len(report.Packages), report.Name(), stored.Components)
	if as := report.MatchedAs(); as != "" {
		fmt.Fprintf(&out, "saarbar: OSV keeps no advisories of %s: its packages are matched against those of %s.\n",
			report.Name(), as)
	}
	check, done := answer["check"].(store.Check)
	switch {
	case b.Disabled:
		out.WriteString("saarbar: they are stored, but the checks of this machine are disabled.\n")
	case !done:
		out.WriteString("saarbar: the check is under way, and its findings will be on the page.\n")
	case check.Status != store.StatusSucceeded:
		fmt.Fprintf(&out, "saarbar: the check failed: %s\n", cmp.Or(deref(check.Error), check.Status))
	default:
		c := check.Counts
		fmt.Fprintf(&out, "saarbar: the check found %d critical, %d high, %d medium, %d low and %d unrated vulnerabilities.\n",
			c.Critical, c.High, c.Medium, c.Low, c.Unknown)
	}
	if len(left.Kernels) > 0 {
		if len(left.Readings) > 0 {
			out.WriteString("saarbar: the kernel is scanned apart from this check, and its flaws are counted on the page.\n")
		} else {
			fmt.Fprintf(&out, "saarbar: the kernel is not scanned: %s.\n", left.Names())
		}
		if looked := left.Looked(); looked != "" {
			fmt.Fprintf(&out, "saarbar: %s.\n", looked)
		}
		for _, k := range left.Readings {
			fmt.Fprintf(&out, "saarbar: %s.\n", readingLine(k))
		}
		if slices.ContainsFunc(left.Readings, firstLoad) {
			out.WriteString("saarbar: the first scan of an Ubuntu release's kernel has the server download several gigabytes, " +
				"and takes a quarter of an hour or more.\n")
		}
	}
	if newest := report.NewestKernel(); newest != "" && newest != report.Running {
		fmt.Fprintf(&out, "saarbar: a reboot is due: this machine runs the kernel %s, and %s is installed.\n",
			report.Running, newest)
	}
	fmt.Fprintf(&out, "saarbar: %s/dashboard/%s/%s\n", address, url.PathEscape(b.Repository), url.PathEscape(b.Name))
	return out.String()
}

// wantsText reports whether a request asks for plain text, as the script does.
func wantsText(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Accept"), "text/plain")
}

// machineFail answers a machine's request that failed: in plain text where it asks for it,
// so that the script shows the reason as it is.
func (s *Server) machineFail(w http.ResponseWriter, r *http.Request, code int, err error) {
	if !wantsText(r) {
		s.fail(w, code, err)
		return
	}
	noteError(w, err.Error())
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	io.WriteString(w, "saarbar: "+err.Error()+"\n")
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// machinesView is the machines page: those the reader sees, and whether they may add one.
type machinesView struct {
	Machines []machineView
	MayAdd   bool
	// ReadsKernels is whether the server reads every flaw of the kernels, whose first load the
	// dialog that adds a machine warns of.
	ReadsKernels bool
	pageHead
}

// handleMachinesDashboard is the machines page: the machines, what each last reported and
// its last check, and the command that reports one.
func (s *Server) handleMachinesDashboard(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	list, err := s.machinesOf(c)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.render(w, r, "machines.html", machinesView{Machines: list, MayAdd: c.mayAnywhere(store.PermSBOM),
		ReadsKernels: s.AdvisoryPeriod > 0, pageHead: s.pageHead()})
}
