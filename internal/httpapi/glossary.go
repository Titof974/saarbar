package httpapi

import (
	"fmt"
	"html/template"
	"net/http"
)

// A navItem is a page the sidebar links to; Title is the title the page gives itself, by
// which it is shown as the page being read, and Icon the path of its 24-unit stroked icon.
type navItem struct{ Path, Label, Title, Icon string }

// A navSection is a group of the sidebar's links under a heading.
type navSection struct {
	Name  string
	Items []navItem
}

// The icons' circles are drawn as two arcs, so that each icon is one path.
const (
	iconRepositories = "M3.5 5.5a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0M3.5 18.5a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0" +
		"M15.5 8a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0M6 8v8M18 10.5c0 4-5 4.5-10 6.5"
	iconThreats = "M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"
	// A machine is two servers in a rack, each with its light.
	iconMachines = "M4 4h16v6H4zM4 14h16v6H4zM7 7h2M7 17h2"
	iconGraph    = "M2.5 12a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0M16.5 5a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0M16.5 19a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0M7.3 10.9l9.4-4.8M7.3 13.1l9.4 4.8"
	iconPackages = "M3 7.5L12 3l9 4.5v9L12 21l-9-4.5zM3 7.5l9 4.5 9-4.5M12 12v9"
	iconAsk      = "M4 5h16v11H9l-5 4z"
	// Research is a flask, not a lens: the lens is the finder's, at the top of the sidebar.
	iconResearch = "M9 3h6M10 3v6.5l-5.2 9.1A1.6 1.6 0 0 0 6.2 21h11.6a1.6 1.6 0 0 0 1.4-2.4L14 9.5V3M7.2 15h9.6"
	iconAdvisory = "M6 16v-5a6 6 0 0 1 12 0v5l1.5 2h-15zM10 20.5a2 2 0 0 0 4 0"
	iconArticles = "M6 3h9l4 4v14H6zM9 12h7M9 16h7"
	iconWeekly   = "M4 5h16v15H4zM4 9.5h16M8 3v4M16 3v4M8 13.5h3M8 16.5h7"
	iconProjects = "M3 6.5A1.5 1.5 0 0 1 4.5 5H9l2 2.5h8.5A1.5 1.5 0 0 1 21 9v9.5a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18.5z"
	iconAccess   = "M5.5 8a3.5 3.5 0 1 0 7 0a3.5 3.5 0 1 0-7 0M2.5 20c.8-3.5 3.4-5.5 6.5-5.5s5.7 2 6.5 5.5" +
		"M16 4.5a3.5 3.5 0 0 1 0 7M18 14.8c1.9.8 3.1 2.6 3.5 5.2"
	iconSettings = "M4 7h10M18 7h2M4 17h2M10 17h10M14 4.5v5M6 14.5v5"
	iconGlossary = "M5 4.5A1.5 1.5 0 0 1 6.5 3H19v15H6.5A1.5 1.5 0 0 0 5 19.5zM5 19.5A1.5 1.5 0 0 0 6.5 21H19"
	iconAPI      = "M8 4C6 4 5.5 5 5.5 7v2.5C5.5 11 4.5 12 3 12c1.5 0 2.5 1 2.5 2.5V17c0 2 .5 3 2.5 3" +
		"M16 4c2 0 2.5 1 2.5 3v2.5c0 1.5 1 2.5 2.5 2.5-1.5 0-2.5 1-2.5 2.5V17c0 2-.5 3-2.5 3"
)

// navSections are the sidebar's links.  The projects the reader sees are listed between
// the second and the third, by the page itself, folded behind one control.
var navSections = []navSection{
	{"monitor", []navItem{
		{"/dashboard", "repositories", "all repositories", iconRepositories},
		{"/machines", "machines", "machines", iconMachines},
		{"/threats", "threats", "threats", iconThreats},
		{"/graph", "graph", "threat graph", iconGraph},
		{"/inventory", "packages", "packages", iconPackages},
	}},
	{"intelligence", []navItem{
		{"/ask", "ask", "ask", iconAsk},
		{"/research", "research", "research", iconResearch},
		{"/advisories", "advisories", "advisory watch", iconAdvisory},
		{"/articles", "articles", "article watch", iconArticles},
		{"/reports/weekly", "weekly report", "weekly report", iconWeekly},
	}},
	{"manage", []navItem{
		{"/access", "access", "access", iconAccess},
		{"/settings", "settings", "settings", iconSettings},
	}},
	{"help", []navItem{
		{"/api", "API", "API", iconAPI},
		{"/glossary", "glossary", "glossary", iconGlossary},
	}},
}

// navProjects is the projects page.  It has no line among the others: it closes the list of
// the projects the reader sees, for those who may change something there.
var navProjects = navItem{"/projects", "manage projects", "projects", iconProjects}

// A Term is a word the pages use that a reader may not know: its id is its anchor on the
// glossary page, Short the line shown when the pointer rests on it, Long what it means here.
type Term struct {
	ID, Name, Short, Long string
	// See names the terms read with it.
	See []string
}

// A GlossarySection groups the terms of one subject.
type GlossarySection struct {
	Title string
	Terms []Term
}

// glossary is every term, by subject.  The pages link a term with {{term "id" "text"}},
// which fails on an id not here.
var glossary = []GlossarySection{
	{Title: "Vulnerabilities and their identifiers", Terms: []Term{
		{ID: "vulnerability-id", Name: "Vulnerability identifier",
			Short: "The name a database gives a vulnerability: CVE-…, GHSA-…, RUSTSEC-…",
			Long: "Each database names the vulnerabilities it records, so one flaw often has several names: " +
				"a CVE, a GitHub advisory, an ecosystem's own (RUSTSEC for Rust, PYSEC for Python), a " +
				"distribution's.  Records naming each other as aliases are one vulnerability here, shown under " +
				"one name with the others beside it.",
			See: []string{"cve", "ghsa", "osv"}},
		{ID: "cve", Name: "CVE",
			Short: "Common Vulnerabilities and Exposures: the public, cross-vendor name of a vulnerability",
			Long: "The identifier MITRE's program assigns, CVE-year-number, which most vendors, scanners and " +
				"articles use.  NVD, the US vulnerability database, adds a severity score and the affected " +
				"products to each.",
			See: []string{"vulnerability-id", "cvss"}},
		{ID: "ghsa", Name: "GHSA",
			Short: "A GitHub Security Advisory: GitHub's record of a vulnerability in an open-source package",
			Long: "GitHub reviews advisories for the packages of the main ecosystems (npm, PyPI, Go, crates.io, " +
				"Maven…), says which versions are affected and which fix it, and names them GHSA-xxxx-xxxx-xxxx.  " +
				"Most carry a CVE alias.",
			See: []string{"osv", "advisory"}},
		{ID: "osv", Name: "OSV",
			Short: "Open Source Vulnerabilities: the database, and format, the checks and the advisory watch read",
			Long: "osv.dev gathers the advisories of GitHub, the ecosystems (RustSec, PyPA, Go…) and the Linux " +
				"distributions in one format that says, for each package, exactly which versions are affected.  " +
				"The scanner compares the installed versions against it.",
			See: []string{"advisory", "check"}},
		{ID: "advisory", Name: "Advisory",
			Short: "A database's record of a vulnerability: what is affected, at which versions, and the fix",
			Long: "What a vulnerability database publishes.  The advisory watch reads the OSV feeds of the " +
				"ecosystems the branches install as they are published, and tells a branch installing an " +
				"affected version without waiting for its next check.",
			See: []string{"osv", "advisory-watch"}},
		{ID: "severity", Name: "Severity",
			Short: "How bad the flaw is if exploited: critical, high, medium or low",
			Long: "Taken from the advisory: the level its database gives (GitHub's MODERATE is medium here), else " +
				"the level of its CVSS score (9 and above critical, 7 high, 4 medium, below low).  Unknown when " +
				"the advisory gives neither, as notices of an unmaintained crate often do.  Severity says " +
				"nothing of whether anyone exploits the flaw, nor of whether a branch is affected.",
			See: []string{"cvss", "kev", "epss", "impact"}},
		{ID: "cvss", Name: "CVSS",
			Short: "Common Vulnerability Scoring System: a 0–10 score of a flaw's severity",
			Long: "A standard score computed from how the flaw is reached (network or local, with or without " +
				"privileges, with or without a user's help) and what it gives an attacker.",
			See: []string{"severity"}},
		{ID: "fixed-version", Name: "Fixed version, upgrade to",
			Short: "The first version of a package the advisory says is no longer affected",
			Long: "An advisory gives, for each range of affected versions, the version that ends it; a package " +
				"maintained on several lines (16.1, 16.2…) has one per line.  The graph's \"upgrade to\" is, " +
				"for each threat, the least fixed version above the installed one, and the greatest of those: " +
				"the version that fixes them all.",
			See: []string{"advisory"}},
	}},
	{Title: "Exploitation", Terms: []Term{
		{ID: "kev", Name: "KEV",
			Short: "CISA's Known Exploited Vulnerabilities catalog: flaws attackers are known to use",
			Long: "The US Cybersecurity and Infrastructure Security Agency lists the vulnerabilities it has " +
				"evidence of being exploited in the wild.  A listed threat is marked exploited, is notified " +
				"even where it was dismissed, and comes first in a branch's packages to fix.  Its absence " +
				"proves nothing: the catalog is far from every exploited flaw.",
			See: []string{"epss", "severity"}},
		{ID: "epss", Name: "EPSS",
			Short: "Exploit Prediction Scoring System: FIRST's estimate of the chance a CVE is exploited in 30 days",
			Long: "A daily score, 0 to 100%, from a model trained on observed exploitation, published by FIRST " +
				"for every CVE.  Most scores are below 1%; a few percent is already high.  It estimates attempts " +
				"anywhere, not against these branches, and has no score for a vulnerability without a CVE.",
			See: []string{"kev", "cve"}},
	}},
	{Title: "What is installed", Terms: []Term{
		{ID: "branch", Name: "Branch, asset",
			Short: "What is monitored: a repository's branch, or an uploaded SBOM",
			Long: "Each branch is checked on its period: its dependency files are read and its packages " +
				"compared with the vulnerability databases.  An SBOM uploaded for software no repository holds " +
				"(an image, a vendor's product) is monitored the same way.  The graph calls either an asset.",
			See: []string{"check", "sbom"}},
		{ID: "check", Name: "Check",
			Short: "One scan of a branch: the packages it installs, and the vulnerabilities they have",
			Long: "A check reads the branch's lockfiles and manifests at its latest commit, lists every package " +
				"and version installed, and matches them against OSV.  What it finds is kept per check, so a " +
				"branch's history shows what came and went.",
			See: []string{"finding", "osv", "inventory"}},
		{ID: "finding", Name: "Finding",
			Short: "A vulnerability a check found in one installed package version",
			Long: "One package, one version, one vulnerability, with where it was found (the lockfile), the " +
				"severity and the fixed version.",
			See: []string{"check", "suppressed"}},
		{ID: "suppressed", Name: "Suppressed",
			Short: "A finding the repository's osv-scanner.toml, or a trusted VEX statement, says to ignore",
			Long: "A repository can list in its osv-scanner.toml the vulnerabilities its team reviewed and " +
				"decided to ignore, with a reason and a date it lapses; a trusted VEX statement of not affected " +
				"or fixed does the same.  The finding is kept, with why, and counted apart from the others.",
			See: []string{"finding", "vex", "triage"}},
		{ID: "ecosystem", Name: "Ecosystem",
			Short: "A package registry and its tooling: npm, PyPI, crates.io, Go, Maven, Debian…",
			Long: "Where a package comes from, which decides how its versions compare and which advisories " +
				"apply.  A Linux distribution's packages carry fixes backported under the upstream version, so " +
				"an upstream range alone does not settle them.",
			See: []string{"purl"}},
		{ID: "inventory", Name: "Inventory",
			Short: "Every package version a branch installs, as its last check read",
			Long:  "The packages page answers where a package is installed, at which versions, in which file.",
			See:   []string{"check"}},
		{ID: "sbom", Name: "SBOM",
			Short: "Software Bill of Materials: the list of components a piece of software contains",
			Long: "A document listing every package in an application or an image, with versions and " +
				"identifiers, in CycloneDX or SPDX.  Saarbar exports one per check, and monitors an uploaded one " +
				"as it does a branch.",
			See: []string{"cyclonedx", "spdx", "purl", "vex"}},
		{ID: "cyclonedx", Name: "CycloneDX",
			Short: "OWASP's SBOM format, which can also carry VEX statements",
			See:   []string{"sbom", "spdx"}},
		{ID: "spdx", Name: "SPDX",
			Short: "The Linux Foundation's SBOM format, an ISO standard",
			See:   []string{"sbom", "cyclonedx"}},
		{ID: "purl", Name: "purl",
			Short: "Package URL: one string naming a package anywhere, pkg:npm/lodash@4.17.21",
			Long: "pkg:type/namespace/name@version: the identifier SBOMs and VEX documents use to name a package " +
				"whatever its ecosystem.",
			See: []string{"sbom", "ecosystem"}},
	}},
	{Title: "VEX", Terms: []Term{
		{ID: "vex", Name: "VEX",
			Short: "Vulnerability Exploitability eXchange: a statement that a product is, or is not, affected",
			Long: "A supplier's statement about a vulnerability in its own product: not affected (the vulnerable " +
				"code is not used, not reachable…), affected, fixed, or under investigation.  A trusted " +
				"statement of not affected or fixed suppresses the finding, the reason kept.  Read from a " +
				"repository's own files or uploaded beside an SBOM, in OpenVEX, CycloneDX or CSAF.",
			See: []string{"vex-issuer", "openvex", "csaf", "contradiction"}},
		{ID: "vex-issuer", Name: "Issuer, trusted issuer",
			Short: "Who made a VEX statement; only trusted issuers' statements suppress",
			Long: "The author of an OpenVEX document, the publisher of a CSAF one, the supplier of a CycloneDX " +
				"one.  The configuration names whose word is taken (vex.issuers); a repository's own files are " +
				"trusted unless it says otherwise.  An untrusted statement is shown and suppresses nothing.",
			See: []string{"vex"}},
		{ID: "openvex", Name: "OpenVEX",
			Short: "A small JSON format for VEX statements",
			See:   []string{"vex", "csaf"}},
		{ID: "csaf", Name: "CSAF",
			Short: "Common Security Advisory Framework: OASIS's format for vendor advisories, VEX included",
			Long:  "What large vendors (Red Hat, Cisco, Siemens…) publish their advisories and VEX in.",
			See:   []string{"vex", "openvex"}},
		{ID: "contradiction", Name: "Contradiction",
			Short: "Evidence that disagrees: two fixed versions, or a VEX statement against an advisory",
			Long: "When records disagree, both are kept and shown, nothing is settled silently: a finding two " +
				"trusted VEX statements disagree on stays active.",
			See: []string{"vex", "quality"}},
	}},
	{Title: "Threat intelligence", Terms: []Term{
		{ID: "threat", Name: "Threat",
			Short: "One vulnerability, with everything that told of it and every branch it concerns",
			Long: "The checks, the advisory watch and the articles a model read are gathered per " +
				"vulnerability: evidence sharing an identifier is one threat.  An article that gives no " +
				"identifier is a threat of its own.",
			See: []string{"confirmed", "impact", "maturity", "quality"}},
		{ID: "confirmed", Name: "Confirmed, unconfirmed",
			Short: "Confirmed once a vulnerability database records it; unconfirmed while only articles report it",
			Long: "An article can tell of a flaw days before a database records it.  The match is notified " +
				"marked unconfirmed, and becomes confirmed when a database's record arrives.",
			See: []string{"article-watch", "advisory"}},
		{ID: "advisory-watch", Name: "Advisory watch",
			Short: "Reads the databases' feeds as they publish, between checks",
			See:   []string{"advisory", "kev", "epss"}},
		{ID: "article-watch", Name: "Article watch",
			Short: "Reads security news feeds; a model says which packages an article reports affected",
			Long: "Articles naming a package some branch installs are read by a language model, which says " +
				"which packages and versions the article reports affected.  What a model read is proposed, " +
				"not verified.",
			See: []string{"confirmed", "source", "lineage", "historical-intelligence"}},
		{ID: "historical-intelligence", Name: "Historical intelligence",
			Short: "A package matched against the articles already read, when a check finds it installed",
			Long: "An article is read once, and what it reports is kept.  Each check matches the packages it " +
				"finds against every article already read, with no model asked: a package installed, or " +
				"changed to an affected version, after its article was read is reported then.  A match whose " +
				"package the branch no longer installs is kept as history.",
			See: []string{"article-watch", "confirmed"}},
		{ID: "source", Name: "Source",
			Short: "A feed articles come from, judged by its record",
			Long: "Each source is scored by how often a database later confirmed what it reported, how often " +
				"its reports were dismissed, and how specific and sourced its articles are.",
			See: []string{"quality", "article-watch"}},
		{ID: "lineage", Name: "Lineage, same story",
			Short: "Articles derived from one original disclosure, counted once",
			Long: "A story reposted, translated or rewritten by an outlet is one lineage: they are found by " +
				"their links, their near-identical text, or their meaning.  Ten articles of one lineage are " +
				"not ten confirmations.",
			See: []string{"source", "quality"}},
		{ID: "quality", Name: "Quality",
			Short: "How far the evidence can be relied on, 0–100: POOR, LIMITED, GOOD, STRONG",
			Long: "A deterministic score, no model involved.  For a threat: how much of it is stated " +
				"(identifiers, versions, fix), how many independent lineages, how good the best source (a " +
				"database scores highest), whether it contradicts itself, how precisely it matches the " +
				"installed versions.  Bands: 0–39 POOR, 40–59 LIMITED, 60–79 GOOD, 80–100 STRONG.  " +
				"Provisional: from a source with too short a record to judge, and capped.  Not a probability.",
			See: []string{"source", "lineage", "maturity"}},
		{ID: "impact", Name: "Impact",
			Short: "Whether a branch is affected: AFFECTED, POTENTIALLY_AFFECTED, NOT_AFFECTED, UNKNOWN",
			Long: "AFFECTED: a database's record matches an installed version.  POTENTIALLY_AFFECTED: the " +
				"version could not be compared, only articles tell of it, or a distribution may have " +
				"backported the fix.  NOT_AFFECTED: dismissed, stated by a trusted VEX, or no longer installed.",
			See: []string{"maturity", "vex", "triage"}},
		{ID: "maturity", Name: "Maturity",
			Short: "How strongly the evidence ties a threat to a branch: OK, LOW, MEDIUM, HIGH",
			Long: "HIGH: a version-level match, unrefuted, on evidence of good quality (or confirmed by an " +
				"analyst).  MEDIUM: a version-level match on weaker evidence, from articles only, or a " +
				"distribution's backport uncertain.  LOW: the package is installed, its version not confirmed " +
				"affected.  OK: not affected.  Maturity is not exploitation: a HIGH says the branch is " +
				"affected, not that anyone attacked it.",
			See: []string{"impact", "quality", "kev"}},
		{ID: "alert", Name: "Alert",
			Short: "A threat told at once on a branch: OPEN until acknowledged, RESOLVED when dealt with",
			Long: "A threat told at once (HIGH, or precautionary) opens an alert on its branch.  Someone " +
				"acknowledges it once they are on it, and it is resolved by hand, or by itself when the " +
				"threat no longer affects the branch.  A HIGH alert left unacknowledged past the configured " +
				"time (24h) is told again, once.  Every change is kept, with who made it and why.",
			See: []string{"maturity", "triage"}},
		{ID: "triage", Name: "Triage, dismiss",
			Short: "An analyst's decision that a threat does, or does not, apply to a branch",
			Long: "A dismissal, with its reason and optionally an end date, stops the threat being notified on " +
				"that branch, unless CISA lists it as exploited; the check still counts it.  A confirmation " +
				"raises its maturity.  Every decision is kept.",
			See: []string{"maturity", "kev"}},
		{ID: "research", Name: "Research campaign",
			Short: "A bounded search of NVD and news for the packages of chosen branches",
			Long: "A campaign searches for each installed package, within a budget, and has what it finds " +
				"read by the article watch's model.  What it finds stays unconfirmed until a database records it.",
			See: []string{"article-watch", "confirmed"}},
		{ID: "search-by-meaning", Name: "Search by meaning",
			Short: "Finding articles and threats by what they say rather than their words",
			Long: "Articles and threats are turned into vectors by an embedding model; a question finds those " +
				"whose meaning is closest, whatever words they use.",
			See: []string{"threat"}},
	}},
	{Title: "The threat graph", Terms: []Term{
		{ID: "the-threat-graph", Name: "Threat graph",
			Short: "Threats, packages, branches and evidence as nodes and relationships",
			Long: "Rebuilt from the records every ten minutes.  Every relationship says where it came from " +
				"and how far it can be relied on.",
			See: []string{"relationship-status", "impact-finding"}},
		{ID: "relationship-status", Name: "Verified, proposed, disputed",
			Short: "Solid: a database, scanner or analyst said so.  Dashed: a model or a similarity suggested it.  Red: disputed",
			See:   []string{"the-threat-graph", "contradiction"}},
		{ID: "impact-finding", Name: "Impact finding",
			Short: "A threat's impact and maturity on one branch, as a node of the graph",
			See:   []string{"impact", "maturity"}},
	}},
}

// glossaryTerms indexes the terms by id.
var glossaryTerms = func() map[string]Term {
	terms := map[string]Term{}
	for _, s := range glossary {
		for _, t := range s.Terms {
			if _, dup := terms[t.ID]; dup {
				panic("glossary: two terms are " + t.ID)
			}
			terms[t.ID] = t
		}
	}
	return terms
}()

// termLink links a word to its glossary entry, its short meaning shown on hover.
func termLink(id, text string) (template.HTML, error) {
	t, ok := glossaryTerms[id]
	if !ok {
		return "", fmt.Errorf("no glossary term %q", id)
	}
	return template.HTML(fmt.Sprintf(`<a class="term" href="/glossary#%s" title="%s">%s</a>`,
		template.HTMLEscapeString(id), template.HTMLEscapeString(t.Short), template.HTMLEscapeString(text))), nil
}

type glossaryView struct {
	Sections []GlossarySection
	Terms    map[string]Term
	pageHead
}

// handleGlossaryDashboard is the glossary: every term the pages use, by subject.
func (s *Server) handleGlossaryDashboard(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "glossary.html", glossaryView{Sections: glossary, Terms: glossaryTerms,
		pageHead: s.pageHead()})
}
