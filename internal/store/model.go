package store

// Check statuses.
const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
)

// Check triggers.
const (
	TriggerSchedule = "schedule"
	TriggerManual   = "manual"
	TriggerRequest  = "request"
)

// Severity levels, most severe first.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityUnknown  = "unknown"
)

// Severities lists the levels in the order dashboards present them.
var Severities = []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityUnknown}

// What a vulnerability an article reports is in: a package a registry publishes, which the
// inventories can hold; a product installed otherwise, an operating system, an appliance or
// firmware; or a hosted service.  Empty where the article does not make it clear.
const (
	AffectsPackage = "package"
	AffectsProduct = "product"
	AffectsService = "service"
)

// AffectsKinds lists what a vulnerability may be in, empty for unclear.
var AffectsKinds = []string{AffectsPackage, AffectsProduct, AffectsService, ""}

// Counts holds the number of findings per severity, and how many the checkout's scanner
// configuration suppressed.  A suppressed finding is counted only as ignored: the
// severities are what the branch is answerable for.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
	Ignored  int `json:"ignored"`
}

// Add counts one finding of the given severity.
func (c *Counts) Add(severity string) {
	switch severity {
	case SeverityCritical:
		c.Critical++
	case SeverityHigh:
		c.High++
	case SeverityMedium:
		c.Medium++
	case SeverityLow:
		c.Low++
	default:
		c.Unknown++
	}
}

// Total is the number of findings across all severities.
func (c Counts) Total() int { return c.Critical + c.High + c.Medium + c.Low + c.Unknown }

// Branch is a branch of a repository, as stored.
type Branch struct {
	ID           int64  `json:"-"`
	RepositoryID int64  `json:"-"`
	Repository   string `json:"repository"`
	RepoURL      string `json:"repo_url"`
	Name         string `json:"branch"`
	PeriodS      int64  `json:"period_s"` // 0 selects the global default
	Disabled     bool   `json:"disabled"`
	// Source is where the branch came from: the dashboard, an SBOM, or a request that named
	// it.  The scheduler checks the first two on a period and leaves the last alone.
	Source string `json:"source"`
	// ProjectID is the project the branch's repository belongs to, and Project its slug.
	ProjectID int64  `json:"-"`
	Project   string `json:"project"`
}

// Target is a notification target of a branch.
type Target struct {
	ID      int64  `json:"id"`
	Medium  string `json:"medium"`
	Address string `json:"address"`
}

// The notification means implemented.  A Google Chat target's address is the URL of an
// incoming webhook of the space.
const (
	MediumEmail      = "email"
	MediumGoogleChat = "google_chat"
	// MediumWebhook posts each message as a JSON event to an HTTPS address, on a host the
	// configuration allows.
	MediumWebhook = "webhook"
	// The chat services beside Google Chat: a Slack incoming webhook, a Teams workflow's
	// webhook, a Discord webhook, each by its URL; a Telegram chat by its id, the bot's
	// token being the configuration's.
	MediumSlack    = "slack"
	MediumTeams    = "teams"
	MediumDiscord  = "discord"
	MediumTelegram = "telegram"
)

// Check is one run of the scanner on one branch.
type Check struct {
	ID             int64    `json:"id"`
	BranchID       int64    `json:"-"`
	Repository     string   `json:"repository"`
	Branch         string   `json:"branch"`
	Status         string   `json:"status"`
	Trigger        string   `json:"trigger"`
	QueuedAt       string   `json:"queued_at"`
	StartedAt      *string  `json:"started_at,omitempty"`
	FinishedAt     *string  `json:"finished_at,omitempty"`
	Revision       *string  `json:"revision,omitempty"`
	CommitTags     []string `json:"commit_tags,omitempty"`
	ScannerVersion *string  `json:"scanner_version,omitempty"`
	Error          *string  `json:"error,omitempty"`
	// PullRequestURL is what asked for the check, when a request named it: the merge
	// request whose branch this is.  It is shown as a link, so only an http address is
	// accepted.
	PullRequestURL string `json:"pull_request_url,omitempty"`
	Counts         Counts `json:"counts"`
}

// Finding is one vulnerability affecting one installed package in one check.
type Finding struct {
	OSVID        string   `json:"osv_id"`
	Aliases      []string `json:"aliases,omitempty"`
	Ecosystem    string   `json:"ecosystem"`
	Package      string   `json:"package"`
	Version      string   `json:"version"`
	FixedVersion string   `json:"fixed_version,omitempty"`
	Severity     string   `json:"severity"`
	CVSSScore    float64  `json:"cvss_score,omitempty"`
	CVSSVector   string   `json:"cvss_vector,omitempty"`
	Summary      string   `json:"summary,omitempty"`
	SourcePath   string   `json:"source_path,omitempty"`

	// Ignored is set when the checkout's scanner configuration suppresses this finding
	// and the suppression still holds.
	Ignored bool `json:"ignored,omitempty"`
	// IgnoreReason and IgnoreUntil are what that configuration gives.  They stay on a
	// finding whose suppression has lapsed, which is how a lapsed one is told from a
	// finding that was never suppressed.
	IgnoreReason string `json:"ignore_reason,omitempty"`
	IgnoreUntil  string `json:"ignore_until,omitempty"`

	// VEXStatus is what the checkout's own VEX documents state of the vulnerability in
	// this package: not_affected, affected, fixed or under_investigation; empty when they
	// say nothing.  VEXNote explains it, and VEXFile is the document.  A not_affected or
	// fixed statement suppresses the finding unless the scanner configuration already does.
	VEXStatus string `json:"vex_status,omitempty"`
	VEXNote   string `json:"vex_note,omitempty"`
	VEXFile   string `json:"vex_file,omitempty"`
	// VEXIssuer is who made the statement; VEXUnauthoritative says the configuration does
	// not take that issuer's word, so the statement suppresses nothing; and
	// VEXContradiction is another authoritative statement saying otherwise, which leaves
	// the finding active.
	VEXIssuer          string `json:"vex_issuer,omitempty"`
	VEXUnauthoritative bool   `json:"vex_unauthoritative,omitempty"`
	VEXContradiction   string `json:"vex_contradiction,omitempty"`

	// New is set when the previous succeeded check of the same branch did not report
	// this vulnerability, or reported it suppressed.  It is nil on the first check of a
	// branch, which has nothing to compare against, and on findings recorded before the
	// comparison was stored.
	New *bool `json:"new,omitempty"`
	// Lapsed is set when the previous check reported this vulnerability suppressed and
	// this one does not.  Nil under the same conditions as New.
	Lapsed *bool `json:"lapsed,omitempty"`

	// Exploitation is what is known of the vulnerability being exploited, when any of its
	// ids is a CVE that CISA lists or FIRST scores.
	Exploitation *Exploitation `json:"exploitation,omitempty"`
}

// VEXConflict reports whether the checkout's VEX says the package is affected, or under
// investigation, while its scanner configuration suppresses the finding: the two disagree,
// which is shown rather than settled.
func (f Finding) VEXConflict() bool {
	return f.Ignored && (f.VEXStatus == "affected" || f.VEXStatus == "under_investigation")
}

// Exploited reports whether CISA lists the vulnerability as exploited in the wild.
func (f Finding) Exploited() bool { return f.Exploitation.Known() }

// IsNew and IsLapsed answer no where the comparison has none.  A template tests a pointer
// for nil rather than for what it points at, so the flags are read through these.
func (f Finding) IsNew() bool    { return f.New != nil && *f.New }
func (f Finding) IsLapsed() bool { return f.Lapsed != nil && *f.Lapsed }

// PackageKey is the affected package, which scopes the comparison of two checks: the same
// advisory affecting another package is another finding.
type PackageKey struct {
	Ecosystem string
	Package   string
}

// PackageKey returns the package the finding affects.
func (f Finding) PackageKey() PackageKey {
	return PackageKey{Ecosystem: f.Ecosystem, Package: f.Package}
}

// Names returns every id the vulnerability is known by.  Two findings of the same package
// are the same vulnerability when their names intersect: a flaw registered in a further
// database gains an id, and matching on one name alone would report it as new.  The
// installed version is not part of the comparison, so upgrading a dependency to another
// affected version is not reported as new either.
func (f Finding) Names() []string {
	return append([]string{f.OSVID}, f.Aliases...)
}

// Package is one package a check found installed, whether or not it is vulnerable.  The
// packages of a check are its inventory, which says where a package is used without
// waiting for an advisory to name it.
type Package struct {
	Ecosystem  string `json:"ecosystem"`
	Name       string `json:"package"`
	Version    string `json:"version"`
	SourcePath string `json:"source_path,omitempty"`
	// Groups are the dependency groups the lockfile places the package in, such as dev.
	// Empty is the default group, which is what the project ships.
	Groups []string `json:"dependency_groups,omitempty"`
	// Licenses are the package's licences, as SPDX expressions, where the check read them.
	Licenses []string `json:"licenses,omitempty"`
}

// Usage is a package in the current inventory of a branch: that of its most recent
// succeeded check.
type Usage struct {
	BranchID   int64  `json:"-"`
	Repository string `json:"repository"`
	Branch     string `json:"branch"`
	Source     string `json:"source"`
	Disabled   bool   `json:"disabled,omitempty"`
	CheckID    int64  `json:"check_id"`
	Revision   string `json:"revision,omitempty"`
	CheckedAt  string `json:"checked_at"`
	Package
	// Undetermined is set when a range of versions was asked for and the version could
	// not be compared with it.  Such a package is reported rather than left out.
	Undetermined bool `json:"undetermined,omitempty"`
}

// AdvisoryMatch is an advisory found to affect a package in the current inventory of a
// branch, by the advisory watch rather than by a check: the advisory was published or
// changed after the branch's last check.  The embedded finding is what a check would
// report for it.
type AdvisoryMatch struct {
	ID         int64  `json:"id"`
	BranchID   int64  `json:"-"`
	Repository string `json:"repository"`
	Branch     string `json:"branch"`
	// CheckID is the check whose inventory held the package.  Zero once retention has
	// taken it.
	CheckID int64 `json:"check_id,omitempty"`
	Finding
	// Modified is when the advisory was last modified, as the feed reports it.
	Modified string `json:"modified,omitempty"`
	// Undetermined is set when the installed version could not be compared with the
	// advisory's ranges: the package is reported rather than declared unaffected.
	Undetermined bool   `json:"undetermined,omitempty"`
	MatchedAt    string `json:"matched_at"`
}

// Feed is how far an advisory feed has been read, and how its last reading went.
type Feed struct {
	Name     string `json:"name"`
	Position string `json:"position,omitempty"`
	PolledAt string `json:"polled_at,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Article states.
const (
	// ArticleBaseline is an article older than the first reading of its source reaches.
	ArticleBaseline = "baseline"
	// ArticleUnrelated is an article that names no installed package, which no model reads.
	ArticleUnrelated = "unrelated"
	ArticlePending   = "pending"
	ArticleExtracted = "extracted"
	// ArticleFailed is an article the model could not read in as many attempts as allowed.
	ArticleFailed = "failed"
	// ArticlePruned is an article a cleanup took away, of which only its source and guid
	// are kept, so that it is not recorded again.
	ArticlePruned = "pruned"
)

// Article is a security article of a source, and what a model extracted from it.
type Article struct {
	ID        int64  `json:"id"`
	Source    string `json:"source"`
	GUID      string `json:"guid"`
	URL       string `json:"url,omitempty"`
	Title     string `json:"title,omitempty"`
	Published string `json:"published,omitempty"`
	SeenAt    string `json:"seen_at"`
	State     string `json:"state"`
	Attempts  int    `json:"attempts,omitempty"`
	Error     string `json:"error,omitempty"`
	// Extractor names the model that read the article, as kind:model, and Prompt the
	// version of the instructions it was given.
	Extractor string `json:"extractor,omitempty"`
	Prompt    string `json:"prompt,omitempty"`
	// ModelUsage is what reading it cost, and which model answered.
	ModelUsage
	// Family is the source family the article belongs to, named by its earliest article,
	// and FamilySignals what joined it to the others; zero until the articles are grouped.
	Family        int64          `json:"family,omitempty"`
	FamilySignals []FamilySignal `json:"family_signals,omitempty"`
	// Fingerprint, the SimHash of its text in hexadecimal, Sketch, the least hashes of its
	// runs of words, and Links, the canonical addresses it links to, tell it derived from
	// another.
	Fingerprint string   `json:"-"`
	Sketch      []uint32 `json:"-"`
	Links       []string `json:"-"`
	// ReadSeq numbers the readings in the order the model made them, the article feed's
	// cursor; zero for an article not read.
	ReadSeq int64 `json:"-"`
	Extraction
	// Exploitation is what is known of the vulnerability the article reports being
	// exploited, when an id it gives is a CVE that CISA lists or FIRST scores.
	Exploitation *Exploitation `json:"exploitation,omitempty"`
}

// Extraction is what a model read in an article.
type Extraction struct {
	// Vulnerability says whether the article reports a security vulnerability or a
	// malicious release, in whatever software, hardware or service.
	Vulnerability bool   `json:"vulnerability"`
	Summary       string `json:"summary,omitempty"`
	Severity      string `json:"severity,omitempty"`
	// IDs are the identifiers the article gives the vulnerability, CVE or GHSA.
	IDs []string `json:"ids,omitempty"`
	// Affects says what the flaw is in, one of AffectsKinds; empty where the article was
	// read before it was asked.  Vendor and Products name what is affected when it is not
	// a package, and Exploited is set when the article says it is exploited.
	Affects   string   `json:"affects,omitempty"`
	Vendor    string   `json:"vendor,omitempty"`
	Products  []string `json:"products,omitempty"`
	Exploited bool     `json:"exploited,omitempty"`
	// Packages are the packages a registry publishes that it is in: the only part of the
	// library matched against the inventories.
	Packages []ArticlePackage `json:"packages,omitempty"`
	// Usage is what the reading cost, which the extractor gives beside what the model
	// answered, a failed reading included.
	Usage ModelUsage `json:"-"`
}

// ModelUsage is what having a model read something cost: the tokens it read and wrote, and the
// model the server says it ran, with its revision where it gives one.
type ModelUsage struct {
	Model        string `json:"model,omitempty"`
	InputTokens  int    `json:"input_tokens,omitempty"`
	OutputTokens int    `json:"output_tokens,omitempty"`
	// By names the model that answered, as kind:model, where a task fell back on another
	// than its own; empty where its own was asked alone.
	By string `json:"-"`
}

// Tokens is every token the reading took, read and written.
func (u ModelUsage) Tokens() int { return u.InputTokens + u.OutputTokens }

// ArticlePackage is a package an article reports affected, with the versions it says are.
// An empty field is one the article does not give.
type ArticlePackage struct {
	Ecosystem    string   `json:"ecosystem"`
	Name         string   `json:"name"`
	Introduced   string   `json:"introduced"`
	Fixed        string   `json:"fixed"`
	LastAffected string   `json:"last_affected"`
	Versions     []string `json:"versions"`
}

// ArticleMatch is a package an article reports affected, installed in the current
// inventory of a branch.  It is unconfirmed: a model read it in prose, before any database
// recorded it.
type ArticleMatch struct {
	ID           int64  `json:"id"`
	ArticleID    int64  `json:"article_id"`
	BranchID     int64  `json:"-"`
	Repository   string `json:"repository"`
	Branch       string `json:"branch"`
	CheckID      int64  `json:"check_id,omitempty"`
	Ecosystem    string `json:"ecosystem"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	SourcePath   string `json:"source_path,omitempty"`
	FixedVersion string `json:"fixed_version,omitempty"`
	// Undetermined is set when the article gives no version, no ecosystem, or versions
	// the installed one cannot be compared with.
	Undetermined bool `json:"undetermined,omitempty"`
	// MatchedAt is when the exposure was first found, which may be long after the article
	// was published: the package installed later.
	MatchedAt string `json:"matched_at"`
	// Origin is how the match was made: OriginArticle, OriginInventory or OriginReconcile.
	Origin string `json:"origin"`
	// Current is set while the branch's last succeeded check still installs the package;
	// otherwise the match is kept as history, the package removed or changed since.
	Current bool `json:"current"`
	// Article is the article the match was read in.
	Article *Article `json:"article,omitempty"`
}

// How an article match was made.
const (
	// OriginArticle is an article read, matched against the inventories.
	OriginArticle = "article"
	// OriginInventory is a new inventory, matched against the articles already read.
	OriginInventory = "inventory"
	// OriginReconcile is a reconciliation, which found what the other two missed.
	OriginReconcile = "reconcile"
)

// Historical reports whether the match was found in the articles already read, rather than
// when its article was.
func (m ArticleMatch) Historical() bool { return m.Origin != "" && m.Origin != OriginArticle }

// Exploitation is what is known of a vulnerability being exploited, as two sources state
// it for a CVE: CISA's catalog of the vulnerabilities known to be exploited in the wild,
// and FIRST's Exploit Prediction Scoring System.  It is apart from the severity, which
// says how bad an exploitation would be, not whether one happens; it orders what a
// notification lists, and changes nothing else.
type Exploitation struct {
	// CVE is the id of the vulnerability the sources state it for.
	CVE  string `json:"cve"`
	KEV  *KEV   `json:"kev,omitempty"`
	EPSS *EPSS  `json:"epss,omitempty"`
}

// Known reports whether CISA lists the vulnerability.  A nil exploitation is not.
func (e *Exploitation) Known() bool { return e != nil && e.KEV != nil }

// KEV is a vulnerability's entry in CISA's catalog of known exploited vulnerabilities.
type KEV struct {
	Vendor  string `json:"vendor,omitempty"`
	Product string `json:"product,omitempty"`
	Name    string `json:"name,omitempty"`
	// DateAdded is the day CISA listed it, and DueDate the day by which US federal
	// agencies must have remediated it.
	DateAdded string `json:"date_added"`
	DueDate   string `json:"due_date,omitempty"`
	// Ransomware is set when CISA knows it to be used in ransomware campaigns.
	Ransomware bool `json:"ransomware,omitempty"`
}

// EPSS is FIRST's estimate of a CVE being exploited in the next 30 days.
type EPSS struct {
	// Score is the probability, from 0 to 1.
	Score float64 `json:"score"`
	// Percentile is the share of scored CVEs whose score is lower, from 0 to 1.
	Percentile float64 `json:"percentile"`
}
