// Package mcp serves the findings of a saarbar server to an MCP client over stdin and
// stdout.  It is a client of the server's JSON API, so it runs where the client runs.
package mcp

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/canarytech-io/saarbar/internal/httpapi"
	"github.com/canarytech-io/saarbar/internal/logging"
	"github.com/canarytech-io/saarbar/internal/rag"
)

const usage = `Usage: saarbar mcp

Serves the findings of a saarbar server to an MCP client, such as Claude Code, over
stdin and stdout.

Environment:
  SAARBAR_URL    the saarbar server to ask.  Required.
  SAARBAR_TOKEN  a personal token, or the server's main token: the findings are
                 not readable with the token that only asks for checks.  Unset for a server that asks
                 for none, on this machine.

Exit status:
  0  the client closed the connection
  1  a variable is missing, or the connection failed
`

const instructions = `Reads what a saarbar server reports on the branches of a repository.
A repository is given by its saarbar name or by its clone address, as
"git remote get-url origin" prints it.`

type findingsInput struct {
	Repository string `json:"repository" jsonschema:"the repository: its saarbar name or its clone address"`
	Branch     string `json:"branch" jsonschema:"the branch"`
}

type checkInput struct {
	Repository     string `json:"repository" jsonschema:"the repository: its saarbar name or its clone address"`
	Branch         string `json:"branch" jsonschema:"the branch; saarbar records it when it does not already have it"`
	Commit         string `json:"commit" jsonschema:"the full object name of the commit to check, pushed to the repository"`
	PullRequestURL string `json:"pull_request_url,omitempty" jsonschema:"the address of the pull request the branch belongs to, shown against the check"`
}

type packagesInput struct {
	Package    string `json:"package" jsonschema:"the package name, compared without case"`
	Contains   bool   `json:"contains,omitempty" jsonschema:"match any package whose name contains the given one"`
	Ecosystem  string `json:"ecosystem,omitempty" jsonschema:"the ecosystem as OSV names it, such as npm, Go, PyPI, Maven or crates.io"`
	Introduced string `json:"introduced,omitempty" jsonschema:"keep only the versions at or above this one, as an advisory's introduced event"`
	Fixed      string `json:"fixed,omitempty" jsonschema:"keep only the versions below this one, as an advisory's fixed event"`
}

type threatsInput struct {
	Repository string `json:"repository,omitempty" jsonschema:"restrict to one repository: its saarbar name or its clone address"`
	Branch     string `json:"branch,omitempty" jsonschema:"with a repository, restrict to one of its branches"`
	Past       bool   `json:"past,omitempty" jsonschema:"also return the threats no branch is affected by any more"`
}

type threatInput struct {
	Name string `json:"name" jsonschema:"an id of the threat, such as a CVE, GHSA or OSV id, without regard to case; ask knows nicknames such as Log4Shell"`
}

type askInput struct {
	Question string `json:"question" jsonschema:"the question, at most 2000 bytes"`
	Threat   string `json:"threat,omitempty" jsonschema:"a name of the threat the question is about, to answer from its evidence first"`
}

type alertsInput struct {
	Repository string `json:"repository,omitempty" jsonschema:"restrict to one repository: its saarbar name or its clone address"`
	Branch     string `json:"branch,omitempty" jsonschema:"with a repository, restrict to one of its branches"`
	State      string `json:"state,omitempty" jsonschema:"keep the alerts in these states, comma-separated: open, acknowledged, resolved"`
}

type advisoriesInput struct {
	Repository string `json:"repository,omitempty" jsonschema:"restrict to one repository: its saarbar name or its clone address"`
	Branch     string `json:"branch,omitempty" jsonschema:"with a repository, restrict to one of its branches"`
	Since      string `json:"since,omitempty" jsonschema:"keep the matches made at or after this ISO-8601 UTC time, such as 2026-10-23T00:00:00Z"`
}

// Run serves the tools until the client closes the connection.
func Run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("saarbar mcp", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("mcp: unexpected argument %s", fs.Arg(0))
	}
	c := &Client{
		URL:   os.Getenv("SAARBAR_URL"),
		Token: os.Getenv("SAARBAR_TOKEN"),
		HTTP:  &http.Client{Timeout: 10 * time.Minute},
	}
	if c.URL == "" {
		return errors.New("mcp: SAARBAR_URL is not set")
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	return NewServer(c).Run(ctx, &sdk.StdioTransport{})
}

// NewServer returns the MCP server whose tools call c.
func NewServer(c *Client) *sdk.Server {
	s := sdk.NewServer(&sdk.Implementation{Name: "saarbar", Version: logging.Version},
		&sdk.ServerOptions{Instructions: instructions})
	addBranchTools(s, c)
	addThreatTools(s, c)
	return s
}

// reads annotates a tool that only reads what the configured server holds: calling it
// again changes nothing, and it reaches no one else.  Every hint is set, false ones too,
// since a client takes a hint left out at the protocol's default, which for
// destructiveHint and openWorldHint is true.
func reads() *sdk.ToolAnnotations {
	return &sdk.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: new(false),
		IdempotentHint: true, OpenWorldHint: new(false)}
}

// acts annotates a tool that has the server do something: check queues a check, which
// clones from the forge and asks OSV, and ask keeps the question in a conversation and
// may call a model elsewhere.  Each call does it again, and nothing is deleted.
func acts() *sdk.ToolAnnotations {
	return &sdk.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: new(false),
		IdempotentHint: false, OpenWorldHint: new(true)}
}

// addBranchTools adds the tools that answer of a branch and its packages.
func addBranchTools(s *sdk.Server, c *Client) {
	sdk.AddTool(s, &sdk.Tool{
		Name: "findings",
		Description: "Returns the latest check of a branch: its status, the revision it " +
			"checked, its counts per severity, the findings not suppressed by the " +
			"checkout's scanner configuration, and, apart, the suppressed ones with " +
			"the reason and the date the configuration gives.  A check whose status " +
			"is not \"succeeded\" reports no findings.  kernels_not_scanned names the " +
			"kernels of a Debian or an Ubuntu machine the check left out: no finding " +
			"on them does not mean they have no vulnerability.  Only the flaws of the " +
			"kernel known to be exploited, exploited_kernel_flaws_checked of them, were " +
			"looked up.  kernel_flaws counts all the " +
			"flaws of each of those kernels, none of which is in the findings: fixable " +
			"those a later version fixes, unfixed those nothing fixes yet.  kernel_modules " +
			"says which module of the kernel a finding is in, and how it stood when " +
			"the machine last reported: loaded, builtin, loadable (not loaded, but the " +
			"kernel may load it on demand), blocked or not_installed.",
		Annotations: reads(),
	}, func(ctx context.Context, _ *sdk.CallToolRequest, in findingsInput) (*sdk.CallToolResult, Result, error) {
		r, err := c.Findings(ctx, in.Repository, in.Branch)
		return nil, r, err
	})

	sdk.AddTool(s, &sdk.Tool{
		Name: "check",
		Description: "Has the saarbar server check a branch at a commit with its own " +
			"scanner and suppressions, waits for the check to finish, and returns it " +
			"as the findings tool does.  The commit has to be pushed: the server " +
			"checks out the repository itself.",
		Annotations: acts(),
	}, func(ctx context.Context, _ *sdk.CallToolRequest, in checkInput) (*sdk.CallToolResult, Result, error) {
		r, err := c.Check(ctx, in.Repository, in.Branch, in.Commit, in.PullRequestURL)
		return nil, r, err
	})

	sdk.AddTool(s, &sdk.Tool{
		Name: "packages",
		Description: "Says where a package is installed across every branch the saarbar " +
			"server holds, vulnerable or not, from the most recent succeeded check of " +
			"each: the repository, the branch, the version, the lockfile and the " +
			"dependency groups.  Given the introduced and fixed versions of an " +
			"advisory, it keeps the versions in that range; a version it cannot compare " +
			"is kept and marked undetermined.  Branches it cannot answer for are listed " +
			"as uninventoried.",
		Annotations: reads(),
	}, func(ctx context.Context, _ *sdk.CallToolRequest, in packagesInput) (*sdk.CallToolResult, Inventory, error) {
		r, err := c.Packages(ctx, in.Package, in.Ecosystem, in.Contains, in.Introduced, in.Fixed)
		return nil, r, err
	})
}

// addThreatTools adds the tools that answer of the threats and what is known of them.
func addThreatTools(s *sdk.Server, c *Client) {
	sdk.AddTool(s, &sdk.Tool{
		Name: "threats",
		Description: "Returns one threat per vulnerability that affects a branch the saarbar " +
			"server checks on a period, gathering every kind of evidence: the checks that report " +
			"it, the advisories the advisory watch matched, and the articles a model read.  " +
			"Evidence sharing an id (CVE, GHSA, OSV) is one threat.  Each says whether a " +
			"vulnerability database records it (confirmed) or only articles report it " +
			"(unconfirmed), its severity, what CISA and EPSS say of its exploitation, the " +
			"branches and packages it concerns, and the advisories and articles that tell of " +
			"it.  Known exploited threats come first, then the most severe.",
		Annotations: reads(),
	}, func(ctx context.Context, _ *sdk.CallToolRequest, in threatsInput) (*sdk.CallToolResult, Threats, error) {
		r, err := c.Threats(ctx, in.Repository, in.Branch, in.Past)
		return nil, r, err
	})

	sdk.AddTool(s, &sdk.Tool{
		Name: "threat",
		Description: "Returns everything the saarbar server holds on one threat, named by any of " +
			"its ids, whether it still affects a branch or not: each branch's " +
			"impact and maturity with the rule that gave them, the quality of the evidence, the " +
			"articles that report it, the analysts' decisions and notes, the history of its " +
			"maturity, its alerts, what each notification target was told of it, and what " +
			"connected platforms such as Dependency-Track report.",
		Annotations: reads(),
	}, func(ctx context.Context, _ *sdk.CallToolRequest, in threatInput) (*sdk.CallToolResult, httpapi.ThreatDetail, error) {
		r, err := c.Threat(ctx, in.Name)
		return nil, r, err
	})

	sdk.AddTool(s, &sdk.Tool{
		Name: "ask",
		Description: "Has the saarbar server answer a question about the vulnerabilities of the " +
			"branches it checks, from its own evidence only: it gathers the records and " +
			"articles that bear on the question, numbered E1, E2…, and its model answers citing " +
			"them.  Sentences citing nothing are listed as ungrounded, and what the evidence " +
			"does not say as missing.  Without a model on the server, the answer is empty and " +
			"the evidence is all it returns.",
		Annotations: acts(),
	}, func(ctx context.Context, _ *sdk.CallToolRequest, in askInput) (*sdk.CallToolResult, rag.Answer, error) {
		r, err := c.Ask(ctx, in.Question, in.Threat)
		return nil, r, err
	})

	sdk.AddTool(s, &sdk.Tool{
		Name: "alerts",
		Description: "Returns the alerts the saarbar server opened on threats affecting a branch " +
			"with high maturity, the most recently opened first: the threat, its severity and " +
			"maturity, the state (OPEN, ACKNOWLEDGED or RESOLVED), who moved it and when, " +
			"whether it was escalated, and each of its changes with its note.",
		Annotations: reads(),
	}, func(ctx context.Context, _ *sdk.CallToolRequest, in alertsInput) (*sdk.CallToolResult, Alerts, error) {
		r, err := c.Alerts(ctx, in.Repository, in.Branch, in.State)
		return nil, r, err
	})

	sdk.AddTool(s, &sdk.Tool{
		Name: "advisories",
		Description: "Returns what the saarbar advisory watch found between checks: the " +
			"advisories published or modified since a branch's last check that affect a " +
			"package the check found installed, most recent first, with the package, " +
			"its version and lockfile, the severity and the fixed version.  Also says " +
			"whether the watch runs and how far it has read each feed.  A branch's next " +
			"check reports the same vulnerabilities as findings.",
		Annotations: reads(),
	}, func(ctx context.Context, _ *sdk.CallToolRequest, in advisoriesInput) (*sdk.CallToolResult, Advisories, error) {
		r, err := c.Advisories(ctx, in.Repository, in.Branch, in.Since)
		return nil, r, err
	})

	sdk.AddTool(s, &sdk.Tool{
		Name: "articles",
		Description: "Returns what the saarbar article watch found: packages that security " +
			"articles report affected and that a branch installs, read by a model before any " +
			"vulnerability database records them, so unconfirmed.  Each match carries the " +
			"article (source, title, address, summary, ids) and the model that read it, how it " +
			"was found (origin: article when the article was read, inventory or reconcile when " +
			"a package installed later was matched against the articles already read) and " +
			"whether the branch still installs it (current).  Also lists the articles the model " +
			"read recently, and says whether the watch runs.",
		Annotations: reads(),
	}, func(ctx context.Context, _ *sdk.CallToolRequest, in advisoriesInput) (*sdk.CallToolResult, Articles, error) {
		r, err := c.Articles(ctx, in.Repository, in.Branch, in.Since)
		return nil, r, err
	})
}
