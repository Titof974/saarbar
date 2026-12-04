// Package graph is the threat knowledge graph: the threats, their identifiers, the
// articles and advisories that tell of them, the claims they make, the packages and
// versions they affect, the branches installing those, and what was found and stated
// there, as typed, directed relationships each carrying where it came from.
//
// The graph is derived: the canonical records are the database's, and the graph is
// rebuilt from them on a period, as a revision.  A relationship the records no longer
// support is superseded, not deleted, so its history stays; current queries leave it out.
// Its storage sits behind an interface, the database's own tables or a PostgreSQL's.
package graph

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Schema is the version of the node and relationship types below.
const Schema = "g1"

// Node types.
const (
	NodeThreat        = "Threat"
	NodeIdentifier    = "VulnerabilityIdentifier"
	NodeClaim         = "Claim"
	NodeObservation   = "Observation"
	NodeAdvisory      = "Advisory"
	NodeSource        = "Source"
	NodeFamily        = "SourceFamily"
	NodeComponent     = "Component"
	NodeVersion       = "ProductVersion"
	NodeAsset         = "Asset"
	NodeOrganization  = "Organization"
	NodeExploit       = "Exploit"
	NodeMitigation    = "Mitigation"
	NodeVEX           = "VexStatement"
	NodeImpactFinding = "ImpactFinding"
	NodeResearch      = "ResearchCampaign"
)

// NodeTypes are every node type, the bounded set the metrics label by.
var NodeTypes = []string{NodeThreat, NodeIdentifier, NodeClaim, NodeObservation, NodeAdvisory, NodeSource,
	NodeFamily, NodeComponent, NodeVersion, NodeAsset, NodeOrganization, NodeExploit, NodeMitigation,
	NodeVEX, NodeImpactFinding, NodeResearch}

// Relationship types: the core set, and this schema's extensions after them.
const (
	HasIdentifier  = "HAS_IDENTIFIER"
	Asserts        = "ASSERTS"
	Supports       = "SUPPORTS"
	Contradicts    = "CONTRADICTS"
	PublishedBy    = "PUBLISHED_BY"
	DerivedFrom    = "DERIVED_FROM"
	MemberOfFamily = "MEMBER_OF_FAMILY"
	AffectsProduct = "AFFECTS_PRODUCT"
	AffectsVersion = "AFFECTS_VERSION"
	ContainsComp   = "CONTAINS_COMPONENT"
	BelongsTo      = "BELONGS_TO"
	HasFinding     = "HAS_FINDING"
	HasMitigation  = "HAS_MITIGATION"
	HasVEX         = "HAS_VEX"
	RelatedTo      = "RELATED_TO"
	DiscoveredBy   = "DISCOVERED_BY"
	// Extensions: a version is of a component; a finding concerns a threat; a threat is
	// reported in an observation or an advisory; a threat has an exploitation record.
	VersionOf  = "VERSION_OF"
	Concerns   = "CONCERNS"
	ReportedIn = "REPORTED_IN"
	HasExploit = "HAS_EXPLOIT"
	// Targets: a research campaign targets an asset.
	Targets = "TARGETS"
)

// EdgeTypes are every relationship type.
var EdgeTypes = []string{HasIdentifier, Asserts, Supports, Contradicts, PublishedBy, DerivedFrom, MemberOfFamily,
	AffectsProduct, AffectsVersion, ContainsComp, BelongsTo, HasFinding, HasMitigation, HasVEX, RelatedTo,
	DiscoveredBy, VersionOf, Concerns, ReportedIn, HasExploit, Targets}

// Verification states of a relationship.  A relationship a model extracted, or a
// similarity suggested, is proposed; one a database, a scanner or an analyst gives is
// verified; one contradicted is disputed.
const (
	Verified = "verified"
	Proposed = "proposed"
	Disputed = "disputed"
)

// Methods a relationship was made by.
const (
	MethodScanner  = "scanner"
	MethodFeed     = "feed"
	MethodModel    = "model-extraction"
	MethodRule     = "rule"
	MethodAnalyst  = "analyst"
	MethodVEX      = "vex"
	MethodCatalog  = "catalog"
	MethodResearch = "research"
)

// Node is a node of the graph.
type Node struct {
	ID    string            `json:"id"`
	Type  string            `json:"type"`
	Label string            `json:"label"`
	Attrs map[string]string `json:"attrs,omitempty"`
	// FirstSeen and LastSeen are the revisions' times it was first and last derived.
	FirstSeen string `json:"first_seen,omitempty"`
	LastSeen  string `json:"last_seen,omitempty"`
}

// Edge is a relationship, with its provenance.
type Edge struct {
	// ID is stable: a hash of the type and the two ends.
	ID   string `json:"id"`
	Type string `json:"type"`
	From string `json:"from"`
	To   string `json:"to"`
	// Origin is the record that asserted it, Evidence what supports it.
	Origin   string   `json:"origin"`
	Evidence []string `json:"evidence,omitempty"`
	Method   string   `json:"method"`
	Status   string   `json:"status"`
	// Confidence is 0 to 1: how far the method can be relied on.
	Confidence float64 `json:"confidence"`
	// Reason is a RELATED_TO's mandatory reason, or a note of the rule.
	Reason       string `json:"reason,omitempty"`
	Scope        string `json:"scope"`
	CreatedAt    string `json:"created_at,omitempty"`
	ValidatedAt  string `json:"validated_at,omitempty"`
	SupersededAt string `json:"superseded_at,omitempty"`
}

// EdgeID is the stable identifier of a relationship.
func EdgeID(kind, from, to string) string {
	sum := sha256.Sum256([]byte(kind + "\x1f" + from + "\x1f" + to))
	return hex.EncodeToString(sum[:])[:20]
}

// Revision is the graph as the canonical records make it at one time.
type Revision struct {
	At    time.Time
	Nodes []Node
	Edges []Edge
}

// Stats is what applying a revision changed.
type Stats struct {
	Revision   int64   `json:"revision"`
	Nodes      int     `json:"nodes"`
	Edges      int     `json:"edges"`
	Added      int     `json:"added"`
	Superseded int     `json:"superseded"`
	Orphans    int     `json:"orphans"`
	Seconds    float64 `json:"seconds"`
	At         string  `json:"at"`
}

// Query selects a subgraph around a node.
type Query struct {
	// Center is the node, by id, or by an identifier a threat has (CVE-2024-5535).
	Center string
	// Depth is how many relationships away to reach, 1 to MaxDepth.
	Depth int
	// EdgeTypes and NodeTypes keep only those types; empty keeps all.
	EdgeTypes []string
	NodeTypes []string
	// Limit bounds the nodes answered.
	Limit int
	// History includes superseded relationships; AsOf answers the graph as it was then.
	History bool
	AsOf    time.Time
	// Visible says which nodes, by id, the asker may see, nil every one.  A node it may
	// not see is neither answered nor walked through, and a center it may not see is no
	// node at all.
	Visible func(id string) bool
}

// Bounds of a query.
const (
	MaxDepth   = 4
	MaxNodes   = 1000
	QueryLimit = 5 * time.Second
)

// Subgraph is what a query answers.
type Subgraph struct {
	Center    string `json:"center"`
	Nodes     []Node `json:"nodes"`
	Edges     []Edge `json:"edges"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Store holds the graph: the database's own tables, or a PostgreSQL's.
type Store interface {
	// Apply writes a revision: nodes and relationships made current, the rest superseded.
	Apply(ctx context.Context, rev Revision) (Stats, error)
	// Subgraph answers the nodes and relationships around one, breadth first.
	Subgraph(ctx context.Context, q Query) (Subgraph, error)
	// Resolve finds a node by its id or by an identifier a threat has.
	Resolve(ctx context.Context, name string) (string, error)
	// Counts says how many current nodes and relationships there are, by type.
	Counts(ctx context.Context) (nodes, edges map[string]int, err error)
	// Last is the last revision applied, zero before any.
	Last(ctx context.Context) (Stats, error)
	Close() error
}
