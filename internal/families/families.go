// Package families groups the articles derived from a common original disclosure into a
// source family: a press release and the outlets reposting it, an advisory and the news
// items quoting it.  A family counts as one independent lineage of evidence, so that a
// story syndicated twenty times is not taken for twenty sources.
//
// The grouping is deterministic: the same articles under the same policy make the same
// families.  Two articles join on explicit signals only (one links to the other, their
// texts are near copies or one mostly repeats the other, an outlet repeats itself, their
// accounts are near identical),
// never because they report the same CVE: two independent analyses of one vulnerability
// are two lineages.
package families

import (
	"fmt"
	"hash/fnv"
	"math/bits"
	"net/url"
	"slices"
	"strings"
	"unicode"
)

// Policy is the version of the rules below; a change of them changes it.
const Policy = "f2"

// The thresholds of the policy.
const (
	// NearDuplicate is how many of the 64 bits of two fingerprints may differ for their
	// texts to be copies of each other: a reworded title, a different footer.
	NearDuplicate = 6
	// SameText is the resemblance of two sketches above which their texts are copies though
	// one adds lines the fingerprint counts, a headline or a credit: the share of their
	// runs of words they have in common.  Independent accounts share a few phrases at most.
	SameText = 0.5
	// SketchSize is how many hashes a sketch keeps.
	SketchSize = 64
	// SameAccount is the cosine above which two articles' accounts, the model's summary of
	// each with its identifiers and packages, say the same thing.
	SameAccount = 0.95
	// SameAccountDays is how far apart in time two such articles may be.
	SameAccountDays = 14
	// proseWords is the length below which a line is taken for a page's furniture, and
	// minWords the prose a text needs for its fingerprint to tell anything.
	proseWords = 8
	minWords   = 40
)

// Fingerprint is the SimHash of a text's prose: the words of its lines of at least
// proseWords words, the menus, buttons and footers of a page being shorter, taken four at
// a time, each run hashed, and each bit set by the majority of the runs.  Near copies of
// a text differ in a few bits; unrelated texts in about half.  Zero is a text with too
// little prose to tell, under minWords words.
func Fingerprint(text string) uint64 {
	words := prose(text)
	if len(words) < minWords {
		return 0
	}
	const shingle = 4
	var weights [64]int
	for i := 0; i+shingle <= max(len(words), shingle); i++ {
		h := fnv.New64a()
		for _, w := range words[i:min(i+shingle, len(words))] {
			h.Write([]byte(w))
			h.Write([]byte{0})
		}
		sum := h.Sum64()
		for b := 0; b < 64; b++ {
			if sum&(1<<b) != 0 {
				weights[b]++
			} else {
				weights[b]--
			}
		}
	}
	var fp uint64
	for b, w := range weights {
		if w > 0 {
			fp |= 1 << b
		}
	}
	return fp
}

// Sketch is a bottom-k sketch of a text's prose: the SketchSize least of the 32-bit hashes
// of its runs of four words, over the same lines the fingerprint reads, sorted.  It keeps
// no word, only hashes.  Nil for a text with too little prose to tell.
func Sketch(text string) []uint32 {
	words := prose(text)
	if len(words) < minWords {
		return nil
	}
	const shingle = 4
	seen := map[uint32]bool{}
	var all []uint32
	for i := 0; i+shingle <= len(words); i++ {
		h := fnv.New32a()
		for _, w := range words[i : i+shingle] {
			h.Write([]byte(w))
			h.Write([]byte{0})
		}
		if v := h.Sum32(); !seen[v] {
			seen[v] = true
			all = append(all, v)
		}
	}
	slices.Sort(all)
	return all[:min(len(all), SketchSize)]
}

// Resemblance estimates the share of their runs of words two texts have in common, from
// their sketches: of the SketchSize least hashes of both, the share each holds.  Zero
// when either has none.
func Resemblance(a, b []uint32) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inA := map[uint32]bool{}
	for _, v := range a {
		inA[v] = true
	}
	inB := map[uint32]bool{}
	for _, v := range b {
		inB[v] = true
	}
	union := slices.Concat(a, b)
	slices.Sort(union)
	union = slices.Compact(union)
	union = union[:min(len(union), SketchSize)]
	both := 0
	for _, v := range union {
		if inA[v] && inB[v] {
			both++
		}
	}
	return float64(both) / float64(len(union))
}

// prose is the words of a text's lines of at least proseWords words, in lower case.
func prose(text string) []string {
	isSep := func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }
	var words []string
	for _, line := range strings.Split(strings.ToLower(text), "\n") {
		if w := strings.FieldsFunc(line, isSep); len(w) >= proseWords {
			words = append(words, w...)
		}
	}
	return words
}

// Distance is how many bits two fingerprints differ in.
func Distance(a, b uint64) int { return bits.OnesCount64(a ^ b) }

// Canonical reduces an address to what tells one page from another: no scheme, no
// fragment, no tracking parameters, no trailing slash, the host in lower case without www.
// Empty for anything that is no http address.
func Canonical(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	q := u.Query()
	for k := range q {
		if l := strings.ToLower(k); strings.HasPrefix(l, "utm_") || l == "ref" || l == "fbclid" || l == "gclid" {
			q.Del(k)
		}
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	out := host + strings.TrimSuffix(u.EscapedPath(), "/")
	if enc := q.Encode(); enc != "" {
		out += "?" + enc
	}
	return out
}

// Member is an article as the grouping sees it.
type Member struct {
	ID     int64
	Source string
	// URL is the article's own address, canonical.
	URL string
	// Day is when it was published, or seen, as days since the epoch.
	Day int
	// IDs and Packages are what the model read in it, upper-cased and lower-cased.
	IDs      []string
	Packages []string
	// Fingerprint is the SimHash of its text, zero when unknown, and Sketch the sketch of
	// it, nil when unknown.
	Fingerprint uint64
	Sketch      []uint32
	// Links are the canonical addresses it links to.
	Links []string
}

// Signal is what joined an article to another of its family.
type Signal struct {
	With   int64  `json:"with"`
	Kind   string `json:"kind"`
	Detail string `json:"detail,omitempty"`
}

// The kinds of signal.
const (
	SignalLink          = "link"
	SignalNearDuplicate = "near_duplicate"
	SignalSameSource    = "same_source"
	SignalSameAccount   = "same_account"
)

// Assignment is the family an article belongs to, named by its earliest article, and the
// signals that put it there; an article alone is its own family, with none.
type Assignment struct {
	Family  int64
	Signals []Signal
}

// Similarity tells how alike two articles' accounts are, when both are embedded.
type Similarity func(a, b int64) (float64, bool)

// Resolve groups the members into families.  similar may be nil.
func Resolve(members []Member, similar Similarity) map[int64]Assignment {
	slices.SortFunc(members, func(a, b Member) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		}
		return 0
	})
	parent := map[int64]int64{}
	var find func(int64) int64
	find = func(x int64) int64 {
		if p, ok := parent[x]; ok && p != x {
			parent[x] = find(p)
			return parent[x]
		}
		return x
	}
	union := func(a, b int64) {
		ra, rb := find(a), find(b)
		if ra == rb {
			return
		}
		// The earliest article names the family.
		if rb < ra {
			ra, rb = rb, ra
		}
		parent[rb] = ra
		parent[ra] = ra
	}
	signals := map[int64][]Signal{}
	join := func(a, b Member, kind, detail string) {
		union(a.ID, b.ID)
		signals[a.ID] = append(signals[a.ID], Signal{With: b.ID, Kind: kind, Detail: detail})
		signals[b.ID] = append(signals[b.ID], Signal{With: a.ID, Kind: kind, Detail: detail})
	}
	for i := range members {
		for j := i + 1; j < len(members); j++ {
			a, b := members[i], members[j]
			switch {
			case cites(a, b):
				join(a, b, SignalLink, a.URL+" links to "+b.URL)
			case cites(b, a):
				join(a, b, SignalLink, b.URL+" links to "+a.URL)
			case a.Fingerprint != 0 && b.Fingerprint != 0 && Distance(a.Fingerprint, b.Fingerprint) <= NearDuplicate:
				join(a, b, SignalNearDuplicate, fmt.Sprintf("texts differ in %d of 64 bits", Distance(a.Fingerprint, b.Fingerprint)))
			case Resemblance(a.Sketch, b.Sketch) >= SameText:
				join(a, b, SignalNearDuplicate, fmt.Sprintf("texts share %.0f%% of their runs of words",
					100*Resemblance(a.Sketch, b.Sketch)))
			case a.Source == b.Source && shared(a.IDs, b.IDs) != "":
				join(a, b, SignalSameSource, a.Source+" reports "+shared(a.IDs, b.IDs)+" again")
			case similar != nil && abs(a.Day-b.Day) <= SameAccountDays &&
				(shared(a.IDs, b.IDs) != "" || shared(a.Packages, b.Packages) != ""):
				if s, ok := similar(a.ID, b.ID); ok && s >= SameAccount {
					join(a, b, SignalSameAccount, fmt.Sprintf("accounts alike at %.3f", s))
				}
			}
		}
	}
	out := make(map[int64]Assignment, len(members))
	for _, m := range members {
		out[m.ID] = Assignment{Family: find(m.ID), Signals: signals[m.ID]}
	}
	return out
}

// cites reports whether a links to b's own page.
func cites(a, b Member) bool { return b.URL != "" && slices.Contains(a.Links, b.URL) }

// shared returns a value both lists hold, or empty.
func shared(a, b []string) string {
	for _, x := range a {
		if x != "" && slices.Contains(b, x) {
			return x
		}
	}
	return ""
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
