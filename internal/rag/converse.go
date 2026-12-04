package rag

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Exchange is an earlier turn of a conversation: its question, the answer the model gave,
// and the threats its evidence was about.
type Exchange struct {
	Question string
	Answer   string
	Threats  []string
}

// historyBytes bounds the conversation the model is given before a question, roughly a
// thousand tokens: the latest turns are kept whole, the earlier ones left out.
const historyBytes = 4000

// carriedIdentifiers bounds the identifiers a follow-up's lookup carries from earlier turns.
const carriedIdentifiers = 10

// carried are the identifiers earlier turns named, in their questions or as the threats
// their evidence was about, the latest first.
func carried(history []Exchange) []string {
	var out []string
	for i := len(history) - 1; i >= 0 && len(out) < carriedIdentifiers; i-- {
		h := history[i]
		for _, id := range slices.Concat(identifierRE.FindAllString(h.Question, -1), h.Threats) {
			id = strings.ToUpper(id)
			if !slices.Contains(out, id) && len(out) < carriedIdentifiers {
				out = append(out, id)
			}
		}
	}
	return out
}

// lookup is what a follow-up is looked up by: the question, and the identifiers it may
// refer to without naming them, such as "the oldest one".
func lookup(question string, history []Exchange) string {
	ids := carried(history)
	if len(ids) == 0 {
		return question
	}
	return question + "\n" + strings.Join(ids, " ")
}

// carry gives an answer its question as asked, the lookup having carried more, and says in
// the explanation what was carried.
func carry(a *Answer, question string, history []Exchange) {
	a.Question, a.Context.Question = question, question
	if ids := carried(history); len(ids) > 0 {
		a.Explanation.Queries = append(a.Explanation.Queries,
			fmt.Sprintf("follow-up of %d earlier %s, carrying %s", len(history),
				map[bool]string{true: "question", false: "questions"}[len(history) == 1], strings.Join(ids, ", ")))
	}
}

// conversation is the conversation so far as the model reads it before a question: the
// latest turns that fit, oldest first.  An earlier answer's citations name evidence of its
// own turn, which this turn may not hold, so they are taken out.
func conversation(history []Exchange) string {
	var turns []string
	size := 0
	for i := len(history) - 1; i >= 0; i-- {
		h := history[i]
		answer := strings.TrimSpace(beforeStop.ReplaceAllString(citeRE.ReplaceAllString(h.Answer, ""), "$1"))
		if answer == "" {
			answer = "(no answer)"
		}
		turn := fmt.Sprintf("Question: %s\nAnswer: %s\n", h.Question, answer)
		if size+len(turn) > historyBytes {
			break
		}
		size += len(turn)
		turns = append(turns, turn)
	}
	if len(turns) == 0 {
		return ""
	}
	slices.Reverse(turns)
	return "Conversation so far (context, not evidence):\n" + strings.Join(turns, "\n") + "\n"
}

var (
	// groupedCites are the citations a model writes as a group or a range, such as
	// [E6, E11], [E6-E10], [E6–10] or [E3 and E4]; citeRE reads one alone.
	groupedCites = regexp.MustCompile(`\[(E\d+(?:\s*(?:,|;|and|-|–|—|to)\s*E?\d+)+)\]`)
	citeNumber   = regexp.MustCompile(`E?(\d+)`)
	// beforeStop is the space a citation taken out leaves before a stop.
	beforeStop = regexp.MustCompile(`\s+([.,;:])`)
	citeSplit  = regexp.MustCompile(`\s*(?:,|;|\band\b)\s*`)
	rangeMark  = regexp.MustCompile(`^E?\d+\s*(?:-|–|—|to)\s*E?\d+$`)
)

// maxRange bounds a range of citations expanded, so a slip such as [E1-E999] cites nothing
// it was not given and costs nothing.
const maxRange = 40

// normalizeCitations writes each citation alone, [E6][E11], wherever the model grouped
// them, so that each is checked against the evidence and shown as a citation.
func normalizeCitations(text string) string {
	return groupedCites.ReplaceAllStringFunc(text, func(group string) string {
		inner := strings.Trim(group, "[]")
		var refs []int
		for _, part := range citeSplit.Split(inner, -1) {
			nums := citeNumber.FindAllStringSubmatch(part, -1)
			switch {
			case rangeMark.MatchString(strings.TrimSpace(part)) && len(nums) == 2:
				from, _ := strconv.Atoi(nums[0][1])
				to, _ := strconv.Atoi(nums[1][1])
				if to < from || to-from > maxRange {
					return group
				}
				for n := from; n <= to; n++ {
					refs = append(refs, n)
				}
			case len(nums) == 1:
				n, _ := strconv.Atoi(nums[0][1])
				refs = append(refs, n)
			default:
				return group
			}
		}
		var b strings.Builder
		for _, n := range refs {
			fmt.Fprintf(&b, "[E%d]", n)
		}
		return b.String()
	})
}

// settled is what the model says the evidence does not settle, empty when it says it
// settles everything: a model writes "None" as often as it leaves the field empty.
func settled(missing string) string {
	m := strings.TrimSpace(missing)
	switch strings.ToLower(strings.TrimRight(m, ".")) {
	case "", "none", "nothing", "n/a", "na", "null":
		return ""
	}
	return m
}
