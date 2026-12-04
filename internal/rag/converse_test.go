package rag

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

func TestGroupedCitationsAreWrittenAlone(t *testing.T) {
	for in, want := range map[string]string{
		"fixed by 1.2.3 [E6, E11]":             "fixed by 1.2.3 [E6][E11]",
		"the findings [E6–E10] agree":          "the findings [E6][E7][E8][E9][E10] agree",
		"as [E3-E5] and [E7 and E9] say":       "as [E3][E4][E5] and [E7][E9] say",
		"a range written short [E6–8]":         "a range written short [E6][E7][E8]",
		"one alone [E2] stays":                 "one alone [E2] stays",
		"a slip [E1-E999] is left as written":  "a slip [E1-E999] is left as written",
		"a backward range [E9-E3] stays as is": "a backward range [E9-E3] stays as is",
		"several ways [E1; E2, E4 to E5]":      "several ways [E1][E2][E4][E5]",
	} {
		if got := normalizeCitations(in); got != want {
			t.Errorf("normalizeCitations(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNothingLeftOpenIsSaidAsNothing(t *testing.T) {
	for _, none := range []string{"", "None", "none.", " N/A ", "Nothing."} {
		if got := settled(none); got != "" {
			t.Errorf("settled(%q) = %q", none, got)
		}
	}
	if got := settled(" Whether it is exploited. "); got != "Whether it is exploited." {
		t.Errorf("settled kept %q", got)
	}
}

func TestTheConversationSoFarIsBounded(t *testing.T) {
	if conversation(nil) != "" {
		t.Error("a first question has a conversation before it")
	}
	history := []Exchange{
		{Question: "first", Answer: strings.Repeat("old ", 2000)},
		{Question: "second", Answer: "lodash is fixed in 4.17.21 [E1][E2]."},
		{Question: "third", Answer: ""},
	}
	got := conversation(history)
	if strings.Contains(got, "first") || !strings.Contains(got, "Question: second\nAnswer: lodash is fixed in 4.17.21.") ||
		!strings.Contains(got, "Question: third\nAnswer: (no answer)") || strings.Index(got, "second") > strings.Index(got, "third") {
		t.Errorf("conversation = %q; want the latest turns that fit, oldest first, without their citations", got)
	}
	if got := conversation([]Exchange{{Question: "big", Answer: strings.Repeat("x", historyBytes)}}); got != "" {
		t.Errorf("a turn too long to fit = %q", got)
	}
}

func TestAFollowUpCarriesWhatTheConversationWasAbout(t *testing.T) {
	history := []Exchange{
		{Question: "Is cve-2026-10001 on our branches?", Threats: []string{"CVE-2026-10001", "GHSA-1"}},
	}
	if ids := carried(history); !slices.Equal(ids, []string{"CVE-2026-10001", "GHSA-1"}) {
		t.Errorf("carried = %q", ids)
	}
	if lookup("which version fixes it?", nil) != "which version fixes it?" {
		t.Error("a first question's lookup is not the question")
	}

	s, _, _ := seeded(t)
	m := &model{text: `{"answer": "It is fixed in 4.17.21 [E1, E2].", "citations": [], "missing": "None"}`}
	e := &Engine{Store: s, Model: m}
	a, err := e.Converse(context.Background(), store.Everywhere, "Which version fixes it?", "", history)
	if err != nil {
		t.Fatal(err)
	}
	if a.Question != "Which version fixes it?" || a.Context.Question != a.Question {
		t.Errorf("question = %q / %q; want it as asked", a.Question, a.Context.Question)
	}
	if !slices.Contains(a.Context.Threats, "CVE-2026-10001") {
		t.Errorf("threats = %q; want the one the conversation was about, which the question does not name", a.Context.Threats)
	}
	if !slices.ContainsFunc(a.Explanation.Queries, func(q string) bool { return strings.Contains(q, "carrying CVE-2026-10001") }) {
		t.Errorf("queries = %q", a.Explanation.Queries)
	}
	if len(m.asked) != 1 || !strings.HasPrefix(m.asked[0].User, "Conversation so far (context, not evidence):\nQuestion: Is cve-2026-10001") {
		t.Errorf("the model was asked %q", m.asked[0].User)
	}
	if a.Answer != "It is fixed in 4.17.21 [E1][E2]." || !slices.Equal(a.Citations, []string{"E1", "E2"}) || a.Missing != "" ||
		len(a.Ungrounded) != 0 {
		t.Errorf("answer = %q, citations %q, missing %q, ungrounded %q", a.Answer, a.Citations, a.Missing, a.Ungrounded)
	}
}
