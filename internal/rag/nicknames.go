package rag

import (
	"regexp"
	"sort"
	"strings"
)

// nicknames are the names well-known vulnerabilities are known by, which no record gives:
// a question asking about Log4Shell names CVE-2021-44228.
var nicknames = map[string][]string{
	"log4shell":         {"CVE-2021-44228"},
	"heartbleed":        {"CVE-2014-0160"},
	"shellshock":        {"CVE-2014-6271"},
	"spring4shell":      {"CVE-2022-22965"},
	"text4shell":        {"CVE-2022-42889"},
	"regresshion":       {"CVE-2024-6387"},
	"xz backdoor":       {"CVE-2024-3094"},
	"xz utils backdoor": {"CVE-2024-3094"},
	"rapid reset":       {"CVE-2023-44487"},
	"looney tunables":   {"CVE-2023-4911"},
	"dirty pipe":        {"CVE-2022-0847"},
	"dirty cow":         {"CVE-2016-5195"},
	"pwnkit":            {"CVE-2021-4034"},
	"follina":           {"CVE-2022-30190"},
	"eternalblue":       {"CVE-2017-0144"},
	"bluekeep":          {"CVE-2019-0708"},
	"baron samedit":     {"CVE-2021-3156"},
	"proxylogon":        {"CVE-2021-26855"},
	"zerologon":         {"CVE-2020-1472"},
	"citrix bleed":      {"CVE-2023-4966"},
	"terrapin":          {"CVE-2023-48795"},
	"leaky vessels":     {"CVE-2024-21626"},
	"poodle":            {"CVE-2014-3566"},
}

// nicknameRE finds any nickname, the longest first, as whole words.
var nicknameRE = func() *regexp.Regexp {
	names := make([]string, 0, len(nicknames))
	for n := range nicknames {
		names = append(names, regexp.QuoteMeta(n))
	}
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	return regexp.MustCompile(`(?i)\b(` + strings.Join(names, "|") + `)\b`)
}()

// nicknamed returns the nicknames a question uses and the identifiers they stand for.
func nicknamed(question string) (names, ids []string) {
	for _, m := range nicknameRE.FindAllString(question, -1) {
		n := strings.ToLower(m)
		names = append(names, n)
		ids = append(ids, nicknames[n]...)
	}
	return names, ids
}
