package scanner

import (
	"math"
	"strings"
)

// CVSS v3 base metric weights, from the CVSS v3.1 specification.
var (
	attackVector        = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	attackComplexity    = map[string]float64{"L": 0.77, "H": 0.44}
	userInteraction     = map[string]float64{"N": 0.85, "R": 0.62}
	impact              = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	privilegesUnchanged = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	privilegesChanged   = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
)

// baseScoreV3 computes the CVSS v3.x base score of a vector string.  It reports false for
// a vector of another version or one missing a base metric.
func baseScoreV3(vector string) (float64, bool) {
	parts := strings.Split(vector, "/")
	if len(parts) == 0 || (parts[0] != "CVSS:3.0" && parts[0] != "CVSS:3.1") {
		return 0, false
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if ok {
			m[k] = v
		}
	}
	scope := m["S"]
	privileges := privilegesUnchanged
	if scope == "C" {
		privileges = privilegesChanged
	}
	av, ok1 := attackVector[m["AV"]]
	ac, ok2 := attackComplexity[m["AC"]]
	pr, ok3 := privileges[m["PR"]]
	ui, ok4 := userInteraction[m["UI"]]
	c, ok5 := impact[m["C"]]
	i, ok6 := impact[m["I"]]
	a, ok7 := impact[m["A"]]
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) || (scope != "U" && scope != "C") {
		return 0, false
	}

	iscBase := 1 - (1-c)*(1-i)*(1-a)
	var isc float64
	if scope == "U" {
		isc = 6.42 * iscBase
	} else {
		isc = 7.52*(iscBase-0.029) - 3.25*math.Pow(iscBase-0.02, 15)
	}
	if isc <= 0 {
		return 0, true
	}
	exploitability := 8.22 * av * ac * pr * ui
	score := isc + exploitability
	if scope == "C" {
		score *= 1.08
	}
	if score > 10 {
		score = 10
	}
	// The specification rounds up to one decimal.
	return math.Ceil(score*10) / 10, true
}
