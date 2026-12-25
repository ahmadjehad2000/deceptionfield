package update

import (
	"cmp"
	"regexp"
	"strconv"
)

// versionForm is a release's version as the agents carry it: 0.2.5,
// 0.2.5-hotfix, 0.2.5-hotfix.2, 0.2.6-rc.1 or 0.2.6rc1
// (deceptionfield/agentupdate.py reads the same).
var versionForm = regexp.MustCompile(`^v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})(?:-?(alpha|a|beta|b|rc)\.?(\d{1,6})|-(hotfix)(?:\.(\d{1,6}))?)?$`)

var stages = map[string]int{"alpha": 0, "a": 0, "beta": 1, "b": 1, "rc": 2, "": 3, "hotfix": 4}

// rank is what version sorts by; false for one that is no release's.
func rank(version string) ([5]int, bool) {
	m := versionForm.FindStringSubmatch(version)
	if m == nil {
		return [5]int{}, false
	}
	var out [5]int
	for i := range 3 {
		out[i], _ = strconv.Atoi(m[i+1])
	}
	stage, number := m[4]+m[6], m[5]+m[7]
	out[3] = stages[stage]
	out[4], _ = strconv.Atoi(number)
	if stage == "hotfix" && number == "" {
		out[4] = 1
	}
	return out, true
}

// newer says whether offered is a later release than current. Whatever does
// not read as a release's version is not.
func newer(offered, current string) bool {
	a, ok := rank(offered)
	b, known := rank(current)
	if !ok || !known {
		return false
	}
	for i := range a {
		if c := cmp.Compare(a[i], b[i]); c != 0 {
			return c > 0
		}
	}
	return false
}
