package main

import (
	"path/filepath"
	"testing"
)

func TestTheProgramsFileNamesItsService(t *testing.T) {
	for path, want := range map[string]string{
		"/usr/local/bin/deceptionfield-agent":               defaultName,
		"/tmp/deceptionfield-agent-linux-amd64":             defaultName,
		"/usr/local/bin/.deceptionfield-agent.Xy12Zz":       defaultName,
		"/usr/local/lib/node-metrics/node-metrics":          "node-metrics",
		"/usr/local/lib/node-metrics/node-metrics.previous": defaultName,
		"/opt/metricsd.exe":                                 "metricsd",
		"/opt/df-0b1c2d3e-aaaa-bbbb-cccc-0123456789ab.exe":  defaultName,
	} {
		if got := nameFrom(path); got != want {
			t.Errorf("%s is %q, want %q", path, got, want)
		}
	}
	none := func(string) bool { return false }
	if got := stateDir("node-metrics", none); got != dirOf("node-metrics") || got == dirOf(defaultName) {
		t.Errorf("a new install under its own name uses %s", got)
	}
	old := filepath.Join(dirOf(defaultName), "agent.json")
	if got := stateDir("node-metrics", func(p string) bool { return p == old }); got != dirOf(defaultName) {
		t.Errorf("a program renamed after it enrolled lost its enrolment: %s", got)
	}
}
