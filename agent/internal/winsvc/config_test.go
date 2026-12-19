package winsvc

import (
	"testing"
	"time"
)

func TestImagePath(t *testing.T) {
	for _, tc := range []struct{ exe, dir, want string }{
		{`C:\Program Files\Deceptionfield\deceptionfield-agent.exe`, "",
			`"C:\Program Files\Deceptionfield\deceptionfield-agent.exe" service run`},
		{`C:\Program Files\Deceptionfield\deceptionfield-agent.exe`, `C:\ProgramData\Deceptionfield\Agent`,
			`"C:\Program Files\Deceptionfield\deceptionfield-agent.exe" service run --dir "C:\ProgramData\Deceptionfield\Agent"`},
		// A trailing backslash would escape the closing quote; it is doubled.
		{`C:\a.exe`, `D:\`, `"C:\a.exe" service run --dir "D:\\"`},
		{`C:\a.exe`, `D:\state\\`, `"C:\a.exe" service run --dir "D:\state\\\\"`},
	} {
		got, err := ImagePath(tc.exe, tc.dir)
		if err != nil || got != tc.want {
			t.Errorf("ImagePath(%q, %q) = %q, %v; want %q", tc.exe, tc.dir, got, err, tc.want)
		}
	}
	for _, bad := range [][2]string{{`C:\a"b.exe`, ""}, {`C:\a.exe`, `C:\x" --evil "`}, {"", ""}} {
		if got, err := ImagePath(bad[0], bad[1]); err == nil {
			t.Errorf("ImagePath(%q, %q) = %q; want an error", bad[0], bad[1], got)
		}
	}
}

func TestRecoveryValues(t *testing.T) {
	want := []time.Duration{time.Minute, time.Minute, time.Minute, 5 * time.Minute}
	if len(Recovery) != len(want) {
		t.Fatalf("Recovery = %v", Recovery)
	}
	for i := range want {
		if Recovery[i] != want[i] {
			t.Fatalf("Recovery = %v; want %v", Recovery, want)
		}
	}
	if ResetPeriod != 24*time.Hour {
		t.Errorf("ResetPeriod = %v", ResetPeriod)
	}
	if Name != "DeceptionfieldAgent" || DisplayName != "Deception Field agent" || Description == "" {
		t.Errorf("Name %q, DisplayName %q, Description %q", Name, DisplayName, Description)
	}
	if LegacyTask != "Deceptionfield Agent" {
		t.Errorf("LegacyTask = %q", LegacyTask)
	}
	if StopWaitHint != 20*time.Second {
		t.Errorf("StopWaitHint = %v", StopWaitHint)
	}
}
