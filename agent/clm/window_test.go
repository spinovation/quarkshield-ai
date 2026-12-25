package clm

import (
	"testing"
	"time"
)

// The same cases are checked on the server (server/test/clm.test.ts, "maintenance windows").
func TestWindowOpen(t *testing.T) {
	night := []MaintenanceWindow{{Days: []string{"TUE", "THU"}, StartUTC: "02:00", EndUTC: "04:00"}}
	late := []MaintenanceWindow{{Days: []string{"SAT"}, StartUTC: "23:00", EndUTC: "01:30"}}
	both := append(append([]MaintenanceWindow{}, night...), late...)
	cases := []struct {
		name    string
		windows []MaintenanceWindow
		now     string
		open    bool
		wait    time.Duration
	}{
		{"no windows means any time", nil, "2027-01-06T12:00:00Z", true, 0},
		{"first minute", night, "2027-01-05T02:00:00Z", true, 0}, // a Tuesday
		{"last minute", night, "2027-01-05T03:59:59Z", true, 0},
		{"the end is not included", night, "2027-01-05T04:00:00Z", false, 46 * time.Hour}, // until Thursday 02:00
		{"just before", night, "2027-01-05T01:59:30Z", false, 30 * time.Second},
		{"wrong day", night, "2027-01-06T02:30:00Z", false, 23*time.Hour + 30*time.Minute},           // Wednesday
		{"after the last window of the week", night, "2027-01-07T04:00:00Z", false, 118 * time.Hour}, // Thursday to Tuesday
		{"past midnight, before", late, "2027-01-09T22:59:00Z", false, time.Minute},                  // a Saturday
		{"past midnight, evening part", late, "2027-01-09T23:10:00Z", true, 0},
		{"past midnight, morning part belongs to the day it started", late, "2027-01-10T01:29:00Z", true, 0}, // Sunday
		{"past midnight, over", late, "2027-01-10T01:30:00Z", false, 6*24*time.Hour + 21*time.Hour + 30*time.Minute},
		{"the nearest of several", both, "2027-01-08T00:00:00Z", false, 47 * time.Hour}, // Friday to Saturday 23:00
	}
	for _, c := range cases {
		now, err := time.Parse(time.RFC3339, c.now)
		if err != nil {
			t.Fatal(err)
		}
		open, wait := WindowOpen(c.windows, now)
		if open != c.open || wait != c.wait {
			t.Errorf("%s: got open=%v wait=%s, want open=%v wait=%s", c.name, open, wait, c.open, c.wait)
		}
	}
}

func TestInstalledCertPEM(t *testing.T) {
	dir := t.TempDir()
	if p, f, err := InstalledCertPEM(dir, "bnd_none_000000"); err != nil || p != "" || f != "" {
		t.Fatalf("a binding with nothing installed: got %q %q %v", p, f, err)
	}
}
