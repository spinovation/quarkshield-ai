package clm

import (
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// The maintenance windows of a grant say when the helper may start switching
// certificates on the host. The console holds the install step back outside a window,
// and the helper checks again here against the grant it verified itself, so a console
// that asked at the wrong time is refused.

var windowDays = map[string]int{"SUN": 0, "MON": 1, "TUE": 2, "WED": 3, "THU": 4, "FRI": 5, "SAT": 6} // as time.Weekday counts

const weekMinutes = 7 * 24 * 60

func clockMinutes(hhmm string) int {
	return int(hhmm[0]-'0')*600 + int(hhmm[1]-'0')*60 + int(hhmm[3]-'0')*10 + int(hhmm[4]-'0')
}

// WindowOpen reports whether the install step may start at now. When it may not, wait
// is the time until the next window opens. A grant with no windows allows any time. A
// window whose end is not after its start runs past midnight; days names the day it
// starts on. All times are UTC.
func WindowOpen(windows []MaintenanceWindow, now time.Time) (open bool, wait time.Duration) {
	if len(windows) == 0 {
		return true, 0
	}
	now = now.UTC()
	t := int(now.Weekday())*1440 + now.Hour()*60 + now.Minute()
	next := weekMinutes
	for _, w := range windows {
		start := clockMinutes(w.StartUTC)
		length := (clockMinutes(w.EndUTC) - start + 1440) % 1440
		for _, d := range w.Days {
			s := windowDays[d]*1440 + start
			if (t-s+weekMinutes)%weekMinutes < length {
				return true, 0
			}
			if until := (s - t + weekMinutes) % weekMinutes; until < next {
				next = until
			}
		}
	}
	return false, time.Duration(next)*time.Minute - time.Duration(now.Second())*time.Second
}

// InstalledCertPEM returns the certificate the current link of a binding points at, in
// PEM form, with its fingerprint. It returns "" when the binding has no current version.
func InstalledCertPEM(dir, bindingID string) (certPEM, fingerprint string, err error) {
	bdir := BindingDir(dir, bindingID)
	version, err := currentVersion(bdir)
	if err != nil || version == "" {
		return "", "", err
	}
	leaf, err := versionLeaf(bdir, version)
	if err != nil {
		return "", "", err
	}
	data, err := os.ReadFile(filepath.Join(bdir, "versions", version, "fullchain.pem"))
	if err != nil {
		return "", "", err
	}
	first, err := firstCertPEM(data)
	if err != nil {
		return "", "", err
	}
	return first, fingerprintOf(leaf), nil
}

func firstCertPEM(data []byte) (string, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("the current version holds no certificate")
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})), nil
}
