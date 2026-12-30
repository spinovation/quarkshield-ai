package main

import (
	"crypto/fips140"
	"strings"
	"testing"
)

func TestDescribeFipsMode(t *testing.T) {
	if got := describeFipsMode(false, "v1.26.0"); got != "off" {
		t.Errorf("off: got %q", got)
	}
	if got := describeFipsMode(true, "v1.26.0"); got != "on (Go Cryptographic Module v1.26.0)" {
		t.Errorf("on: got %q", got)
	}
}

// The self-report must agree with the Go runtime in whichever mode the tests run.
func TestFipsModeSelfReport(t *testing.T) {
	line := fipsModeLine()
	if fips140.Enabled() {
		if !strings.HasPrefix(line, "FIPS 140-3 mode: on (Go Cryptographic Module ") {
			t.Errorf("FIPS mode is on, line says %q", line)
		}
	} else if line != "FIPS 140-3 mode: off" {
		t.Errorf("FIPS mode is off, line says %q", line)
	}
	// The display version never carries the build suffix ("v1.26.0-cd900eea").
	if v := fipsModuleVersion(); v == "" || strings.Contains(v, "-") {
		t.Errorf("module version %q", v)
	}

	facts := map[string]string{}
	for _, f := range agentModeFacts() {
		// The server keeps only names of this shape and values up to 120 characters.
		if strings.Trim(f.Name, "abcdefghijklmnopqrstuvwxyz0123456789._") != "" || len(f.Value) > 120 || f.Source == "" {
			t.Errorf("fact the server would drop: %+v", f)
		}
		facts[f.Name] = f.Value
	}
	want := "false"
	if fips140.Enabled() {
		want = "true"
	}
	if facts["agent.go_fips140.enabled"] != want || facts["agent.go_fips140.module_version"] != fipsModuleBuild() {
		t.Errorf("facts %v", facts)
	}
}

// The agent's own state travels with the host facts in fleet telemetry.
func TestHostCryptoModulesCarryAgentFipsFacts(t *testing.T) {
	found := 0
	for _, f := range HostCryptoModules().ModeFacts {
		if strings.HasPrefix(f.Name, "agent.go_fips140.") {
			found++
		}
	}
	if found != 2 {
		t.Errorf("agent FIPS facts in host report: %d, want 2", found)
	}
	// The server reads at most 16 host facts.
	if n := len(HostCryptoModules().ModeFacts); n > 16 {
		t.Errorf("%d host facts, the server keeps 16", n)
	}
}
