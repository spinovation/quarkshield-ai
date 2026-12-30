package main

// FIPS 140-3 mode of the agent's OWN cryptography.
//
// Release builds set GOFIPS140=v1.26.0, which links the Go Cryptographic Module v1.26.0
// (CMVP certificate #5581) and turns FIPS mode on by default. This file only reports
// what the Go runtime says about the running process. It does not decide whether the
// host is a tested operating environment for that certificate: macOS on Intel
// (darwin/amd64), for one, is not listed, so "on" there is a statement about the
// process, not a validation claim.
//
// The TLS prober is the one documented exception: it runs outside FIPS mode, in a child
// process (probe_isolation.go).

import (
	"crypto/fips140"
	"runtime/debug"
	"strings"
)

// fipsModuleBuild is the GOFIPS140 setting the binary was built with, as the Go linker
// recorded it: "v1.26.0-cd900eea" for a release build, "latest" for a build made without
// GOFIPS140 (the in-tree code, which is not a validated module).
//
// crypto/fips140.Version would give the same answer, but it needs a go 1.26 line in
// go.mod, and raising that line changes other runtime defaults for the whole agent.
func fipsModuleBuild() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "GOFIPS140" && s.Value != "" && s.Value != "off" {
				return s.Value
			}
		}
	}
	return "latest"
}

// fipsModuleVersion is the module version as its Security Policy names it ("v1.26.0").
func fipsModuleVersion() string {
	v, _, _ := strings.Cut(fipsModuleBuild(), "-")
	return v
}

// fipsModeValue is the short form shown in the About box:
// "on (Go Cryptographic Module v1.26.0)" or "off".
func fipsModeValue() string {
	return describeFipsMode(fips140.Enabled(), fipsModuleVersion())
}

// fipsModeLine is the line printed by --version.
func fipsModeLine() string {
	return "FIPS 140-3 mode: " + fipsModeValue()
}

func describeFipsMode(enabled bool, version string) string {
	if !enabled {
		return "off"
	}
	return "on (Go Cryptographic Module " + version + ")"
}

// agentModeFacts reports the agent's own module state beside the host's FIPS facts in
// fleet telemetry. Like every other fact here it is an observation: the server
// decides what it means.
func agentModeFacts() []ModeFact {
	enabled := "false"
	if fips140.Enabled() {
		enabled = "true"
	}
	return []ModeFact{
		{Name: "agent.go_fips140.enabled", Value: enabled, Source: "crypto/fips140.Enabled"},
		{Name: "agent.go_fips140.module_version", Value: fipsModuleBuild(), Source: "build setting GOFIPS140"},
	}
}
