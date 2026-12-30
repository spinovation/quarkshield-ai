package main

// TLS probing runs OUTSIDE FIPS 140-3 mode (owner decision D3).
//
// The agent's own cryptography runs in FIPS mode (fips_mode.go). The TLS prober is the
// one explicit exception. Its job is to MEASURE other servers, including settings that
// are not approved: it offers X25519 and the X25519 hybrid group, and accepts TLS 1.0
// from a local web server, to record what that server really does. In FIPS mode
// crypto/tls will not negotiate those, so the measurement would be wrong. A probe
// handles public handshake data only: no agent secret is sent or protected by it.
//
// So when this process is in FIPS mode, each probe runs in a short-lived child process
// of the same binary, started with GODEBUG=fips140=off:
//
//	parent (FIPS mode)                         child (fips140=off)
//	  request JSON on stdin   ───────────────▶   one handshake
//	  result JSON on stdout   ◀───────────────   exit
//
// The child gets the public target only (address, server name). Its environment is
// built from a short allow-list, so the enrollment token (QS_TOKEN), the licence secret
// and any other credential in the parent's environment never reach it, and it gets no
// arguments beyond the mode flag. It reads no agent configuration.
//
// When FIPS mode is off the probe runs in this process exactly as before.
//
// This covers every caller: the --probe flag (also how the console server runs a
// probe), on-demand probe commands, the local GUI, and the served-certificate check in
// cert_services.go.

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	// probeChildFlag is the only argument of the child process (see main).
	probeChildFlag = "--tls-probe-child"
	// probeChildMarker is set in the child's environment. A process that carries it
	// never starts another child, so a GODEBUG that failed to take effect ends in an
	// error, not in a chain of processes.
	probeChildMarker = "QUARKSHIELD_TLS_PROBE_CHILD"

	// ProbeEndpoint dials at most twice with a 6 second limit each.
	probeChildTimeout = 20 * time.Second
)

// probeChildEnvAllow lists every variable the child may inherit. GODEBUG and the marker
// are added by probeChildEnviron. The prober dials directly and honours no proxy
// variables, so none are passed.
var probeChildEnvAllow = []string{
	"PATH",
	"HOME", "USERPROFILE",
	"SystemRoot", // Windows needs it to open sockets
	"TMP", "TEMP", "TMPDIR",
}

type probeChildRequest struct {
	Op     string   `json:"op"`               // "endpoint" | "served_certificate"
	Target string   `json:"target,omitempty"` // endpoint: host[:port]
	Addrs  []string `json:"addrs,omitempty"`  // served_certificate: addresses on this host
	SNI    string   `json:"sni,omitempty"`
}

type probeChildResponse struct {
	Findings []AuditResult `json:"findings,omitempty"`
	CertDER  []byte        `json:"certDer,omitempty"` // leaf certificate; empty when none was served
	Error    string        `json:"error,omitempty"`
}

// probeInChild reports whether probes must leave this process. A variable so tests can
// exercise the child path in a build without FIPS mode.
var probeInChild = fips140.Enabled

// ProbeEndpoint probes one TLS endpoint and returns its findings.
func ProbeEndpoint(rawTarget string) ([]AuditResult, error) {
	if !probeInChild() {
		return probeEndpointInProcess(rawTarget)
	}
	resp, err := runProbeChild(probeChildRequest{Op: "endpoint", Target: rawTarget}, probeChildTimeout)
	if err != nil {
		return nil, err
	}
	return resp.Findings, nil
}

// servedCertificate returns the certificate a local service serves, or nil when none of
// the addresses answered. ok is false when the handshake could not be run at all.
func servedCertificate(addrs []string, sni string) (cert *x509.Certificate, ok bool) {
	if !probeInChild() {
		return servedCertificateInProcess(addrs, sni), true
	}
	timeout := time.Duration(len(addrs))*serviceCheckTimeout + 5*time.Second
	resp, err := runProbeChild(probeChildRequest{Op: "served_certificate", Addrs: addrs, SNI: sni}, timeout)
	if err != nil {
		return nil, false
	}
	if len(resp.CertDER) == 0 {
		return nil, true
	}
	cert, err = x509.ParseCertificate(resp.CertDER)
	if err != nil {
		return nil, false
	}
	return cert, true
}

// probeChildGodebug returns the parent's GODEBUG with fips140 forced off and every
// other setting kept.
func probeChildGodebug(current string) string {
	kept := []string{}
	for _, kv := range strings.Split(current, ",") {
		kv = strings.TrimSpace(kv)
		if kv == "" || strings.HasPrefix(kv, "fips140=") {
			continue
		}
		kept = append(kept, kv)
	}
	return strings.Join(append(kept, "fips140=off"), ",")
}

// probeChildEnviron builds the child's whole environment from the allow-list.
func probeChildEnviron(lookup func(string) (string, bool)) []string {
	env := []string{}
	for _, name := range probeChildEnvAllow {
		if v, ok := lookup(name); ok {
			env = append(env, name+"="+v)
		}
	}
	godebug, _ := lookup("GODEBUG")
	return append(env, "GODEBUG="+probeChildGodebug(godebug), probeChildMarker+"=1")
}

func newProbeChildCmd(ctx context.Context, exe string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, exe, probeChildFlag)
	cmd.Env = probeChildEnviron(os.LookupEnv)
	hideConsole(cmd)
	return cmd
}

// runProbeChild starts the child, sends one request and reads one response.
func runProbeChild(req probeChildRequest, timeout time.Duration) (*probeChildResponse, error) {
	if os.Getenv(probeChildMarker) != "" {
		return nil, errors.New("TLS probe is not available: the probe process is still in FIPS mode")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("TLS probe is not available in FIPS mode: %w", err)
	}
	in, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := newProbeChildCmd(ctx, exe)
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("TLS probe is not available in FIPS mode: probe process failed: %w", err)
	}
	var resp probeChildResponse
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("TLS probe is not available in FIPS mode: unreadable probe result: %w", err)
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	return &resp, nil
}

// probeChildMain is the child process: one request in, one response out. It returns the
// exit status. It runs before anything else in main, so it reads no configuration.
func probeChildMain(stdin io.Reader, stdout io.Writer) int {
	resp := probeChildResponse{}
	var req probeChildRequest
	switch err := json.NewDecoder(io.LimitReader(stdin, 1<<20)).Decode(&req); {
	case err != nil:
		resp.Error = "probe process: unreadable request"
	case fips140.Enabled():
		// Never measure from inside FIPS mode, and never start another process to try.
		resp.Error = "TLS probe is not available: the probe process is still in FIPS mode"
	case req.Op == "endpoint":
		findings, err := probeEndpointInProcess(req.Target)
		if err != nil {
			resp.Error = err.Error()
		}
		resp.Findings = findings
	case req.Op == "served_certificate":
		if cert := servedCertificateInProcess(req.Addrs, req.SNI); cert != nil {
			resp.CertDER = cert.Raw
		}
	default:
		resp.Error = "probe process: unknown request"
	}
	if err := json.NewEncoder(stdout).Encode(resp); err != nil {
		return 1
	}
	return 0
}
