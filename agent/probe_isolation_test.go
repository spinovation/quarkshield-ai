package main

import (
	"bytes"
	"context"
	"crypto/fips140"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// The probe child is this same binary. Under "go test" that is the test binary, so it
// has to answer the child flag the way main does.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == probeChildFlag {
		os.Exit(probeChildMain(os.Stdin, os.Stdout))
	}
	os.Exit(m.Run())
}

// forceProbeChild sends probes through the child process even in a build without FIPS
// mode, so the path is tested in every mode.
func forceProbeChild(t *testing.T) {
	t.Helper()
	saved := probeInChild
	probeInChild = func() bool { return true }
	t.Cleanup(func() { probeInChild = saved })
}

func TestProbeChildGodebug(t *testing.T) {
	for in, want := range map[string]string{
		"":                                   "fips140=off",
		"fips140=on":                         "fips140=off",
		"fips140=only":                       "fips140=off",
		"tlssecpmlkem=1,fips140=only":        "tlssecpmlkem=1,fips140=off",
		"fips140=on, http2debug=1,netdns=go": "http2debug=1,netdns=go,fips140=off",
	} {
		if got := probeChildGodebug(in); got != want {
			t.Errorf("GODEBUG %q: got %q, want %q", in, got, want)
		}
	}
}

// The child starts with fips140=off and the marker, and with nothing from the parent's
// environment that is not on the allow-list.
func TestProbeChildEnvironment(t *testing.T) {
	t.Setenv("QS_TOKEN", "enrollment-token-must-not-leak")
	t.Setenv("LICENSE_SIGNING_SECRET", "licence-secret-must-not-leak")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "cloud-secret-must-not-leak")
	t.Setenv("HTTPS_PROXY", "http://user:password@proxy.example:8080")
	t.Setenv("GODEBUG", "fips140=only,netdns=go")
	t.Setenv("TMPDIR", os.TempDir())

	cmd := newProbeChildCmd(context.Background(), "/nonexistent/agent")
	if len(cmd.Args) != 2 || cmd.Args[1] != probeChildFlag {
		t.Errorf("child arguments %q: want the mode flag only", cmd.Args)
	}
	allowed := map[string]bool{"GODEBUG": true, probeChildMarker: true}
	for _, name := range probeChildEnvAllow {
		allowed[name] = true
	}
	got := map[string]string{}
	for _, kv := range cmd.Env {
		name, value, _ := strings.Cut(kv, "=")
		if !allowed[name] {
			t.Errorf("child environment carries %s, which is not on the allow-list", name)
		}
		if strings.Contains(value, "must-not-leak") || strings.Contains(value, "password") {
			t.Errorf("child environment leaks a secret in %s", name)
		}
		got[name] = value
	}
	if got["GODEBUG"] != "netdns=go,fips140=off" {
		t.Errorf("child GODEBUG = %q", got["GODEBUG"])
	}
	if got[probeChildMarker] != "1" {
		t.Errorf("child is missing the %s marker", probeChildMarker)
	}
	if got["TMPDIR"] == "" || got["PATH"] == "" {
		t.Errorf("allow-listed variables were not passed: %v", got)
	}
}

// A process that carries the marker never starts another child.
func TestProbeChildMarkerStopsRecursion(t *testing.T) {
	forceProbeChild(t)
	t.Setenv(probeChildMarker, "1")
	// Would fail with "executable not found" style errors if a process were started;
	// the marker error must come first.
	if _, err := ProbeEndpoint("127.0.0.1:1"); err == nil || !strings.Contains(err.Error(), "still in FIPS mode") {
		t.Errorf("ProbeEndpoint with the marker set: %v", err)
	}
	if cert, ok := servedCertificate([]string{"127.0.0.1:1"}, ""); cert != nil || ok {
		t.Errorf("servedCertificate with the marker set: cert=%v ok=%v, want not checked", cert != nil, ok)
	}
}

// The child itself refuses to measure while FIPS mode is on, and rejects bad input.
func TestProbeChildMainRefusals(t *testing.T) {
	run := func(in string) probeChildResponse {
		var out bytes.Buffer
		if code := probeChildMain(strings.NewReader(in), &out); code != 0 {
			t.Fatalf("exit status %d", code)
		}
		var resp probeChildResponse
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("response is not JSON: %v", err)
		}
		return resp
	}
	if resp := run("not json"); !strings.Contains(resp.Error, "unreadable request") {
		t.Errorf("bad request: %+v", resp)
	}
	if fips140.Enabled() {
		// This test process is in FIPS mode, as a child whose GODEBUG did not take would be.
		if resp := run(`{"op":"endpoint","target":"127.0.0.1:1"}`); !strings.Contains(resp.Error, "still in FIPS mode") || len(resp.Findings) != 0 {
			t.Errorf("child in FIPS mode did not refuse: %+v", resp)
		}
		return
	}
	if resp := run(`{"op":"read_a_file"}`); !strings.Contains(resp.Error, "unknown request") {
		t.Errorf("unknown request: %+v", resp)
	}
}

// End to end through a real child process: the result comes back as it would from the
// in-process probe, and errors keep their text.
func TestProbeThroughChildProcess(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	forceProbeChild(t)

	findings, err := ProbeEndpoint(addr)
	if err != nil {
		t.Fatalf("probe through the child: %v", err)
	}
	if len(findings) < 2 || findings[0].Type != "network_probe" || findings[0].Path != addr || !strings.HasSuffix(findings[0].Name, "TLS Key Exchange") {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	if findings[1].Certificate == nil || findings[1].Certificate.SHA256 != newCertDetail(srv.Certificate(), "").SHA256 {
		t.Errorf("certificate detail did not survive the trip: %+v", findings[1].Certificate)
	}

	cert, ok := servedCertificate([]string{addr}, "")
	if !ok || cert == nil || !bytes.Equal(cert.Raw, srv.Certificate().Raw) {
		t.Errorf("served certificate through the child: ok=%v cert=%v", ok, cert != nil)
	}

	srv.Close()
	if _, err := ProbeEndpoint(addr); err == nil || !strings.Contains(err.Error(), "failed to establish outbound TCP/TLS socket") {
		t.Errorf("probe of a closed port: %v", err)
	}
	if cert, ok := servedCertificate([]string{addr}, ""); cert != nil || !ok {
		t.Errorf("closed port: cert=%v ok=%v, want checked and nothing served", cert != nil, ok)
	}
}
