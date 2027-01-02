package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A local probe must leave the cached scan results alone. The CBOM download and
// the fleet sync both read that cache, so overwriting it made the next CBOM
// contain only the probe result.
func TestProbeHandlerKeepsCachedScan(t *testing.T) {
	scan := []AuditResult{
		{Name: "server.crt", Type: "certificate", Algorithm: "RSA", KeySize: 2048, IsVulnerable: true},
		{Name: "id_ed25519", Type: "ssh_key", Algorithm: "Ed25519", KeySize: 256, IsVulnerable: true},
	}
	findingsMutex.Lock()
	saved := cachedFindings
	cachedFindings = scan
	findingsMutex.Unlock()
	defer func() {
		findingsMutex.Lock()
		cachedFindings = saved
		findingsMutex.Unlock()
	}()

	probe := func(target string) ([]AuditResult, error) {
		return []AuditResult{{
			Name: "TLS Key Exchange (" + target + ")", Type: "network_probe",
			Algorithm: "X25519MLKEM768", KeySize: 768,
		}}, nil
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/probe", strings.NewReader(`{"target":"https://example.test:8443/path"}`))
	probeHandler(probe)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var out struct {
		Success       bool          `json:"success"`
		Host          string        `json:"host"`
		ProtocolSuite string        `json:"protocolSuite"`
		IsSecure      bool          `json:"isSecure"`
		Findings      []AuditResult `json:"findings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not JSON: %v", err)
	}
	if !out.Success || !out.IsSecure || out.Host != "example.test" || out.ProtocolSuite != "X25519MLKEM768" || len(out.Findings) != 1 {
		t.Errorf("unexpected probe response: %+v", out)
	}

	findingsMutex.Lock()
	got := cachedFindings
	findingsMutex.Unlock()
	if len(got) != len(scan) || got[0].Name != "server.crt" || got[1].Name != "id_ed25519" {
		t.Errorf("probe replaced the cached scan: got %d finding(s), want the %d scan findings", len(got), len(scan))
	}
}

func TestProbeHandlerErrors(t *testing.T) {
	failing := func(string) ([]AuditResult, error) { return nil, errors.New("dial failed") }

	rec := httptest.NewRecorder()
	probeHandler(failing)(rec, httptest.NewRequest(http.MethodPost, "/api/probe", strings.NewReader(`{"target":"x.test"}`)))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "dial failed") {
		t.Errorf("failed probe: status %d body %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	probeHandler(failing)(rec, httptest.NewRequest(http.MethodGet, "/api/probe", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: status %d, want 405", rec.Code)
	}
}

// A post-quantum certificate must not make an endpoint with a classical key
// exchange read as secure.
func TestProbeVerdictFollowsKeyExchange(t *testing.T) {
	verdict := func(findings []AuditResult) (bool, string) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/probe", strings.NewReader(`{"target":"example.test:443"}`))
		probeHandler(func(string) ([]AuditResult, error) { return findings, nil })(rec, req)
		var out struct {
			IsSecure bool   `json:"isSecure"`
			Level    string `json:"quantumThreatLevel"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("response is not JSON: %v", err)
		}
		return out.IsSecure, out.Level
	}
	classicalKex := AuditResult{Name: "TLS Key Exchange (example.test:443)", Type: "network_probe", Algorithm: "X25519", IsVulnerable: true}
	hybridKex := AuditResult{Name: "TLS Key Exchange (example.test:443)", Type: "network_probe", Algorithm: "X25519MLKEM768"}
	pqCert := AuditResult{Name: "Leaf Cert (example.test)", Type: "network_probe", Algorithm: "ML-DSA-65"}
	rsaCert := AuditResult{Name: "Leaf Cert (example.test)", Type: "network_probe", Algorithm: "RSA", IsVulnerable: true}

	if secure, level := verdict([]AuditResult{classicalKex, pqCert}); secure || level == "SECURE" {
		t.Errorf("classical key exchange with a post-quantum certificate: secure=%v level=%s, want not secure", secure, level)
	}
	if secure, level := verdict([]AuditResult{hybridKex, rsaCert}); !secure || level != "SECURE" {
		t.Errorf("post-quantum key exchange: secure=%v level=%s, want secure", secure, level)
	}
	if secure, _ := verdict([]AuditResult{rsaCert}); secure {
		t.Error("no key exchange finding and a vulnerable certificate: want not secure")
	}
}
