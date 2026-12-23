package main

import (
	"encoding/json"
	"testing"
)

// Only positively post-quantum findings may be presented as quantum safe, and what is
// informational or was not assessed is not counted as vulnerable.
func TestPosture(t *testing.T) {
	garbage := AuditPEMCertificate("-----BEGIN CERTIFICATE-----\nnope", "broken.pem", "/x/broken.pem")
	hosts := AuditKnownHosts("h.example.com "+sshLine(sshEd), "known_hosts", "/x/known_hosts")
	cases := []struct {
		name          string
		f             AuditResult
		safe, counted bool
	}{
		{"unreadable file", garbage, false, false},
		{"remote host key", hosts[0], false, false},
		{"trust anchor", AuditResult{Type: "certificate", IsVulnerable: true, RiskLevel: "low", Status: "Trust Anchor (informational)"}, false, false},
		{"post-quantum trust anchor", AuditResult{Type: "certificate", RiskLevel: "secure", Status: "Trust Anchor (informational)"}, true, false},
		{"keystore not opened", keystoreFinding("PKCS#12 keystore", "PKCS#12", "a.p12", "/x/a.p12", ""), false, false},
		{"package with no rule match", createPkgAuditResult("libcurl3t64-gnutls", "8.14.1-1", "deb", ""), false, false},
		{"package needing review", AuditResult{Type: "package", RiskLevel: "medium", Status: "Needs Review — distro package may carry a backported fix"}, false, false},
		{"vulnerable package", AuditResult{Type: "package", IsVulnerable: true, RiskLevel: "high", Status: "Vulnerable (CVE-2023-6004)"}, false, true},
		{"hybrid key exchange", AuditResult{Type: "network_probe", RiskLevel: "low", Status: "Post-Quantum Secure"}, true, false},
		{"ML-DSA certificate", AuditResult{Type: "certificate", RiskLevel: "secure", Status: "Post-Quantum Ready"}, true, false},
		{"RSA key", AuditResult{Type: "private_key", IsVulnerable: true, RiskLevel: "high", Status: "Quantum Vulnerable"}, false, true},
	}
	isolateHome(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, err := GenerateCycloneDXCBOM([]AuditResult{c.f}, "h", "linux")
			if err != nil {
				t.Fatal(err)
			}
			var bom CycloneDXCBOM
			if err := json.Unmarshal(out, &bom); err != nil {
				t.Fatal(err)
			}
			if got := bom.Components[0].CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel > 0; got != c.safe {
				t.Errorf("exported as quantum safe = %v, want %v", got, c.safe)
			}
			rec, err := SaveScanResult("custom", "/x", 1, []AuditResult{c.f})
			if err != nil {
				t.Fatal(err)
			}
			if got := rec.VulnerableCount > 0; got != c.counted {
				t.Errorf("counted as vulnerable = %v, want %v", got, c.counted)
			}
		})
	}
	rec, err := SaveScanResult("custom", "/x", 1, []AuditResult{garbage})
	if err != nil || rec.RiskLevel != "unknown" {
		t.Errorf("scan with an unreadable file graded %q, want unknown (%v)", rec.RiskLevel, err)
	}
}
