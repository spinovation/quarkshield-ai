package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseUpstreamVersionOrder(t *testing.T) {
	// Each entry is strictly older than the next.
	for _, chain := range [][]string{
		{"1.0.2", "1.0.2k-fips", "1.0.2z", "1.0.2zg", "1.0.2zj", "1.1.0l", "1.1.1", "1.1.1t", "1.1.1w", "3.0.0", "3.0.1", "3.0.2-0ubuntu1.14", "3.0.12", "3.0.13-0ubuntu3.18", "3.1.0", "3.10.0"},
		{"8.5p1", "1:9.2p1-2+deb12u3", "9.3p1", "9.3p2", "9.7_p1-r4", "9.8p1", "9.9p2", "10.0p2"},
		{"2.8", "41.0.7", "42.0.3", "42.0.4", "42.0.10"},
	} {
		for i := 0; i+1 < len(chain); i++ {
			a, okA := parseUpstreamVersion(chain[i])
			b, okB := parseUpstreamVersion(chain[i+1])
			if !okA || !okB || a.compare(b) != -1 || b.compare(a) != 1 || a.compare(a) != 0 {
				t.Errorf("expected %q < %q", chain[i], chain[i+1])
			}
		}
	}
}

func TestCompareDistroVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1:9.6p1-3ubuntu13.20", "9.6p1-3ubuntu13.3", 1},
		{"9.6p1-3ubuntu13", "9.6p1-3ubuntu13.3", -1},
		{"41.0.7-4build3", "41.0.7-4ubuntu0.1", -1},
		{"8.7p1-38.el9", "8.7p1-38.el9_4.1", -1},
		{"3.0.13-1~deb12u1", "3.0.13-1", -1},
		{"1.01", "1.1", 0},
		{"", "", 0},
	} {
		if got := compareDistroVersions(c.a, c.b); got != c.want {
			t.Errorf("compareDistroVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestVersionRules(t *testing.T) {
	const none, review, vuln = verdictNoMatch, verdictNeedsReview, verdictVulnerable
	for _, c := range []struct {
		rule            versionRule
		version, distro string
		want            ruleVerdict
	}{
		// OpenSSL, upstream
		{ruleOpenSslPkcs12, "3.0.0", "", vuln},
		{ruleOpenSslPkcs12, "3.0.4", "", vuln}, // missed by the old substring list
		{ruleOpenSslPkcs12, "3.0.12", "", vuln},
		{ruleOpenSslPkcs12, "3.0.13", "", none},
		{ruleOpenSslPkcs12, "3.0.19", "", none},
		{ruleOpenSslPkcs12, "3.1.4", "", vuln},
		{ruleOpenSslPkcs12, "3.1.5", "", none},
		{ruleOpenSslPkcs12, "3.2.0", "", vuln},
		{ruleOpenSslPkcs12, "3.2.1", "", none},
		{ruleOpenSslPkcs12, "3.5.1", "", none},
		// OpenSSL, distro
		{ruleOpenSslPkcs12, "3.0.13", "3.0.13-0ubuntu3.18", none},
		{ruleOpenSslPkcs12, "3.0.2", "3.0.2-0ubuntu1.13", vuln},
		{ruleOpenSslPkcs12, "3.0.2", "3.0.2-0ubuntu1.14", none},
		{ruleOpenSslPkcs12, "3.0.11", "3.0.11-1~deb12u2", vuln},
		{ruleOpenSslPkcs12, "3.0.7", "3.0.7-27.el9", none},
		{ruleOpenSslPkcs12, "3.0.7", "3.0.7-18.el9_2", review},
		{ruleOpenSslPkcs12, "3.0.9", "3.0.9-2.fc38", review},
		// OpenSSH, upstream
		{ruleRegreSshion, "4.3p2", "", vuln},
		{ruleRegreSshion, "8.4p1", "", none},
		{ruleRegreSshion, "8.5p1", "", vuln},
		{ruleRegreSshion, "9.7p1", "", vuln},
		{ruleRegreSshion, "9.8p1", "", none},
		{ruleRegreSshion, "9.8", "", none},
		{ruleRegreSshion, "10.0p2", "", none},
		{ruleSshAgentPkcs11, "9.3p1", "", vuln},
		{ruleSshAgentPkcs11, "9.3p2", "", none},
		// OpenSSH, distro
		{ruleRegreSshion, "9.6p1", "1:9.6p1-3ubuntu13.20", none},
		{ruleRegreSshion, "9.6p1", "1:9.6p1-3ubuntu13.3", none},
		{ruleRegreSshion, "9.6p1", "1:9.6p1-3ubuntu13", vuln},
		{ruleRegreSshion, "9.2p1", "1:9.2p1-2+deb12u2", vuln},
		{ruleRegreSshion, "9.2p1", "1:9.2p1-2+deb12u3", none},
		{ruleRegreSshion, "8.7p1", "8.7p1-38.el9_4.1", none},
		{ruleRegreSshion, "8.7p1", "8.7p1-38.el9", review},
		{ruleRegreSshion, "8.7p1", "8.7p1-30.el9_2.4", none},
		{ruleRegreSshion, "9.6p1", "9.6p1-1.fc40.4", review},
		// curl
		{ruleCurlSocks5, "7.68.0", "", none},
		{ruleCurlSocks5, "7.69.0", "", vuln},
		{ruleCurlSocks5, "8.3.0", "", vuln},
		{ruleCurlSocks5, "8.4.0", "", none},
		{ruleCurlSocks5, "7.81.0", "7.81.0-1ubuntu1.20", none},
		{ruleCurlSocks5, "7.88.1", "7.88.1-10+deb12u3", vuln},
		// Python cryptography
		{rulePyPkcs12, "37.0.4", "", none},
		{rulePyPkcs12, "41.0.7", "", vuln},
		{rulePyPkcs12, "42.0.3", "", vuln},
		{rulePyPkcs12, "42.0.4", "", none},
		{rulePyPkcs12, "41.0.7", "41.0.7-4ubuntu0.4", none},
		{rulePyPkcs12, "41.0.7", "41.0.7-4build3", vuln},
		{rulePyRsaTiming, "3.4.8", "", vuln},
		{rulePyRsaTiming, "3.4.8", "3.4.8-1ubuntu2.2", none},
		// libssh
		{ruleLibsshProxy, "0.9.7", "", vuln},
		{ruleLibsshProxy, "0.9.8", "", none},
		{ruleLibsshProxy, "0.10.5", "", vuln},
		{ruleLibsshProxy, "0.10.6", "", none},
		{ruleLibsshProxy, "0.9.6", "0.9.6-2ubuntu0.22.04.3", none},
	} {
		if got := c.rule.assess(c.version, c.distro); got != c.want {
			t.Errorf("%s: assess(%q, %q) = %d, want %d", c.rule.cve, c.version, c.distro, got, c.want)
		}
	}
}

func TestMalformedVersionsDoNotMatch(t *testing.T) {
	rules := []versionRule{ruleOpenSslX400, ruleOpenSslPkcs12, ruleRegreSshion, ruleSshAgentPkcs11, ruleCurlSocks5, rulePyPkcs12, rulePyRsaTiming, ruleLibsshProxy}
	for _, v := range []string{"", " ", "Installed", "latest", "3", ".", "..", "3.", ":", "1:", "p1", "-1.2", "99999999999999999999999.0.1", "\x00\xff", "~", "é.1"} {
		for _, r := range rules {
			if got := r.assess(v, v); got != verdictNoMatch {
				t.Errorf("%s: assess(%q) = %d, want no match", r.cve, v, got)
			}
		}
		compareDistroVersions(v, "9.6p1-3ubuntu13.3")
		compareDistroVersions("9.6p1-3ubuntu13.3", v)
		parseSshBanner(v)
		for _, name := range []string{"openssl", "openssh-server", "curl", "libssh-4"} {
			if res := createPkgAuditResult(name, v, "deb", "/x"); res.IsVulnerable {
				t.Errorf("%s %q reported vulnerable: %s", name, v, res.Status)
			}
		}
	}
}

func TestParseSshBanner(t *testing.T) {
	for banner, want := range map[string][2]string{
		"OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024": {"9.6p1", "9.6p1-3ubuntu13.20"},
		"OpenSSH_9.2p1 Debian-2+deb12u3, OpenSSL 3.0.13 30 Jan 2024":    {"9.2p1", "9.2p1-2+deb12u3"},
		"OpenSSH_8.7p1, OpenSSL 3.0.7 1 Nov 2022":                       {"8.7p1", ""},
		"OpenSSH_9.8p1, LibreSSL 3.3.6":                                 {"9.8p1", ""},
		"OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2":                     {"9.5p1", ""},
		"OpenSSH (Installed)":                                           {"", ""},
	} {
		if v, d := parseSshBanner(banner); v != want[0] || d != want[1] {
			t.Errorf("parseSshBanner(%q) = %q, %q, want %q", banner, v, d, want)
		}
	}
}

// The patched Linux Mint 22.2 packages from the report, through both the binary and the
// package-manager paths, which must agree.
func TestPatchedMintPackagesAreNotVulnerable(t *testing.T) {
	check := func(what string, res AuditResult) {
		t.Helper()
		if res.IsVulnerable || res.RiskLevel == "high" || res.RiskLevel == "critical" || res.CveID == "CVE-2024-6387" {
			t.Errorf("%s: vulnerable=%v risk=%s status=%q", what, res.IsVulnerable, res.RiskLevel, res.Status)
		}
	}
	var res AuditResult
	if applyOpenSslRules(&res, "x", "3.0.13", "3.0.13-0ubuntu3.18") {
		t.Errorf("openssl matched a rule: %q", res.Status)
	}
	if applyPythonCryptoRules(&res, "x", "41.0.7", "41.0.7-4ubuntu0.4") {
		t.Errorf("cryptography matched a rule: %q", res.Status)
	}
	banner := "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024"
	version, distro := parseSshBanner(banner)
	res = AuditResult{}
	applyOpenSshFindings(&res, banner, version, distro)
	check("ssh -V", res)
	check("dpkg openssl", createPkgAuditResult("openssl", "3.0.13-0ubuntu3.18", "deb", "/x"))
	check("dpkg openssh-server", createPkgAuditResult("openssh-server", "1:9.6p1-3ubuntu13.20", "deb", "/x"))
}

func TestCreatePkgAuditResultRules(t *testing.T) {
	for _, c := range []struct{ name, version, ecosystem, risk, cve string }{
		{"openssl", "3.0.12", "brew", "high", "CVE-2024-0727"},
		{"openssl@3", "3.0.13", "brew", "secure", "None"},
		{"OpenSSL 3.0.12 (64-bit)", "3.0.12", "winget", "high", "CVE-2024-0727"},
		{"openssl@1.1", "1.1.1k", "brew", "critical", "CVE-2023-0286"},
		{"openssl@1.1", "1.1.1w", "brew", "critical", "CVE-2024-0727"},
		{"openssl", "1.1.0l", "brew", "critical", "CVE-2023-0286"},
		{"openssl-libs", "1.1.1k-14.el8_10", "rpm", "medium", "None"},
		{"libcrypt-openssl-rsa-perl", "1.1.11-1", "deb", "secure", "None"},
		{"openssh", "9.7p1", "brew", "critical", "CVE-2024-6387"},
		{"openssh", "8.4p1", "brew", "high", "CVE-2023-38408"},
		{"openssh-server", "9.6p1-1.fc40.4", "rpm", "medium", "None"},
		{"curl", "8.3.0", "brew", "critical", "CVE-2023-38545"},
		{"libssh-4", "0.9.8-0+deb11u1", "deb", "secure", "None"},
		{"libssh", "0.10.5", "brew", "high", "CVE-2023-6004"},
		{"libssh2-1", "0.9.0-1", "deb", "secure", "None"},
	} {
		res := createPkgAuditResult(c.name, c.version, c.ecosystem, "/x")
		if res.RiskLevel != c.risk || res.CveID != c.cve || res.IsVulnerable != (c.risk == "high" || c.risk == "critical") {
			t.Errorf("%s %s (%s): vulnerable=%v risk=%s cve=%s status=%q", c.name, c.version, c.ecosystem, res.IsVulnerable, res.RiskLevel, res.CveID, res.Status)
		}
		if c.risk == "medium" && !strings.HasPrefix(res.Status, "Needs Review") {
			t.Errorf("%s %s: status %q, want Needs Review", c.name, c.version, res.Status)
		}
	}
}

func TestAxiosManifestVersions(t *testing.T) {
	for spec, want := range map[string]string{
		"^0.27.2": "CVE-2023-45857",
		"0.28.0":  "None",
		"1.5.1":   "CVE-2023-45857",
		"1.6.0":   "CVE-2024-39338",
		"^1.7.3":  "CVE-2024-39338",
		"1.7.4":   "None",
		"^1.15.0": "None", // sorted before "1.7.4" as a string
		"latest":  "None",
	} {
		path := filepath.Join(t.TempDir(), "package.json")
		if err := os.WriteFile(path, []byte(`{"dependencies":{"axios":"`+spec+`"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		found := parseManifestForCryptoDependencies(path, "package.json")
		if len(found) != 1 || found[0].CveID != want || found[0].IsVulnerable != (want != "None") {
			t.Errorf("axios %s: got %+v, want %s", spec, found, want)
		}
	}
}

func TestPackageOwnerParsing(t *testing.T) {
	const path = "/usr/bin/ssh"
	for out, want := range map[string]string{
		"openssh-client: /usr/bin/ssh\n":                                           "openssh-client",
		"libssl3t64:amd64: /usr/bin/ssh\n":                                         "libssl3t64:amd64",
		"diversion by foo from: /usr/bin/ssh\nopenssh-client, bar: /usr/bin/ssh\n": "openssh-client",
		"": "",
	} {
		if got := dpkgOwner(out, path); got != want {
			t.Errorf("dpkgOwner(%q) = %q, want %q", out, got, want)
		}
	}
	if got := apkOwnerVersion("/usr/bin/ssh is owned by openssh-client-default-9.7_p1-r4\n"); got != "9.7_p1-r4" {
		t.Errorf("apkOwnerVersion = %q", got)
	}
}
