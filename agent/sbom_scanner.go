package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// SbomComponentMetadata holds detailed SBOM attributes for telemetry & CycloneDX export
type SbomComponentMetadata struct {
	Ecosystem      string   `json:"ecosystem"` // "os_pkg", "npm", "pypi", "golang"
	Version        string   `json:"version"`
	License        string   `json:"license"`
	CveList        []string `json:"cveList"`
	RemediationCmd string   `json:"remediationCmd"`
}

// collectSbomFindings runs the OS-package / SBOM audit for headless (CLI/daemon)
// fleet syncs and returns its "package" findings (ecosystem os_pkg/deb/rpm/apk/brew).
// It is best-effort: SBOM collection must never block or fail a crypto telemetry
// sync, so any audit error (including cancellation) still yields whatever packages
// were gathered. A nil progress callback keeps it silent in non-GUI contexts.
//
// This is what lets CLI-enrolled headless servers (which only call RunScan for the
// crypto-file audit) contribute OS packages — e.g. openssh-server, nginx,
// postgresql — so the server can classify them as servers and draw R8 service nodes
// in the Threat & Risk Graph.
func collectSbomFindings() []AuditResult {
	findings, _, _ := RunSbomScanWithProgress(context.Background(), nil)
	return findings
}

// RunSbomScanWithProgress audits workstation software packages, runtimes, and dependencies for CVEs and PQC agility
func RunSbomScanWithProgress(ctx context.Context, onProgress func(currentPath string, scannedCount int, foundCount int)) ([]AuditResult, int, error) {
	var findings []AuditResult
	scannedCount := 0
	lastReport := time.Now()

	reportProgress := func(msg string) {
		scannedCount++
		if onProgress != nil && time.Since(lastReport) > 60*time.Millisecond {
			onProgress(msg, scannedCount, len(findings))
			lastReport = time.Now()
		}
	}

	// 1. Audit OpenSSL
	if ctx != nil && ctx.Err() != nil {
		return findings, scannedCount, ctx.Err()
	}
	reportProgress("Auditing OpenSSL cryptographic library & runtime...")
	if res, ok := auditOpenSslPackage(); ok {
		findings = append(findings, res)
	}

	// 2. Audit OpenSSH
	if ctx != nil && ctx.Err() != nil {
		return findings, scannedCount, ctx.Err()
	}
	reportProgress("Auditing OpenSSH client & server key exchange suites...")
	if res, ok := auditOpenSshPackage(); ok {
		findings = append(findings, res)
	}

	// 3. Audit cURL
	if ctx != nil && ctx.Err() != nil {
		return findings, scannedCount, ctx.Err()
	}
	reportProgress("Auditing cURL network transport & TLS backends...")
	if res, ok := auditCurlPackage(); ok {
		findings = append(findings, res)
	}

	// 4. Audit Git
	if ctx != nil && ctx.Err() != nil {
		return findings, scannedCount, ctx.Err()
	}
	reportProgress("Auditing Git cryptographic transport & signing...")
	if res, ok := auditGitPackage(); ok {
		findings = append(findings, res)
	}

	// 5. Audit Python Cryptography
	if ctx != nil && ctx.Err() != nil {
		return findings, scannedCount, ctx.Err()
	}
	reportProgress("Auditing Python cryptography runtimes & modules...")
	if res, ok := auditPythonCrypto(); ok {
		findings = append(findings, res)
	}

	// 6. Audit System Package Managers (Homebrew on macOS, dpkg/rpm on Linux, Program Files on Windows)
	if ctx != nil && ctx.Err() != nil {
		return findings, scannedCount, ctx.Err()
	}
	reportProgress("Auditing system package manager manifests...")
	pkgFindings := auditSystemPackageManagerPackages(ctx, reportProgress)
	findings = append(findings, pkgFindings...)

	// 7. Audit Project / Repository Manifests (package.json, requirements.txt, go.mod)
	if ctx != nil && ctx.Err() != nil {
		return findings, scannedCount, ctx.Err()
	}
	reportProgress("Auditing project dependencies (package.json, requirements.txt, go.mod)...")
	manifestFindings := auditProjectManifests(ctx, reportProgress)
	findings = append(findings, manifestFindings...)

	if onProgress != nil {
		onProgress("Software Bill of Materials (SBOM) audit complete.", scannedCount, len(findings))
	}

	return findings, scannedCount, nil
}

// -----------------------------------------------------------------------------
// Component Auditing Implementations
// -----------------------------------------------------------------------------

func auditOpenSslPackage() (AuditResult, bool) {
	binPath := findExecutable("openssl", []string{
		"/opt/homebrew/bin/openssl",
		"/usr/local/bin/openssl",
		"/usr/bin/openssl",
		"C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe",
		"C:\\Program Files (x86)\\OpenSSL-Win32\\bin\\openssl.exe",
		"C:\\Program Files\\Git\\usr\\bin\\openssl.exe",
		"C:\\tools\\openssl\\bin\\openssl.exe",
		"C:\\vcpkg\\installed\\x64-windows\\tools\\openssl\\openssl.exe",
	})
	if binPath == "" {
		return AuditResult{}, false
	}

	out, err := exec.Command(binPath, "version").CombinedOutput()
	versionStr := strings.TrimSpace(string(out))
	if err != nil || versionStr == "" {
		versionStr = "OpenSSL 3.0 (Installed)"
	}

	cleanVer := "3.0.0"
	if m := regexp.MustCompile(`OpenSSL\s+([0-9]+\.[0-9]+[0-9a-zA-Z\.\-]*)`).FindStringSubmatch(versionStr); len(m) >= 2 {
		cleanVer = m[1]
	}

	res := AuditResult{
		ID:        "pkg-openssl",
		Type:      "package",
		Name:      "openssl",
		Path:      binPath,
		Version:   cleanVer,
		Ecosystem: "system",
		Purl:      fmt.Sprintf("pkg:generic/openssl@%s", cleanVer),
		Algorithm: "TLS 1.3 / AES-256-GCM / SHA-256 / Classical RSA-ECC",
	}

	// Matched on the reported version only: LibreSSL and a failed run carry none.
	version := ""
	if m := regexp.MustCompile(`OpenSSL\s+([0-9]+\.[0-9]+\.[0-9]+[a-z]*)`).FindStringSubmatch(versionStr); len(m) >= 2 {
		version = m[1]
	}
	if !applyOpenSslRules(&res, versionStr, version, distroPackageVersion(binPath)) {
		res.IsVulnerable = false
		res.RiskLevel = "secure"
		res.Status = "OpenSSL 3.x (provider architecture)"
		res.CveID = "None"
		res.Cvss = 0.0
		res.CveDetails = "No built-in known-vulnerable version rule matched. This is not a live NVD or CISA KEV lookup."
		res.QuantumThreat = "PQC algorithms not verified on this install"
		res.Description = fmt.Sprintf("%s. Modern OpenSSL 3.x cryptographic architecture with provider agility.", versionStr)
		res.Recommendation = "Maintain OpenSSL 3.x updates. For ML-KEM and ML-DSA use OpenSSL 3.5+ or add a post-quantum provider."
		res.Explainer = "OpenSSL 3.x supports pluggable providers. ML-KEM and ML-DSA need OpenSSL 3.5+ or an added provider; this scan did not test whether they are available."
		res.ComplianceViolations = []string{}
	}

	return res, true
}

func auditOpenSshPackage() (AuditResult, bool) {
	binPath := findExecutable("ssh", []string{
		"/usr/bin/ssh",
		"/usr/local/bin/ssh",
		"/opt/homebrew/bin/ssh",
		"C:\\Windows\\System32\\OpenSSH\\ssh.exe",
		"C:\\Program Files\\OpenSSH\\ssh.exe",
		"C:\\Program Files\\OpenSSH-Win64\\ssh.exe",
		"C:\\Program Files\\Git\\usr\\bin\\ssh.exe",
	})
	if binPath == "" {
		return AuditResult{}, false
	}

	cmd := exec.Command(binPath, "-V")
	out, _ := cmd.CombinedOutput()
	versionStr := strings.TrimSpace(string(out))
	if versionStr == "" {
		versionStr = "OpenSSH (Installed)"
	}

	cleanVer := "9.8p1"
	if m := regexp.MustCompile(`OpenSSH_([0-9a-zA-Z\.\_\-]+)`).FindStringSubmatch(versionStr); len(m) >= 2 {
		cleanVer = m[1]
	}

	res := AuditResult{
		ID:        "pkg-openssh",
		Type:      "package",
		Name:      "openssh",
		Path:      binPath,
		Version:   cleanVer,
		Ecosystem: "system",
		Purl:      fmt.Sprintf("pkg:generic/openssh@%s", cleanVer),
		Algorithm: "SSH-2.0 / sntrup761x25519-sha512 / mlkem768x25519-sha256",
	}

	version, distroVer := parseSshBanner(versionStr)
	if v := distroPackageVersion(binPath); v != "" {
		distroVer = v
	}
	applyOpenSshFindings(&res, versionStr, version, distroVer)

	return res, true
}

// parseSshBanner splits `ssh -V` output into the OpenSSH version and, when the build
// names its distro ("OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"), the full package version.
func parseSshBanner(banner string) (version, distroVersion string) {
	m := regexp.MustCompile(`OpenSSH_(?:for_Windows_)?([0-9]+\.[0-9]+[0-9a-z.]*)(?: [A-Za-z]+-([^\s,]+))?`).FindStringSubmatch(banner)
	if m == nil {
		return "", ""
	}
	if m[2] != "" {
		distroVersion = m[1] + "-" + m[2]
	}
	return m[1], distroVersion
}

func applyOpenSshFindings(res *AuditResult, versionStr, version, distroVer string) {
	if applyOpenSshRules(res, versionStr, version, distroVer) {
		return
	}
	// Hybrid key exchange is on by default since 9.0. The Windows port is not assumed to match.
	if versionAtLeast(version, "9.0") && !strings.Contains(versionStr, "OpenSSH_for_Windows") {
		res.IsVulnerable = false
		res.RiskLevel = "secure"
		res.Status = "Hybrid PQ key exchange supported by this version"
		res.CveID = "None"
		res.Cvss = 0.0
		res.CveDetails = "No built-in known-vulnerable version rule matched. This is not a live NVD or CISA KEV lookup."
		res.QuantumThreat = "Negotiated key exchange not observed"
		res.Description = fmt.Sprintf("%s. This OpenSSH version supports hybrid post-quantum key exchange; the configuration and negotiated sessions were not inspected.", versionStr)
		res.Recommendation = "Keep OpenSSH current. Verify KexAlgorithms offers sntrup761x25519-sha512 or, from OpenSSH 9.9, mlkem768x25519-sha256."
		res.Explainer = "OpenSSH offers sntrup761x25519 hybrid key exchange by default since 9.0 and adds mlkem768x25519 in 9.9. Host and user keys remain classical."
		res.ComplianceViolations = []string{}
	} else {
		res.IsVulnerable = true
		res.RiskLevel = "medium"
		res.Status = "Classical SSH Configuration"
		res.CveID = "None"
		res.Cvss = 0.0
		res.CveDetails = "No built-in known-vulnerable version rule matched. This is not a live NVD or CISA KEV lookup."
		res.QuantumThreat = "Harvest Now Decrypt Later (HNDL)"
		res.Description = fmt.Sprintf("%s. Supports classical Diffie-Hellman and ECDH key exchanges.", versionStr)
		res.Recommendation = "Upgrade to OpenSSH 9.8+ and configure hybrid PQC KEX."
		res.Explainer = "SSH traffic negotiated over classical ECDH can be harvested and decrypted retrospectively."
		res.ComplianceViolations = []string{"CNSA 2.0"}
	}
}

func auditCurlPackage() (AuditResult, bool) {
	binPath := findExecutable("curl", []string{
		"/usr/bin/curl",
		"/usr/local/bin/curl",
		"/opt/homebrew/bin/curl",
		"C:\\Windows\\System32\\curl.exe",
		"C:\\Program Files\\cURL\\bin\\curl.exe",
		"C:\\Program Files\\Git\\mingw64\\bin\\curl.exe",
	})
	if binPath == "" {
		return AuditResult{}, false
	}

	out, err := exec.Command(binPath, "--version").CombinedOutput()
	lines := strings.Split(string(out), "\n")
	firstLine := ""
	if len(lines) > 0 {
		firstLine = strings.TrimSpace(lines[0])
	}
	if err != nil || firstLine == "" {
		firstLine = "curl 8.x (Installed)"
	}

	cleanVer := "8.7.1"
	if m := regexp.MustCompile(`curl\s+([0-9]+\.[0-9]+[0-9\.]*)`).FindStringSubmatch(firstLine); len(m) >= 2 {
		cleanVer = m[1]
	}

	res := AuditResult{
		ID:        "pkg-curl",
		Type:      "package",
		Name:      "curl",
		Path:      binPath,
		Version:   cleanVer,
		Ecosystem: "system",
		Purl:      fmt.Sprintf("pkg:generic/curl@%s", cleanVer),
		Algorithm: "TLS 1.3 / HTTPS Network Transport",
	}

	version := ""
	if m := regexp.MustCompile(`curl ([0-9]+\.[0-9]+[0-9.]*)`).FindStringSubmatch(firstLine); m != nil {
		version = m[1]
	}
	if !applyCurlRules(&res, firstLine, version, distroPackageVersion(binPath)) {
		res.IsVulnerable = false
		res.RiskLevel = "secure"
		res.Status = ternary(versionAtLeast(version, "8.4.0"), "Patched Transport (curl 8.4+)", "Installed (no rule match)")
		res.CveID = "None"
		res.Cvss = 0.0
		res.CveDetails = "No built-in known-vulnerable version rule matched. This is not a live NVD or CISA KEV lookup."
		res.QuantumThreat = "PQC key exchange not verified"
		res.Description = fmt.Sprintf("%s. Network transport library.", firstLine)
		res.Recommendation = "Maintain curl updates. Ensure HTTPS endpoints negotiate TLS 1.3."
		res.Explainer = "cURL client with no match in the built-in known-vulnerable version rules."
		res.ComplianceViolations = []string{}
	}

	return res, true
}

func auditGitPackage() (AuditResult, bool) {
	binPath := findExecutable("git", []string{
		"/usr/bin/git",
		"/usr/local/bin/git",
		"/opt/homebrew/bin/git",
		"C:\\Program Files\\Git\\cmd\\git.exe",
		"C:\\Program Files\\Git\\bin\\git.exe",
		"C:\\Program Files (x86)\\Git\\cmd\\git.exe",
	})
	if binPath == "" {
		return AuditResult{}, false
	}

	out, _ := exec.Command(binPath, "--version").CombinedOutput()
	versionStr := strings.TrimSpace(string(out))
	if versionStr == "" {
		versionStr = "git (Installed)"
	}

	cleanVer := "2.50.1"
	if m := regexp.MustCompile(`git version\s+([0-9]+\.[0-9]+[0-9\.]*)`).FindStringSubmatch(versionStr); len(m) >= 2 {
		cleanVer = m[1]
	}

	res := AuditResult{
		ID:        "pkg-git",
		Type:      "package",
		Name:      "git",
		Path:      binPath,
		Version:   cleanVer,
		Ecosystem: "system",
		Purl:      fmt.Sprintf("pkg:generic/git@%s", cleanVer),
		Algorithm: "SHA-1 / SHA-256 / SSH Commit Signing",
	}

	res.IsVulnerable = false
	res.RiskLevel = "secure"
	res.Status = "Installed (no rule match)"
	res.CveID = "None"
	res.Cvss = 0.0
	res.CveDetails = "No built-in known-vulnerable version rule matched. This is not a live NVD or CISA KEV lookup."
	res.QuantumThreat = "SHA-1 to SHA-256 Transition"
	res.Description = fmt.Sprintf("%s. Source control engine supporting SSH signing and SHA-256 object formats.", versionStr)
	res.Recommendation = "Keep Git current. SSH commit signatures use classical keys (RSA, ECDSA, Ed25519); none is quantum-safe, and OpenSSH has no post-quantum signature key type yet."
	res.Explainer = "Git supports SSH commit signing and SHA-256 object formats. Neither makes commit signatures post-quantum."
	res.ComplianceViolations = []string{}

	return res, true
}

func auditPythonCrypto() (AuditResult, bool) {
	pyBin := findExecutable("python3", []string{
		"/usr/bin/python3",
		"/usr/local/bin/python3",
		"/opt/homebrew/bin/python3",
		"C:\\Python312\\python.exe",
		"C:\\Python311\\python.exe",
		"C:\\Python310\\python.exe",
		"C:\\Program Files\\Python312\\python.exe",
		"C:\\Program Files\\Python311\\python.exe",
		"C:\\Program Files\\Python310\\python.exe",
	})
	if pyBin == "" {
		pyBin = findExecutable("python", []string{
			"C:\\Python312\\python.exe",
			"C:\\Python311\\python.exe",
			"C:\\Program Files\\Python312\\python.exe",
		})
	}
	if pyBin == "" {
		pyBin = findExecutable("py", nil)
	}
	if pyBin == "" {
		return AuditResult{}, false
	}

	out, err := exec.Command(pyBin, "-c", "import cryptography; print(cryptography.__version__); print(cryptography.__file__)").Output()
	if err != nil || len(out) == 0 {
		return AuditResult{}, false
	}
	ver, modulePath, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	ver, modulePath = strings.TrimSpace(ver), strings.TrimSpace(modulePath)

	res := AuditResult{
		ID:        "pkg-python-cryptography",
		Type:      "package",
		Name:      "cryptography (Python)",
		Path:      pyBin,
		Version:   ver,
		Ecosystem: "pypi",
		Purl:      fmt.Sprintf("pkg:pypi/cryptography@%s", ver),
		Algorithm: "PyCA / OpenSSL Backend / Classical & Hybrid",
	}

	label := fmt.Sprintf("Python cryptography %s", ver)
	if !applyPythonCryptoRules(&res, label, ver, distroPackageVersion(modulePath)) {
		res.IsVulnerable = false
		res.RiskLevel = "secure"
		res.Status = ternary(versionAtLeast(ver, "42.0.4"), "Current (PyCA 42+)", "Installed (no rule match)")
		res.CveID = "None"
		res.Cvss = 0.0
		res.CveDetails = "No built-in known-vulnerable version rule matched. This is not a live NVD or CISA KEV lookup."
		res.QuantumThreat = "PQC support not verified"
		res.Description = fmt.Sprintf("%s. Cryptographic primitives with an OpenSSL binding.", label)
		res.Recommendation = "Maintain Python cryptography package updates."
		res.Explainer = "Python cryptography runtime with no match in the built-in known-vulnerable version rules."
		res.ComplianceViolations = []string{}
	}

	return res, true
}

// -----------------------------------------------------------------------------
// Package Manager & Manifest Auditing
// -----------------------------------------------------------------------------

func auditSystemPackageManagerPackages(ctx context.Context, reportProgress func(string)) []AuditResult {
	var results []AuditResult

	if runtime.GOOS == "darwin" {
		// Audit Homebrew installed packages
		brewBin := findExecutable("brew", []string{"/opt/homebrew/bin/brew", "/usr/local/bin/brew"})
		if brewBin != "" {
			reportProgress("Auditing Homebrew packages (brew list --versions)...")
			out, err := exec.Command(brewBin, "list", "--versions").CombinedOutput()
			if err == nil {
				scanner := bufio.NewScanner(strings.NewReader(string(out)))
				for scanner.Scan() {
					line := strings.TrimSpace(scanner.Text())
					parts := strings.Fields(line)
					if len(parts) >= 2 {
						pkgName := parts[0]
						pkgVer := parts[1]
						if isRelevantCryptoPkg(pkgName) || isServerServicePkg(pkgName) {
							results = append(results, createPkgAuditResult(pkgName, pkgVer, "brew", "/opt/homebrew/Cellar/"+pkgName))
						}
					}
				}
			}
		}
	} else if runtime.GOOS == "linux" {
		reportProgress("Auditing Linux system package manager manifests...")
		seenPkgs := make(map[string]bool)

		// 1. Audit dpkg (Debian / Ubuntu / Mint)
		dpkgBin := findExecutable("dpkg-query", []string{"/usr/bin/dpkg-query", "/bin/dpkg-query"})
		if dpkgBin != "" {
			reportProgress("Auditing Debian/Ubuntu packages (dpkg-query)...")
			out, err := exec.Command(dpkgBin, "-W", "-f=${Package} ${Version}\n").CombinedOutput()
			if err == nil {
				scanner := bufio.NewScanner(strings.NewReader(string(out)))
				for scanner.Scan() {
					parts := strings.Fields(scanner.Text())
					if len(parts) >= 2 {
						pkgName := parts[0]
						pkgVer := parts[1]
						if (isRelevantCryptoPkg(pkgName) || isServerServicePkg(pkgName)) && !seenPkgs[pkgName] {
							seenPkgs[pkgName] = true
							results = append(results, createPkgAuditResult(pkgName, pkgVer, "deb", "/var/lib/dpkg/info/"+pkgName))
						}
					}
				}
			}
		}

		// 2. Audit rpm (RHEL / CentOS / Fedora / Rocky / Alma / Amazon Linux / SUSE)
		rpmBin := findExecutable("rpm", []string{"/usr/bin/rpm", "/bin/rpm"})
		if rpmBin != "" {
			reportProgress("Auditing RedHat/CentOS/Fedora RPM packages (rpm -qa)...")
			out, err := exec.Command(rpmBin, "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n").CombinedOutput()
			if err == nil {
				scanner := bufio.NewScanner(strings.NewReader(string(out)))
				for scanner.Scan() {
					parts := strings.Fields(scanner.Text())
					if len(parts) >= 2 {
						pkgName := parts[0]
						pkgVer := parts[1]
						if (isRelevantCryptoPkg(pkgName) || isServerServicePkg(pkgName)) && !seenPkgs[pkgName] {
							seenPkgs[pkgName] = true
							results = append(results, createPkgAuditResult(pkgName, pkgVer, "rpm", "/var/lib/rpm"))
						}
					}
				}
			}
		}

		// 3. Audit apk (Alpine Linux)
		apkBin := findExecutable("apk", []string{"/sbin/apk", "/usr/bin/apk"})
		if apkBin != "" {
			reportProgress("Auditing Alpine Linux packages (apk info -v)...")
			out, err := exec.Command(apkBin, "info", "-v").CombinedOutput()
			if err == nil {
				scanner := bufio.NewScanner(strings.NewReader(string(out)))
				for scanner.Scan() {
					line := strings.TrimSpace(scanner.Text())
					lastDash := strings.LastIndex(line, "-")
					if lastDash > 0 {
						secondLastDash := strings.LastIndex(line[:lastDash], "-")
						if secondLastDash > 0 {
							pkgName := line[:secondLastDash]
							pkgVer := line[secondLastDash+1:]
							if (isRelevantCryptoPkg(pkgName) || isServerServicePkg(pkgName)) && !seenPkgs[pkgName] {
								seenPkgs[pkgName] = true
								results = append(results, createPkgAuditResult(pkgName, pkgVer, "apk", "/etc/apk"))
							}
						}
					}
				}
			}
		}

		// 4. Audit pacman (Arch Linux / Manjaro)
		pacmanBin := findExecutable("pacman", []string{"/usr/bin/pacman", "/bin/pacman"})
		if pacmanBin != "" {
			reportProgress("Auditing Arch Linux packages (pacman -Q)...")
			out, err := exec.Command(pacmanBin, "-Q").CombinedOutput()
			if err == nil {
				scanner := bufio.NewScanner(strings.NewReader(string(out)))
				for scanner.Scan() {
					parts := strings.Fields(scanner.Text())
					if len(parts) >= 2 {
						pkgName := parts[0]
						pkgVer := parts[1]
						if (isRelevantCryptoPkg(pkgName) || isServerServicePkg(pkgName)) && !seenPkgs[pkgName] {
							seenPkgs[pkgName] = true
							results = append(results, createPkgAuditResult(pkgName, pkgVer, "os_pkg", "/var/lib/pacman"))
						}
					}
				}
			}
		}

		// 5. Audit Common Linux Security Software Binaries
		linuxSecurityBins := []string{
			"/usr/bin/gpg",
			"/usr/bin/gpg2",
			"/usr/sbin/openvpn",
			"/usr/bin/openvpn",
			"/usr/bin/wg",
			"/usr/sbin/swanctl",
			"/usr/sbin/ipsec",
			"/usr/bin/certbot",
			"/usr/bin/node",
			"/usr/bin/go",
			"/usr/bin/docker",
		}
		for _, binPath := range linuxSecurityBins {
			if fi, err := os.Stat(binPath); err == nil && !fi.IsDir() {
				name := filepath.Base(binPath)
				if !seenPkgs[name] {
					seenPkgs[name] = true
					results = append(results, createPkgAuditResult(name, "Installed", "os_pkg", binPath))
				}
			}
		}
	} else if runtime.GOOS == "windows" {
		reportProgress("Auditing Windows application runtimes & registry...")
		seenPkgs := make(map[string]bool)

		// 1. Audit Registry Installed Applications via PowerShell
		psScript := `Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*, HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and ($_.DisplayName -match '(?i)OpenSSL|PuTTY|WireGuard|OpenVPN|GnuPG|Python|Node\.js|Git|Docker|Go Programming|WinSCP|7-Zip') } | Select-Object -Unique DisplayName, DisplayVersion, InstallLocation | ForEach-Object { "$($_.DisplayName)|$($_.DisplayVersion)|$($_.InstallLocation)" }`
		cmd := exec.Command(winPowerShell(), "-NoProfile", "-NonInteractive", "-Command", psScript)
		hideConsole(cmd)
		if out, err := cmd.Output(); err == nil {
			lines := strings.Split(string(out), "\n")
			for _, line := range lines {
				line = strings.TrimSpace(line)
				if line == "" || !strings.Contains(line, "|") {
					continue
				}
				parts := strings.Split(line, "|")
				dispName := strings.TrimSpace(parts[0])
				dispVer := "Installed"
				if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
					dispVer = strings.TrimSpace(parts[1])
				}
				loc := "Windows Registry"
				if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
					loc = strings.TrimSpace(parts[2])
				}
				key := strings.ToLower(dispName)
				if !seenPkgs[key] {
					seenPkgs[key] = true
					results = append(results, createPkgAuditResult(dispName, dispVer, "winget", loc))
				}
			}
		}

		// 2. Direct Program Files Inspection fallback & supplement
		programPaths := []string{
			"C:\\Program Files\\PuTTY\\putty.exe",
			"C:\\Program Files (x86)\\PuTTY\\putty.exe",
			"C:\\Program Files\\WireGuard\\wireguard.exe",
			"C:\\Program Files (x86)\\GnuPG\\bin\\gpg.exe",
			"C:\\Program Files\\GnuPG\\bin\\gpg.exe",
			"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe",
			"C:\\Program Files (x86)\\OpenVPN\\bin\\openvpn.exe",
			"C:\\Program Files (x86)\\WinSCP\\WinSCP.exe",
			"C:\\Program Files\\WinSCP\\WinSCP.exe",
			"C:\\Program Files\\nodejs\\node.exe",
			"C:\\Program Files\\Go\\bin\\go.exe",
			"C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe",
			"C:\\Program Files\\PowerShell\\7\\pwsh.exe",
			"C:\\Program Files\\7-Zip\\7z.exe",
		}
		for _, p := range programPaths {
			if _, err := os.Stat(p); err == nil {
				base := filepath.Base(p)
				name := strings.TrimSuffix(base, ".exe")
				key := strings.ToLower(name)
				if !seenPkgs[key] {
					seenPkgs[key] = true
					results = append(results, createPkgAuditResult(name, "Installed", "os_pkg", p))
				}
			}
		}
	}

	return results
}

func auditProjectManifests(ctx context.Context, reportProgress func(string)) []AuditResult {
	var results []AuditResult
	homeDir, _ := os.UserHomeDir()
	curDir, _ := os.Getwd()

	searchRoots := []string{curDir}
	if homeDir != "" && homeDir != curDir {
		// Include common project folders
		for _, sub := range []string{"Projects", "Developer", "Code", "workspace", "src"} {
			p := filepath.Join(homeDir, sub)
			if fi, err := os.Stat(p); err == nil && fi.IsDir() {
				searchRoots = append(searchRoots, p)
			}
		}
	}

	manifestFiles := []string{"package.json", "go.mod", "requirements.txt"}
	visitedManifests := make(map[string]bool)

	for _, root := range searchRoots {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if ctx != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				return nil
			}
			if d.IsDir() {
				name := strings.ToLower(d.Name())
				if name == "node_modules" || name == ".git" || name == "dist" || name == "vendor" || name == "build" {
					return filepath.SkipDir
				}
				// Cap recursion depth to 4 levels for speed
				rel, _ := filepath.Rel(root, path)
				if strings.Count(rel, string(os.PathSeparator)) > 4 {
					return filepath.SkipDir
				}
				return nil
			}

			fileName := d.Name()
			for _, m := range manifestFiles {
				if fileName == m && !visitedManifests[path] {
					visitedManifests[path] = true
					reportProgress(fmt.Sprintf("Inspecting manifest: %s...", path))
					findings := parseManifestForCryptoDependencies(path, fileName)
					results = append(results, findings...)
					break
				}
			}

			// Limit total parsed manifests to 20 for rapid endpoint responsiveness
			if len(visitedManifests) >= 20 {
				return filepath.SkipDir
			}
			return nil
		})
	}

	return results
}

func parseManifestForCryptoDependencies(filePath, fileName string) []AuditResult {
	var findings []AuditResult
	data, ok := readScanFile(filePath)
	if !ok {
		return findings
	}

	content := string(data)

	if fileName == "package.json" {
		var pkgJson struct {
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
		}
		if err := json.Unmarshal(data, &pkgJson); err == nil {
			allDeps := make(map[string]string)
			for k, v := range pkgJson.Dependencies {
				allDeps[k] = v
			}
			for k, v := range pkgJson.DevDependencies {
				allDeps[k] = v
			}

			for depName, depVer := range allDeps {
				cleanVer := strings.TrimLeft(depVer, "^~>=<")
				if depName == "jsonwebtoken" {
					isVuln := strings.HasPrefix(cleanVer, "8.") || strings.HasPrefix(cleanVer, "7.") || strings.HasPrefix(cleanVer, "6.")
					findings = append(findings, AuditResult{
						ID:             fmt.Sprintf("pkg-npm-jsonwebtoken-%s", filepath.Base(filepath.Dir(filePath))),
						Type:           "package",
						Name:           "jsonwebtoken",
						Path:           filePath,
						Version:        depVer,
						Ecosystem:      "npm",
						Purl:           fmt.Sprintf("pkg:npm/jsonwebtoken@%s", cleanVer),
						Algorithm:      "RSA-2048 / HMAC-SHA256 / ECDSA (JWT)",
						IsVulnerable:   isVuln,
						RiskLevel:      ternary(isVuln, "high", "secure"),
						Status:         ternary(isVuln, "High CVE-2022-23540", "Patched"),
						CveID:          ternary(isVuln, "CVE-2022-23540", "None"),
						Cvss:           ternaryFloat(isVuln, 7.6, 0.0),
						CveDetails:     ternary(isVuln, "jwt.verify() without an explicit algorithms list accepts the insecure default, which can allow signature validation bypass (fixed in 9.0.0).", "No built-in known-vulnerable version rule matched. This is not a live NVD or CISA KEV lookup."),
						QuantumThreat:  "Shor's Factorization (RSA JWTs)",
						Description:    fmt.Sprintf("npm/jsonwebtoken@%s in %s. Versions before 9.0.0 can accept tokens signed with an unintended algorithm when jwt.verify() is called without an algorithms list.", depVer, filePath),
						Recommendation: "npm install jsonwebtoken@^9.0.2",
						CodeSnippet:    "npm install jsonwebtoken@^9.0.2",
						RemediationSteps: []string{
							"Run: npm install jsonwebtoken@^9.0.2",
							"Adopt hybrid ML-DSA signatures for JWT token verification.",
						},
						Explainer:            "JSON Web Tokens signed using RSA or ECDSA are breakable in polynomial time by quantum Shor's algorithm.",
						ComplianceViolations: []string{"CNSA 2.0", "CISA KEV"},
					})
				} else if depName == "axios" {
					cve, status, details := "None", "Patched", "No built-in known-vulnerable version rule matched. This is not a live NVD or CISA KEV lookup."
					if ruleAxiosXsrf.assess(cleanVer, "") == verdictVulnerable {
						cve, status, details = ruleAxiosXsrf.cve, "High CVE-2023-45857 (CSRF)", "The XSRF-TOKEN cookie value is sent in a header to every host requested (CVE-2023-45857)."
					} else if ruleAxiosSsrf.assess(cleanVer, "") == verdictVulnerable {
						cve, status, details = ruleAxiosSsrf.cve, "High CVE-2024-39338 (SSRF)", "Path-relative URLs are processed as protocol-relative URLs, allowing server-side request forgery (CVE-2024-39338)."
					}
					isVuln := cve != "None"
					findings = append(findings, AuditResult{
						ID:             fmt.Sprintf("pkg-npm-axios-%s", filepath.Base(filepath.Dir(filePath))),
						Type:           "package",
						Name:           "axios",
						Path:           filePath,
						Version:        depVer,
						Ecosystem:      "npm",
						Purl:           fmt.Sprintf("pkg:npm/axios@%s", cleanVer),
						Algorithm:      "HTTPS Client / TLS 1.3 Transport",
						IsVulnerable:   isVuln,
						RiskLevel:      ternary(isVuln, "high", "secure"),
						Status:         status,
						CveID:          cve,
						Cvss:           ternaryFloat(isVuln, 7.5, 0.0),
						CveDetails:     details,
						QuantumThreat:  "TLS Session Exposure",
						Description:    fmt.Sprintf("npm/axios@%s in %s. %s", depVer, filePath, details),
						Recommendation: "npm install axios@^1.7.4",
						CodeSnippet:    "npm install axios@^1.7.4",
						RemediationSteps: []string{
							"Run: npm install axios@^1.7.4",
						},
						Explainer:            "Network client used for API integrations.",
						ComplianceViolations: []string{"NIST SP 800-52r2"},
					})
				}
			}
		}
	} else if fileName == "go.mod" {
		if strings.Contains(content, "golang.org/x/crypto") {
			findings = append(findings, AuditResult{
				ID:                   fmt.Sprintf("pkg-go-crypto-%s", filepath.Base(filepath.Dir(filePath))),
				Type:                 "package",
				Name:                 "golang.org/x/crypto",
				Path:                 filePath,
				Version:              "latest",
				Ecosystem:            "golang",
				Purl:                 "pkg:golang/golang.org/x/crypto@latest",
				Algorithm:            "Go Cryptography / SSH / OpenPGP",
				IsVulnerable:         false,
				RiskLevel:            "secure",
				Status:               "Active Go Crypto Module",
				CveID:                "None",
				Cvss:                 0.0,
				CveDetails:           "No built-in known-vulnerable version rule matched. This is not a live NVD or CISA KEV lookup.",
				QuantumThreat:        "PQC support not verified",
				Description:          fmt.Sprintf("Go cryptography module referenced in %s.", filePath),
				Recommendation:       "go get -u golang.org/x/crypto@latest",
				CodeSnippet:          "go get -u golang.org/x/crypto@latest",
				Explainer:            "Standard Go cryptographic module repository.",
				ComplianceViolations: []string{},
			})
		}
	} else if fileName == "requirements.txt" {
		if strings.Contains(content, "cryptography") {
			findings = append(findings, AuditResult{
				ID:                   fmt.Sprintf("pkg-py-crypto-%s", filepath.Base(filepath.Dir(filePath))),
				Type:                 "package",
				Name:                 "cryptography (Python Dependency)",
				Path:                 filePath,
				Version:              "installed",
				Ecosystem:            "pypi",
				Purl:                 "pkg:pypi/cryptography@installed",
				Algorithm:            "PyCA / OpenSSL Primitives",
				IsVulnerable:         false,
				RiskLevel:            "secure",
				Status:               "Python Dependency",
				CveID:                "None",
				Cvss:                 0.0,
				CveDetails:           "No built-in known-vulnerable version rule matched. This is not a live NVD or CISA KEV lookup.",
				QuantumThreat:        "Classical & Hybrid Primitives",
				Description:          fmt.Sprintf("Python cryptography package required by %s.", filePath),
				Recommendation:       "pip install --upgrade 'cryptography>=42.0.4'",
				CodeSnippet:          "pip install --upgrade 'cryptography>=42.0.4'",
				Explainer:            "Python PyCA cryptography library.",
				ComplianceViolations: []string{},
			})
		}
	}

	return findings
}

// -----------------------------------------------------------------------------
// Version Rules
// -----------------------------------------------------------------------------

// upstreamVersion is the upstream part of a version string: dotted numbers, then
// either an OpenSSH portable level (9.6p1) or an OpenSSL patch letter (1.1.1w, 1.0.2zg).
type upstreamVersion struct {
	nums   []int
	patch  int
	letter string
}

var (
	versionEpochRe    = regexp.MustCompile(`^\d+:`)
	versionNumbersRe  = regexp.MustCompile(`^(\d+(?:\.\d+)+)(.*)$`)
	versionPortableRe = regexp.MustCompile(`^_?p(\d+)`)
	versionLetterRe   = regexp.MustCompile(`^([a-z]{1,2})(?:[^0-9a-z]|$)`)
)

// parseUpstreamVersion reads an upstream version, ignoring a distro epoch and revision
// ("1:9.6p1-3ubuntu13.20" is 9.6p1). ok is false when there is no usable version.
func parseUpstreamVersion(s string) (v upstreamVersion, ok bool) {
	s = versionEpochRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "")
	m := versionNumbersRe.FindStringSubmatch(s)
	if m == nil {
		return v, false
	}
	for _, part := range strings.Split(m[1], ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return upstreamVersion{}, false
		}
		v.nums = append(v.nums, n)
	}
	if p := versionPortableRe.FindStringSubmatch(m[2]); p != nil {
		v.patch, _ = strconv.Atoi(p[1])
	} else if l := versionLetterRe.FindStringSubmatch(m[2]); l != nil {
		v.letter = l[1]
	}
	return v, true
}

// compare returns -1, 0 or 1. Missing numeric components count as zero.
func (v upstreamVersion) compare(o upstreamVersion) int {
	for i := 0; i < len(v.nums) || i < len(o.nums); i++ {
		a, b := 0, 0
		if i < len(v.nums) {
			a = v.nums[i]
		}
		if i < len(o.nums) {
			b = o.nums[i]
		}
		if a != b {
			return ternaryInt(a < b, -1, 1)
		}
	}
	if v.patch != o.patch {
		return ternaryInt(v.patch < o.patch, -1, 1)
	}
	// OpenSSL letters run a..z, then za..zz.
	if len(v.letter) != len(o.letter) {
		return ternaryInt(len(v.letter) < len(o.letter), -1, 1)
	}
	return strings.Compare(v.letter, o.letter)
}

// versionAtLeast reports whether version is known and not older than min.
func versionAtLeast(version, min string) bool {
	v, ok := parseUpstreamVersion(version)
	m, _ := parseUpstreamVersion(min)
	return ok && v.compare(m) >= 0
}

// compareDistroVersions orders two versions of the same distro package by the dpkg
// algorithm, without the epoch. rpm releases of one lineage order the same way.
func compareDistroVersions(a, b string) int {
	a = versionEpochRe.ReplaceAllString(a, "")
	b = versionEpochRe.ReplaceAllString(b, "")
	isDigit := func(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }
	order := func(s string) int {
		switch {
		case s == "" || isDigit(s):
			return 0
		case s[0] == '~':
			return -1
		case (s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z'):
			return int(s[0])
		default:
			return int(s[0]) + 256
		}
	}
	number := func(s string) (digits, rest string) {
		i := 0
		for isDigit(s[i:]) {
			i++
		}
		return strings.TrimLeft(s[:i], "0"), s[i:]
	}
	for a != "" || b != "" {
		for (a != "" && !isDigit(a)) || (b != "" && !isDigit(b)) {
			if x, y := order(a), order(b); x != y {
				return ternaryInt(x < y, -1, 1)
			}
			// Equal order means the same non-digit character on both sides.
			a, b = a[1:], b[1:]
		}
		var x, y string
		x, a = number(a)
		y, b = number(b)
		if len(x) != len(y) {
			return ternaryInt(len(x) < len(y), -1, 1)
		}
		if x != y {
			return strings.Compare(x, y)
		}
	}
	return 0
}

// versionRange is the half-open upstream range [introduced, fixed).
type versionRange struct{ introduced, fixed string }

// distroFix records the package revision in which one distro release backported a fix.
type distroFix struct {
	release *regexp.Regexp // package versions (without epoch) belonging to that release
	fixed   string
	// otherStreams marks releases whose older minor streams get the fix under lower
	// revisions (RHEL EUS), so an older revision is unknown rather than vulnerable.
	otherStreams bool
}

type versionRule struct {
	cve         string
	affected    []versionRange
	distroFixes []distroFix
}

type ruleVerdict int

const (
	verdictNoMatch ruleVerdict = iota
	verdictNeedsReview
	verdictVulnerable
)

// assess checks a version against the rule. distroVersion is the full distro package
// version, or empty for an upstream build. A distro build in the upstream range is only
// called vulnerable when its release is known to have been fixed in a later revision.
func (r versionRule) assess(version, distroVersion string) ruleVerdict {
	v, ok := parseUpstreamVersion(version)
	if !ok {
		return verdictNoMatch
	}
	affected := false
	for _, rng := range r.affected {
		lo, _ := parseUpstreamVersion(rng.introduced)
		hi, _ := parseUpstreamVersion(rng.fixed)
		if v.compare(lo) >= 0 && v.compare(hi) < 0 {
			affected = true
			break
		}
	}
	if !affected {
		return verdictNoMatch
	}
	if distroVersion == "" {
		return verdictVulnerable
	}
	distroVersion = versionEpochRe.ReplaceAllString(distroVersion, "")
	for _, f := range r.distroFixes {
		if !f.release.MatchString(distroVersion) {
			continue
		}
		if compareDistroVersions(distroVersion, f.fixed) >= 0 {
			return verdictNoMatch
		}
		if f.otherStreams {
			return verdictNeedsReview
		}
		return verdictVulnerable
	}
	return verdictNeedsReview
}

// Upstream ranges come from the upstream advisories; distro revisions from the Ubuntu,
// Debian and Red Hat security trackers.
var (
	ruleOpenSslX400 = versionRule{
		cve:      "CVE-2023-0286",
		affected: []versionRange{{"1.0.0", "1.0.2zg"}, {"1.1.0", "1.1.1t"}},
		distroFixes: []distroFix{
			{release: regexp.MustCompile(`^1\.1\.1f-1ubuntu2([.+].*)?$`), fixed: "1.1.1f-1ubuntu2.17"},
		},
	}
	ruleOpenSslPkcs12 = versionRule{
		cve:      "CVE-2024-0727",
		affected: []versionRange{{"1.0.2", "1.0.2zj"}, {"1.1.1", "1.1.1x"}, {"3.0.0", "3.0.13"}, {"3.1.0", "3.1.5"}, {"3.2.0", "3.2.1"}},
		distroFixes: []distroFix{
			{release: regexp.MustCompile(`^3\.0\.2-0ubuntu1([.+].*)?$`), fixed: "3.0.2-0ubuntu1.14"},
			{release: regexp.MustCompile(`^3\.0\.\d+-1~deb12u\d+$`), fixed: "3.0.13-1~deb12u1"},
			{release: regexp.MustCompile(`^3\.0\.7-\d+\.el9`), fixed: "3.0.7-27.el9", otherStreams: true},
		},
	}
	ruleRegreSshion = versionRule{
		cve: "CVE-2024-6387",
		// Reintroduced in 8.5p1; releases between 4.4p1 and 8.5p1 are not affected.
		affected: []versionRange{{"0.0", "4.4"}, {"8.5", "9.8"}},
		distroFixes: []distroFix{
			{release: regexp.MustCompile(`^8\.9p1-3(ubuntu0([.+].*)?)?$`), fixed: "8.9p1-3ubuntu0.10"},
			{release: regexp.MustCompile(`^9\.3p1-1ubuntu3([.+].*)?$`), fixed: "9.3p1-1ubuntu3.6"},
			{release: regexp.MustCompile(`^9\.6p1-3ubuntu13([.+].*)?$`), fixed: "9.6p1-3ubuntu13.3"},
			{release: regexp.MustCompile(`^9\.2p1-2(\+deb12u\d+)?$`), fixed: "9.2p1-2+deb12u3"},
			{release: regexp.MustCompile(`^8\.7p1-30\.el9_2(\.\d+)?$`), fixed: "8.7p1-30.el9_2.4", otherStreams: true},
			{release: regexp.MustCompile(`^8\.7p1-\d+\.el9(_\d+(\.\d+)?)?$`), fixed: "8.7p1-38.el9_4.1", otherStreams: true},
		},
	}
	ruleSshAgentPkcs11 = versionRule{
		cve:      "CVE-2023-38408",
		affected: []versionRange{{"0.0", "9.3p2"}},
		distroFixes: []distroFix{
			{release: regexp.MustCompile(`^8\.2p1-4(ubuntu0([.+].*)?)?$`), fixed: "8.2p1-4ubuntu0.8"},
			{release: regexp.MustCompile(`^8\.9p1-3(ubuntu0([.+].*)?)?$`), fixed: "8.9p1-3ubuntu0.3"},
			{release: regexp.MustCompile(`^9\.3p1-1ubuntu\d+([.+].*)?$`), fixed: "9.3p1-1ubuntu2"},
			{release: regexp.MustCompile(`^9\.2p1-2(\+deb12u\d+)?$`), fixed: "9.2p1-2+deb12u1"},
			{release: regexp.MustCompile(`^8\.0p1-\d+\.el8(_\d+(\.\d+)?)?$`), fixed: "8.0p1-19.el8_8", otherStreams: true},
			{release: regexp.MustCompile(`^8\.7p1-\d+\.el9(_\d+(\.\d+)?)?$`), fixed: "8.7p1-30.el9_2", otherStreams: true},
		},
	}
	ruleCurlSocks5 = versionRule{
		cve:      "CVE-2023-38545",
		affected: []versionRange{{"7.69.0", "8.4.0"}},
		distroFixes: []distroFix{
			{release: regexp.MustCompile(`^7\.81\.0-1ubuntu1([.+].*)?$`), fixed: "7.81.0-1ubuntu1.14"},
			{release: regexp.MustCompile(`^8\.2\.1-1ubuntu3([.+].*)?$`), fixed: "8.2.1-1ubuntu3.1"},
			{release: regexp.MustCompile(`^7\.88\.1-10(\+deb12u\d+)?$`), fixed: "7.88.1-10+deb12u4"},
			{release: regexp.MustCompile(`^7\.76\.1-23\.el9_2(\.\d+)?$`), fixed: "7.76.1-23.el9_2.4", otherStreams: true},
			{release: regexp.MustCompile(`^7\.76\.1-\d+\.el9(_\d+(\.\d+)?)?$`), fixed: "7.76.1-26.el9_3.2", otherStreams: true},
		},
	}
	rulePyPkcs12 = versionRule{
		cve:      "CVE-2024-26130",
		affected: []versionRange{{"38.0.0", "42.0.4"}},
		distroFixes: []distroFix{
			{release: regexp.MustCompile(`^41\.0\.7-4(build\d+|ubuntu0([.+].*)?)?$`), fixed: "41.0.7-4ubuntu0.1"},
			{release: regexp.MustCompile(`^38\.0\.4-3(\+deb12u\d+)?$`), fixed: "38.0.4-3+deb12u1"},
		},
	}
	// The advisory covers everything before 42.0.0. The rule stops at 38.0.0, where
	// CVE-2024-26130 takes over, because only one CVE is reported per package.
	rulePyRsaTiming = versionRule{
		cve:      "CVE-2023-50782",
		affected: []versionRange{{"0.0", "38.0.0"}},
		distroFixes: []distroFix{
			{release: regexp.MustCompile(`^2\.8-3(ubuntu0([.+].*)?)?$`), fixed: "2.8-3ubuntu0.3"},
			{release: regexp.MustCompile(`^3\.4\.8-1ubuntu2([.+].*)?$`), fixed: "3.4.8-1ubuntu2.2"},
		},
	}
	ruleLibsshProxy = versionRule{
		cve:      "CVE-2023-6004",
		affected: []versionRange{{"0.8.0", "0.9.8"}, {"0.10.0", "0.10.6"}},
		distroFixes: []distroFix{
			{release: regexp.MustCompile(`^0\.9\.3-2ubuntu2([.+].*)?$`), fixed: "0.9.3-2ubuntu2.5"},
			{release: regexp.MustCompile(`^0\.9\.6-2ubuntu0\.22\.04\.\d+$`), fixed: "0.9.6-2ubuntu0.22.04.3"},
			{release: regexp.MustCompile(`^0\.10\.5-3ubuntu1([.+].*)?$`), fixed: "0.10.5-3ubuntu1.2"},
			{release: regexp.MustCompile(`^0\.9\.6-\d+\.el8`), fixed: "0.9.6-14.el8", otherStreams: true},
			{release: regexp.MustCompile(`^0\.10\.4-\d+\.el9`), fixed: "0.10.4-13.el9", otherStreams: true},
		},
	}
	ruleAxiosXsrf = versionRule{
		cve:      "CVE-2023-45857",
		affected: []versionRange{{"0.8.1", "0.28.0"}, {"1.0.0", "1.6.0"}},
	}
	ruleAxiosSsrf = versionRule{
		cve:      "CVE-2024-39338",
		affected: []versionRange{{"1.3.2", "1.7.4"}},
	}
)

// The same source package ships under several names; unrelated packages that merely
// contain "openssl" or "libssh" (python3-openssl, libssh2) must not match.
var (
	opensslPkgRe = regexp.MustCompile(`(?i)^(openssl([@ ]\d.*)?|openssl-libs|libssl\d[\d.]*(t64)?)$`)
	opensshPkgRe = regexp.MustCompile(`(?i)^openssh(-clients?|-server)?(-default|-common)?$`)
	curlPkgRe    = regexp.MustCompile(`(?i)^(curl|libcurl\d*(t64)?)(-minimal|-gnutls|-nss)?$`)
	libsshPkgRe  = regexp.MustCompile(`(?i)^libssh(-gcrypt)?(-?4)?$`)
)

// distroPackageVersion returns the version of the dpkg, rpm or apk package that owns
// path, or "" when no distro package does (an upstream, Homebrew or pip install).
func distroPackageVersion(path string) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	if bin := findExecutable("dpkg-query", []string{"/usr/bin/dpkg-query", "/bin/dpkg-query"}); bin != "" {
		if out, err := exec.Command(bin, "-S", path).Output(); err == nil {
			if pkg := dpkgOwner(string(out), path); pkg != "" {
				if ver, err := exec.Command(bin, "-W", "-f=${Version}", pkg).Output(); err == nil {
					return strings.TrimSpace(string(ver))
				}
			}
		}
	}
	if bin := findExecutable("rpm", []string{"/usr/bin/rpm", "/bin/rpm"}); bin != "" {
		if out, err := exec.Command(bin, "-qf", "--qf", "%{VERSION}-%{RELEASE}\n", path).Output(); err == nil {
			return strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
		}
	}
	if bin := findExecutable("apk", []string{"/sbin/apk", "/usr/bin/apk"}); bin != "" {
		if out, err := exec.Command(bin, "info", "--who-owns", path).Output(); err == nil {
			return apkOwnerVersion(string(out))
		}
	}
	return ""
}

// dpkgOwner picks the package from `dpkg-query -S path` output ("pkg[:arch]: path"),
// skipping "diversion by ..." lines.
func dpkgOwner(out, path string) string {
	for _, line := range strings.Split(out, "\n") {
		owners, ok := strings.CutSuffix(strings.TrimSpace(line), ": "+path)
		if ok && !strings.HasPrefix(owners, "diversion ") {
			return strings.TrimSpace(strings.Split(owners, ",")[0])
		}
	}
	return ""
}

// apkOwnerVersion reads "path is owned by name-1.2.3-r4".
func apkOwnerVersion(out string) string {
	m := regexp.MustCompile(`is owned by \S+-([^-\s]+-r\d+)\s*$`).FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	return m[1]
}

// markNeedsReview reports a distro build whose upstream version is in a CVE's range but
// whose revision may carry the fix. CveID stays "None" because the CVE is not confirmed.
func markNeedsReview(res *AuditResult, pkg, cve, label string) {
	res.IsVulnerable = false
	res.RiskLevel = "medium"
	res.Status = "Needs Review — distro package may carry a backported fix"
	res.CveID = "None"
	res.Cvss = 0.0
	res.CveDetails = fmt.Sprintf("The upstream version is in the affected range of %s, but distributions fix packages without changing the upstream version. Not confirmed as vulnerable.", cve)
	res.QuantumThreat = "PQC support not verified"
	res.Description = fmt.Sprintf("%s. This distro build matches the upstream affected range of %s; its revision is not one this scan knows to be fixed.", label, cve)
	res.Recommendation = fmt.Sprintf("Check the package changelog for %s: `apt changelog %s` (Debian/Ubuntu) or `rpm -q --changelog %s` (RHEL/Fedora/SUSE), or look it up in your distribution's security tracker.", cve, pkg, pkg)
	res.RemediationSteps = []string{
		fmt.Sprintf("Search the package changelog for %s.", cve),
		"If it is not listed, install the distribution's pending security updates and check again.",
	}
	res.Explainer = "Distributions backport security fixes into older upstream versions, so the upstream version number alone does not show whether a package is vulnerable."
	res.ComplianceViolations = []string{}
}

// applyOpenSslRules fills res when a rule matches and reports whether one did. label
// describes the install in the finding text; distroVersion is empty for upstream builds.
func applyOpenSslRules(res *AuditResult, label, version, distroVersion string) bool {
	if _, ok := parseUpstreamVersion(version); !ok {
		return false
	}
	x400 := ruleOpenSslX400.assess(version, distroVersion)
	pkcs12 := ruleOpenSslPkcs12.assess(version, distroVersion)

	if !versionAtLeast(version, "3.0.0") {
		if distroVersion != "" && x400 != verdictVulnerable {
			// Enterprise and LTS distros maintain 1.x beyond the upstream end of life.
			markNeedsReview(res, "openssl", ruleOpenSslPkcs12.cve, label)
			res.Status = "Needs Review — OpenSSL 1.x is EOL upstream; the distro may still maintain it"
			res.CveDetails = "OpenSSL 1.x is End-of-Life upstream, but some distributions keep patching it. Not confirmed as vulnerable."
			res.Description = fmt.Sprintf("%s. OpenSSL 1.x is End-of-Life upstream. Confirm that your distribution release is still supported and that this package has its latest security update.", label)
			return true
		}
		res.IsVulnerable = true
		res.RiskLevel = "critical"
		res.Status = "Critical Vulnerability (OpenSSL 1.x EOL)"
		if x400 == verdictVulnerable {
			res.CveID = ruleOpenSslX400.cve
			res.Cvss = 7.5
			res.CveDetails = "X.400 address type confusion vulnerability leading to certificate spoofing in TLS handshakes (OpenSSL 1.x EOL)."
		} else if pkcs12 == verdictVulnerable {
			res.CveID = ruleOpenSslPkcs12.cve
			res.Cvss = 7.5
			res.CveDetails = "PKCS12 NULL pointer dereference parsing maliciously crafted certificates (OpenSSL 1.x EOL)."
		} else {
			res.CveID = "None"
			res.Cvss = 0.0
			res.CveDetails = "No built-in CVE rule matched, but this release series no longer receives public security fixes."
		}
		res.QuantumThreat = "Shor's Factorization (RSA/ECC Only)"
		res.Description = fmt.Sprintf("%s. OpenSSL releases before 3.0 are End-of-Life (1.1.1 since Sept 2023), receive no public security fixes, and lack lattice PQC agility.", label)
		res.Recommendation = getUpgradeCommand("openssl", "brew install openssl@3", "sudo apt-get --only-upgrade install openssl libssl-dev", "winget upgrade ShiningLight.OpenSSL")
		res.CodeSnippet = res.Recommendation
		res.RemediationSteps = []string{
			"Upgrade OpenSSL to supported 3.x release series.",
			"Install the OpenSSL OQS Provider (liboqs / oqsprovider) for native ML-KEM and ML-DSA support.",
			"Deprecate legacy RSA/ECDSA key pairs and re-issue credentials using hybrid PQC.",
		}
		res.Explainer = "OpenSSL 1.x lacks cryptographic agility and modular provider architecture. Classical RSA and ECC public keys are crackable by Shor's algorithm."
		res.ComplianceViolations = []string{"NIST SP 800-131A", "CNSA 2.0", "CISA KEV"}
		return true
	}

	switch pkcs12 {
	case verdictNeedsReview:
		markNeedsReview(res, "openssl", ruleOpenSslPkcs12.cve, label)
		return true
	case verdictVulnerable:
		res.IsVulnerable = true
		res.RiskLevel = "high"
		res.Status = "Vulnerable (CVE-2024-0727)"
		res.CveID = ruleOpenSslPkcs12.cve
		res.Cvss = 7.5
		res.CveDetails = "PKCS12 NULL pointer dereference parsing maliciously crafted certificates."
		res.QuantumThreat = "Classical Provider Architecture"
		res.Description = fmt.Sprintf("%s. Vulnerable to CVE-2024-0727 (PKCS12 NULL pointer dereference). Fixed upstream in 3.0.13, 3.1.5 and 3.2.1.", label)
		res.Recommendation = getUpgradeCommand("openssl", "brew upgrade openssl@3", "sudo apt-get --only-upgrade install openssl libssl-dev", "winget upgrade ShiningLight.OpenSSL")
		res.CodeSnippet = res.Recommendation
		res.RemediationSteps = []string{
			"Update OpenSSL to a supported release that includes the fix (3.0.13, 3.1.5, 3.2.1 or newer).",
			"Enable oqsprovider for hybrid post-quantum key exchange.",
		}
		res.Explainer = "OpenSSL 3.x provider architecture enables post-quantum hybrid algorithms, but installed version contains unpatched vulnerabilities."
		res.ComplianceViolations = []string{"NIST SP 800-52r2"}
		return true
	}
	return false
}

// applyOpenSshRules is the OpenSSH counterpart of applyOpenSslRules.
func applyOpenSshRules(res *AuditResult, label, version, distroVersion string) bool {
	regresshion := ruleRegreSshion.assess(version, distroVersion)
	if strings.Contains(label, "OpenSSH_for_Windows") {
		regresshion = verdictNoMatch // the race is in glibc's syslog()
	}
	agent := ruleSshAgentPkcs11.assess(version, distroVersion)

	switch {
	case regresshion == verdictVulnerable:
		res.IsVulnerable = true
		res.RiskLevel = "critical"
		res.Status = "Critical Vulnerability (CVE-2024-6387 regreSSHion)"
		res.CveID = ruleRegreSshion.cve
		res.Cvss = 9.8
		res.CveDetails = "regreSSHion: unauthenticated remote code execution as root via signal handler race condition in sshd."
		res.QuantumThreat = "Shor's Factorization & Harvest-Now-Decrypt-Later"
		res.Description = fmt.Sprintf("%s. Signal handler race condition allows unauthenticated remote code execution as root on glibc systems (CVE-2024-6387). Lacks default ML-KEM-768 post-quantum key exchange.", label)
		res.Recommendation = getUpgradeCommand("openssh", "brew install openssh && brew link openssh", "sudo apt-get --only-upgrade install openssh-client openssh-server", "winget upgrade Microsoft.OpenSSH.Beta")
		res.CodeSnippet = res.Recommendation
		res.RemediationSteps = []string{
			"Upgrade OpenSSH to version 9.8p1 or newer, or to your distribution's patched package.",
			"Current OpenSSH offers hybrid post-quantum key exchange by default; remove any older KexAlgorithms line that overrides it.",
			"Deprecate RSA and DSA host keys in /etc/ssh/sshd_config.",
		}
		res.Explainer = "Upstream OpenSSH 8.5p1 through 9.7p1 suffers from regreSSHion (CVE-2024-6387) and does not enable post-quantum ML-KEM key exchange by default."
		res.ComplianceViolations = []string{"CNSA 2.0", "NIST FIPS 203 (ML-KEM)", "CISA KEV"}
	case agent == verdictVulnerable:
		res.IsVulnerable = true
		res.RiskLevel = "high"
		res.Status = "Vulnerable (CVE-2023-38408)"
		res.CveID = ruleSshAgentPkcs11.cve
		res.Cvss = 9.8
		res.CveDetails = "Remote code execution in OpenSSH pkcs11 provider via forwarded agent socket."
		res.QuantumThreat = "Harvest Now Decrypt Later (HNDL)"
		res.Description = fmt.Sprintf("%s. ssh-agent before 9.3p2 can be made to load attacker-chosen libraries when the agent is forwarded to a hostile host (CVE-2023-38408).", label)
		res.Recommendation = getUpgradeCommand("openssh", "brew install openssh && brew link openssh", "sudo apt-get --only-upgrade install openssh-client openssh-server", "winget upgrade Microsoft.OpenSSH.Beta")
		res.CodeSnippet = res.Recommendation
		res.RemediationSteps = []string{
			"Upgrade OpenSSH to a current release, or to your distribution's patched package.",
			"Until then, do not forward ssh-agent to hosts you do not trust.",
		}
		res.Explainer = "OpenSSH before 9.3p2 is exposed to CVE-2023-38408 when agent forwarding is used."
		res.ComplianceViolations = []string{"CNSA 2.0"}
	case regresshion == verdictNeedsReview:
		markNeedsReview(res, "openssh-server", ruleRegreSshion.cve, label)
	case agent == verdictNeedsReview:
		markNeedsReview(res, "openssh-client", ruleSshAgentPkcs11.cve, label)
	default:
		return false
	}
	return true
}

// applyCurlRules is the curl counterpart of applyOpenSslRules.
func applyCurlRules(res *AuditResult, label, version, distroVersion string) bool {
	switch ruleCurlSocks5.assess(version, distroVersion) {
	case verdictNeedsReview:
		markNeedsReview(res, "curl", ruleCurlSocks5.cve, label)
		return true
	case verdictVulnerable:
		res.IsVulnerable = true
		res.RiskLevel = "critical"
		res.Status = "Critical Vulnerability (CVE-2023-38545)"
		res.CveID = ruleCurlSocks5.cve
		res.Cvss = 9.8
		res.CveDetails = "SOCKS5 heap buffer overflow in libcurl TLS socket handshake during hostname resolution."
		res.QuantumThreat = "Classical Transport Stack"
		res.Description = fmt.Sprintf("%s. SOCKS5 heap buffer overflow vulnerability (CVE-2023-38545) allows remote code execution during hostname resolution.", label)
		res.Recommendation = getUpgradeCommand("curl", "brew upgrade curl", "sudo apt-get --only-upgrade install curl libcurl4", "winget upgrade cURL.cURL")
		res.CodeSnippet = res.Recommendation
		res.RemediationSteps = []string{
			"Upgrade curl to version 8.4.0 or newer, or to your distribution's patched package.",
			"Verify that TLS 1.3 is enabled in client requests.",
		}
		res.Explainer = "curl 7.69.0 through 8.3.0 contains a CVSS 9.8 remote buffer overflow flaw when resolving hostnames over SOCKS5 proxies."
		res.ComplianceViolations = []string{"CISA KEV"}
		return true
	}
	return false
}

// applyPythonCryptoRules is the PyCA cryptography counterpart of applyOpenSslRules.
func applyPythonCryptoRules(res *AuditResult, label, version, distroVersion string) bool {
	for _, rule := range []versionRule{rulePyPkcs12, rulePyRsaTiming} {
		verdict := rule.assess(version, distroVersion)
		if verdict == verdictNoMatch {
			continue
		}
		if verdict == verdictNeedsReview {
			markNeedsReview(res, "python3-cryptography", rule.cve, label)
			return true
		}
		res.IsVulnerable = true
		res.RiskLevel = "high"
		res.Status = fmt.Sprintf("Vulnerable (%s)", rule.cve)
		res.CveID = rule.cve
		res.Cvss = 7.5
		res.CveDetails = "NULL pointer dereference in PKCS12 serialization when loading certificates."
		if rule.cve == rulePyRsaTiming.cve {
			res.CveDetails = "Bleichenbacher timing oracle in RSA PKCS#1 v1.5 decryption can expose TLS traffic that uses RSA key exchange."
		}
		res.QuantumThreat = "Shor's Factorization (RSA/ECC PyCA)"
		res.Description = fmt.Sprintf("%s. %s (%s)", label, res.CveDetails, rule.cve)
		res.Recommendation = "pip install --upgrade 'cryptography>=42.0.4'"
		res.CodeSnippet = res.Recommendation
		res.RemediationSteps = []string{
			"Run: pip install --upgrade 'cryptography>=42.0.4'",
			"Verify installed version: python3 -c 'import cryptography; print(cryptography.__version__)'",
		}
		if distroVersion != "" {
			res.Recommendation = "Install your distribution's security update for python3-cryptography."
			res.CodeSnippet = "sudo apt-get --only-upgrade install python3-cryptography"
			res.RemediationSteps = []string{"Run: " + res.CodeSnippet}
		}
		res.Explainer = "Python cryptography library wraps OpenSSL; versions prior to 42.0.4 contain known flaws in PKCS12 and RSA handling."
		res.ComplianceViolations = []string{"NIST SP 800-52r2"}
		return true
	}
	return false
}

// -----------------------------------------------------------------------------
// Helper Functions
// -----------------------------------------------------------------------------

func findExecutable(name string, knownPaths []string) string {
	// Prefer trusted absolute locations FIRST so a poisoned PATH or CWD cannot
	// substitute a planted binary (the agent may run as root).
	for _, p := range knownPaths {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath(name); err == nil && p != "" {
		return p
	}
	return ""
}

// serverServicePkgRe mirrors the server-side Threat Graph R8 SERVICE_SIGNATURES
// (server/src/lib/threatGraph/topology.ts). These OS packages indicate a network
// service running on the host; collecting them headlessly lets the server draw
// service/database nodes and classify the host as a server (R8 → R9). Keep this in
// sync with SERVICE_SIGNATURES so the package names the agent sends actually match.
var serverServicePkgRe = regexp.MustCompile(`(?i)^(postgresql(-?\d+)?(-server)?|postgres|mysql-server|mysql-community-server|mariadb-server|mariadb|mongodb-org-server|mongodb-server|mongod|mongodb|redis|redis-server|mssql-server|elasticsearch|opensearch|nginx|nginx-core|httpd|apache2|openssh-server)$`)

// isServerServicePkg reports whether a package name denotes a server network
// service (web server, database, SSH server) that the Threat Graph treats as a
// "runs" signal. It is intentionally broader than isRelevantCryptoPkg, which only
// covers cryptographic libraries/tools.
func isServerServicePkg(name string) bool {
	return serverServicePkgRe.MatchString(strings.TrimSpace(name))
}

func isRelevantCryptoPkg(name string) bool {
	lower := strings.ToLower(name)
	targets := []string{
		"openssl", "libssl", "openssh", "curl", "libcurl", "gnupg", "gpg",
		"wireguard", "openvpn", "strongswan", "ca-certificates", "certbot",
		"libssh", "libssh2", "bouncycastle", "sodium", "libsodium",
	}
	for _, t := range targets {
		if strings.Contains(lower, t) {
			return true
		}
	}
	return false
}

func createPkgAuditResult(name, version, ecosystem, path string) AuditResult {
	res := AuditResult{
		ID:        fmt.Sprintf("pkg-%s-%s", strings.ReplaceAll(ecosystem, " ", "-"), name),
		Type:      "package",
		Name:      name,
		Path:      path,
		Version:   version,
		Ecosystem: ecosystem,
		Purl:      fmt.Sprintf("pkg:%s/%s@%s", ecosystem, name, version),
		Algorithm: "OS Package / Security Runtime",
	}

	// dpkg, rpm and apk packages may carry backported fixes; the others ship upstream.
	distroVer := ""
	if ecosystem == "deb" || ecosystem == "rpm" || ecosystem == "apk" {
		distroVer = version
	}
	label := fmt.Sprintf("%s (%s) version %s", name, ecosystem, version)
	libsshVerdict := verdictNoMatch
	if libsshPkgRe.MatchString(name) {
		libsshVerdict = ruleLibsshProxy.assess(version, distroVer)
	}

	if (opensslPkgRe.MatchString(name) && applyOpenSslRules(&res, label, version, distroVer)) ||
		(opensshPkgRe.MatchString(name) && applyOpenSshRules(&res, label, version, distroVer)) ||
		(curlPkgRe.MatchString(name) && applyCurlRules(&res, label, version, distroVer)) {
		return res
	}
	if libsshVerdict == verdictNeedsReview {
		markNeedsReview(&res, name, ruleLibsshProxy.cve, label)
	} else if libsshVerdict == verdictVulnerable {
		res.IsVulnerable = true
		res.RiskLevel = "high"
		res.Status = "Vulnerable (CVE-2023-6004)"
		res.CveID = "CVE-2023-6004"
		res.Cvss = 7.8
		res.CveDetails = "ProxyCommand arbitrary command injection vulnerability in libssh client."
		res.QuantumThreat = "Transport Vulnerability"
		res.Description = fmt.Sprintf("%s (%s) version %s contains proxy command injection vulnerability (CVE-2023-6004).", name, ecosystem, version)
		res.Recommendation = "Upgrade to libssh 0.9.8, 0.10.6 or newer, or to your distribution's patched package."
		res.CodeSnippet = getUpgradeCommand(name, "brew upgrade libssh", "sudo apt-get --only-upgrade install libssh-4", "winget upgrade libssh")
		res.ComplianceViolations = []string{"CISA KEV"}
	} else {
		res.IsVulnerable = false
		res.RiskLevel = "secure"
		res.Status = "Installed Runtime"
		res.CveID = "None"
		res.Cvss = 0.0
		res.CveDetails = "No built-in known-vulnerable version rule matched. This is not a live NVD or CISA KEV lookup."
		res.QuantumThreat = "PQC support not verified"
		res.Description = fmt.Sprintf("%s (%s) version %s installed.", name, ecosystem, version)
		res.Recommendation = "Maintain regular security updates."
		res.CodeSnippet = getUpgradeCommand(name, "brew upgrade "+name, "sudo apt-get --only-upgrade install "+name, "winget upgrade "+name)
		res.ComplianceViolations = []string{}
	}

	return res
}

func getUpgradeCommand(pkg, brewCmd, aptCmd, wingetCmd string) string {
	switch runtime.GOOS {
	case "darwin":
		return brewCmd
	case "linux":
		return aptCmd
	case "windows":
		return wingetCmd
	default:
		return brewCmd
	}
}

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

func ternaryInt(cond bool, a, b int) int {
	if cond {
		return a
	}
	return b
}

func ternaryFloat(cond bool, a, b float64) float64 {
	if cond {
		return a
	}
	return b
}
