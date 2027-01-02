package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

func getLocalIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "127.0.0.1"
	}
	for _, address := range addrs {
		if ipnet, ok := address.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				return ipnet.IP.String()
			}
		}
	}
	return "127.0.0.1"
}

func isCandidateCryptoFile(path string, fileName string) bool {
	lower := strings.ToLower(fileName)
	ext := strings.ToLower(filepath.Ext(fileName))

	// Explicitly ignore common non-crypto binaries, source code & media immediately
	switch ext {
	case ".exe", ".dll", ".sys", ".iso", ".zip", ".tar", ".gz", ".7z", ".rar",
		".mp4", ".mkv", ".avi", ".mov", ".mp3", ".wav", ".jpg", ".jpeg", ".png",
		".gif", ".ico", ".webp", ".pdf", ".docx", ".xlsx", ".pptx", ".msi",
		".dmg", ".pkg", ".class", ".jar", ".bin", ".dat", ".vmdk", ".tmp", ".log",
		".pst", ".ost", ".db", ".sqlite", ".db3", ".mdb", ".txt", ".md", ".html",
		".css", ".js", ".ts", ".tsx", ".jsx", ".map", ".pyc", ".py", ".go", ".c",
		".cpp", ".h", ".cs", ".java", ".rs", ".php", ".rb", ".swift", ".kt", ".dart":
		return false
	}

	// High-confidence cryptographic certificate / key extensions
	switch ext {
	case ".pem", ".crt", ".cer", ".key", ".pub", ".pfx", ".p12", ".der", ".ovpn":
		return true
	}

	// JSON credential / key files only (Skip generic package.json, tsconfig.json, etc.)
	if ext == ".json" {
		if strings.Contains(lower, "key") || strings.Contains(lower, "secret") ||
			strings.Contains(lower, "cred") || strings.Contains(lower, "token") ||
			strings.Contains(lower, "cert") || strings.Contains(lower, "auth") ||
			strings.Contains(lower, "service_account") || strings.Contains(lower, "service-account") ||
			strings.Contains(lower, "firebase") || strings.Contains(lower, "gcloud") ||
			strings.HasPrefix(lower, "sa-") || strings.HasPrefix(lower, "id_") {
			return true
		}
		return false
	}

	// Config files - inspect standard server/service/network configs
	if ext == ".conf" || ext == ".config" || ext == ".cfg" || ext == ".cnf" || ext == ".env" || ext == ".yaml" || ext == ".yml" || ext == ".ovpn" {
		return true
	}

	// Known cryptographic file basenames without extensions (e.g. SSH keys)
	if strings.HasPrefix(lower, "id_") ||
		strings.Contains(lower, "known_hosts") ||
		strings.Contains(lower, "authorized_keys") ||
		strings.Contains(lower, "sshd_config") ||
		strings.Contains(lower, "nginx.conf") {
		return true
	}

	// Inside dedicated credential directories (~/.ssh, ~/.gnupg, /etc/ssh, OpenVPN), inspect files < 256KB
	dir := strings.ToLower(filepath.Dir(path))
	if strings.Contains(dir, ".ssh") || strings.Contains(dir, ".gnupg") || strings.Contains(dir, "etc/ssh") || strings.Contains(dir, "openvpn") {
		return true
	}

	return false
}

// RunScan is a backwards-compatible wrapper for RunScanWithProgress
func RunScan(quick bool, customPath string) ([]AuditResult, int, error) {
	return RunScanWithProgress(context.Background(), quick, customPath, nil)
}

// headlessScan runs the crypto-file audit (RunScan) and, when includeSbom is set,
// merges in the OS-package/SBOM audit so headless (CLI/daemon) fleet telemetry
// carries the "package" (os_pkg) components the server needs to classify servers
// and build service nodes in the Threat & Risk Graph. The crypto scan's --quick
// semantics are unchanged; SBOM is a separate, additive step. SBOM collection is
// best-effort and never fails the scan.
func headlessScan(quick bool, customPath string, includeSbom bool) ([]AuditResult, int, error) {
	findings, scanned, err := RunScan(quick, customPath)
	if err != nil {
		return findings, scanned, err
	}
	if includeSbom {
		findings = append(findings, collectSbomFindings()...)
	}
	return findings, scanned, nil
}

// checkScanPath reports why an explicitly requested scan target cannot be scanned,
// so a mistyped --path is an error instead of a "complete" scan that never looked at it.
func checkScanPath(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("cannot scan path: %w", err)
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return nil // opening a FIFO or device can block; the walk ignores these
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("cannot scan path: %w", err)
	}
	defer f.Close()
	if info.IsDir() {
		if _, err := f.Readdirnames(1); err != nil && err != io.EOF {
			return fmt.Errorf("cannot scan path: %w", err)
		}
	}
	return nil
}

// scanRoot returns the directory to walk for a scan target. WalkDir does not enter a
// root that is a symlink, so that one link is resolved; links inside the tree are still
// not followed.
func scanRoot(target string) string {
	link, err := os.Lstat(target)
	if err != nil || link.Mode()&os.ModeSymlink == 0 {
		return target
	}
	real, err := filepath.EvalSymlinks(target)
	if err != nil {
		return target
	}
	if info, err := os.Stat(real); err != nil || !info.IsDir() {
		return target // a link to a file is read through the link
	}
	return real
}

// pemCertificates parses each PEM block of a file, in the order AuditPEMBundle
// reports them. Blocks that are not a readable certificate are nil.
func pemCertificates(content string) []*x509.Certificate {
	var out []*x509.Certificate
	rest := []byte(content)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return out
		}
		var cert *x509.Certificate
		if block.Type == "CERTIFICATE" {
			cert, _ = x509.ParseCertificate(block.Bytes)
		}
		out = append(out, cert)
	}
}

// storeFPMark separates the file from the fingerprint in the Path of a Linux trust
// store finding (processCertBytes).
const storeFPMark = " — SHA-256 FP: "

// walkCert is what mergeTrustStore needs to know about a certificate file. The parsed
// certificates are not kept: a large tree holds thousands of them.
type walkCert struct {
	fingerprint string
	isCA        bool
}

func newWalkCert(cert *x509.Certificate) walkCert {
	sum := sha256.Sum256(cert.Raw)
	return walkCert{hex.EncodeToString(sum[:]), certIsCA(cert)}
}

// mergeTrustStore joins the file-walk findings with the Linux trust store audit so
// that a certificate both of them read is listed once. walkCerts describes the
// certificate behind walked[i].
//
//   - A public CA in a trust store location keeps its trust store entry. The bundle
//     and the per-CA files hold the same CAs, so repeats inside the walk go as well.
//   - Any other certificate (a server certificate, a private CA) keeps its file
//     entry, which grades it as the operator's own, and the store entry for that
//     same file goes.
//
// Copies in other locations are kept: each one has to be replaced separately.
func mergeTrustStore(walked []AuditResult, walkCerts map[int]walkCert, store []AuditResult) []AuditResult {
	inStore := map[string]bool{}
	for _, s := range store {
		if _, fp, ok := strings.Cut(s.Path, storeFPMark); ok {
			inStore[fp] = true
		}
	}
	merged := []AuditResult{}
	ownFiles := map[string]bool{}
	seenCA := map[string]bool{}
	for i, w := range walked {
		if cert, ok := walkCerts[i]; ok {
			fp := cert.fingerprint
			if cert.isCA && isPublicTrustStore(w.Path) {
				if inStore[fp] || seenCA[fp] {
					continue
				}
				seenCA[fp] = true
			} else {
				ownFiles[w.Path+storeFPMark+fp] = true
			}
		}
		merged = append(merged, w)
	}
	for _, s := range store {
		if !ownFiles[s.Path] {
			merged = append(merged, s)
		}
	}
	return merged
}

// RunScanWithProgress audits the workstation with real-time path updates and cancellation support
func RunScanWithProgress(ctx context.Context, quick bool, customPath string, onProgress func(currentPath string, scannedCount int, foundCount int)) ([]AuditResult, int, error) {
	osName := runtime.GOOS
	var targetPaths []string

	if quick {
		homeDir, _ := os.UserHomeDir()
		if homeDir != "" {
			targetPaths = append(targetPaths, filepath.Join(homeDir, ".ssh"))
			targetPaths = append(targetPaths, filepath.Join(homeDir, ".kube"))
			targetPaths = append(targetPaths, filepath.Join(homeDir, ".gnupg"))
			targetPaths = append(targetPaths, filepath.Join(homeDir, ".aws"))
			targetPaths = append(targetPaths, filepath.Join(homeDir, ".azure"))
			targetPaths = append(targetPaths, filepath.Join(homeDir, "Downloads"))
			targetPaths = append(targetPaths, filepath.Join(homeDir, "Documents"))
			targetPaths = append(targetPaths, filepath.Join(homeDir, "Desktop"))
			targetPaths = append(targetPaths, filepath.Join(homeDir, "certs"))
			targetPaths = append(targetPaths, filepath.Join(homeDir, "certificates"))
			targetPaths = append(targetPaths, filepath.Join(homeDir, "ssl"))
			targetPaths = append(targetPaths, filepath.Join(homeDir, "keys"))
		}
		if osName == "darwin" || osName == "linux" {
			targetPaths = append(targetPaths, "/etc/ssl/certs")
			targetPaths = append(targetPaths, "/etc/ssh")
			targetPaths = append(targetPaths, "/etc/wireguard")
		}
		if osName == "linux" {
			targetPaths = append(targetPaths, "/etc/pki/tls/certs")
			targetPaths = append(targetPaths, "/etc/pki/ca-trust/extracted/pem")
			targetPaths = append(targetPaths, "/etc/pki/ca-trust/source/anchors")
			targetPaths = append(targetPaths, "/etc/openvpn")
			targetPaths = append(targetPaths, "/etc/ipsec.d")
			targetPaths = append(targetPaths, "/etc/strongswan")
			targetPaths = append(targetPaths, "/etc/nginx/ssl")
			targetPaths = append(targetPaths, "/etc/nginx/certs")
			targetPaths = append(targetPaths, "/etc/apache2/ssl")
			targetPaths = append(targetPaths, "/etc/httpd/conf.d")
			targetPaths = append(targetPaths, "/etc/letsencrypt/live")
			targetPaths = append(targetPaths, "/etc/kubernetes/pki")
			targetPaths = append(targetPaths, "/var/lib/kubelet/pki")
			targetPaths = append(targetPaths, "/etc/docker/certs.d")
			targetPaths = append(targetPaths, "/etc/crypto-policies")
		}
		if osName == "windows" {
			if homeDir != "" {
				oneDrive := filepath.Join(homeDir, "OneDrive")
				if _, err := os.Stat(oneDrive); err == nil {
					targetPaths = append(targetPaths, filepath.Join(oneDrive, "Documents"))
					targetPaths = append(targetPaths, filepath.Join(oneDrive, "Desktop"))
					targetPaths = append(targetPaths, filepath.Join(oneDrive, "Downloads"))
				}
			}
			appData := os.Getenv("APPDATA")
			if appData != "" {
				targetPaths = append(targetPaths, filepath.Join(appData, "OpenVPN"))
				targetPaths = append(targetPaths, filepath.Join(appData, "WireGuard"))
			}
			localAppData := os.Getenv("LOCALAPPDATA")
			if localAppData != "" {
				targetPaths = append(targetPaths, filepath.Join(localAppData, "Programs", "Git", "usr", "ssl", "certs"))
			}
			programData := os.Getenv("ProgramData")
			if programData != "" {
				targetPaths = append(targetPaths, filepath.Join(programData, "ssh"))
			}
			systemRoot := os.Getenv("SystemRoot")
			if systemRoot == "" {
				systemRoot = "C:\\Windows"
			}
			targetPaths = append(targetPaths, filepath.Join(systemRoot, "System32", "OpenSSH"))
		}
	} else {
		explicitPath := customPath != ""
		if !explicitPath {
			customPath = "."
		}
		absPath, err := filepath.Abs(customPath)
		if err != nil {
			return []AuditResult{}, 0, err
		}
		if explicitPath {
			if err := checkScanPath(absPath); err != nil {
				return []AuditResult{}, 0, err
			}
		}
		targetPaths = append(targetPaths, absPath)
	}

	assets := []AuditResult{}
	configViolations := []AuditResult{}
	walkCerts := map[int]walkCert{} // by index in assets
	scannedFilesCount := 0
	lastReportTime := time.Now()

	for _, targetPath := range targetPaths {
		if _, err := os.Stat(targetPath); os.IsNotExist(err) {
			continue // Skip non-existent directories in quick mode
		}

		walkRoot := scanRoot(targetPath)
		if walkRoot != targetPath && slices.Contains(targetPaths, walkRoot) {
			continue // scanned under its own name
		}

		_ = filepath.WalkDir(walkRoot, func(path string, d fs.DirEntry, err error) error {
			if ctx != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				return nil
			}
			isRoot := path == walkRoot
			if walkRoot != targetPath {
				path = filepath.Join(targetPath, strings.TrimPrefix(path, walkRoot)) // report the path that was asked for
			}

			// Throttle live UI progress updates (every 80ms)
			if onProgress != nil && time.Since(lastReportTime) > 80*time.Millisecond {
				onProgress(path, scannedFilesCount, len(assets)+len(configViolations))
				lastReportTime = time.Now()
			}

			if d.IsDir() {
				// Avoid recursive junction loops and reparse points on Windows
				if d.Type()&os.ModeSymlink != 0 || d.Type()&os.ModeIrregular != 0 {
					return filepath.SkipDir
				}
				name := d.Name()
				lowerName := strings.ToLower(name)

				// Windows junction loops to skip
				if lowerName == "application data" || lowerName == "history" || lowerName == "temporary internet files" {
					return filepath.SkipDir
				}

				// Enforce absolute max depth guard (25 levels) to prevent any cyclic junction traps
				if strings.Count(path, string(os.PathSeparator)) > 25 {
					return filepath.SkipDir
				}

				// In quick mode, limit search depth to 4 directory levels below target
				if quick {
					rel, errRel := filepath.Rel(targetPath, path)
					if errRel == nil {
						depth := strings.Count(rel, string(os.PathSeparator))
						if depth > 4 {
							return filepath.SkipDir
						}
					}
				}

				// Skip build caches, node_modules, and pure OS update/manifest caches
				// (Note: $Recycle.Bin and C:\Windows legitimate directories are audited for residual crypto)
				// The scan target itself was asked for, whatever it is called.
				if !isRoot && ((strings.HasPrefix(name, ".") && name != ".ssh" && name != ".kube" && name != ".gnupg" && name != ".aws" && name != ".azure") ||
					lowerName == "node_modules" || lowerName == "dist" || lowerName == "vendor" || lowerName == "build" ||
					lowerName == "temp" || lowerName == "tmp" ||
					lowerName == "system volume information" || lowerName == "cache" ||
					lowerName == "winsxs" || lowerName == "driverstore" || lowerName == "softwaredistribution" ||
					lowerName == "windowsapps" || lowerName == "assembly" || lowerName == "servicing" ||
					lowerName == "package cache" || lowerName == "installer" || lowerName == "catroot" ||
					lowerName == "catroot2" || lowerName == "prefetch" || lowerName == "microsoft.net" ||
					lowerName == "systemapps" || lowerName == "recovery" || lowerName == "msocache" ||
					lowerName == "syswow64" || lowerName == "wbem" || lowerName == "spool" ||
					lowerName == "logfiles" || lowerName == "dism" || lowerName == "winevt") {
					return filepath.SkipDir
				}

				return nil
			}

			// Only inspect candidate cryptographic files
			fileName := d.Name()
			if !isCandidateCryptoFile(path, fileName) {
				return nil
			}

			// Bounded, symlink-aware read (see readScanFile): the size and file-type
			// checks apply to the TARGET and the read is capped, so a multi-GB file,
			// /dev/zero, or a FIFO can neither exhaust memory nor hang the scan.
			contentBytes, ok := readScanFile(path)
			if !ok {
				return nil
			}
			scannedFilesCount++
			content := string(contentBytes)
			trimmed := strings.TrimSpace(content)
			ext := strings.ToLower(filepath.Ext(fileName))
			lowerDir := strings.ToLower(filepath.Dir(path))

			if ext == ".pfx" || ext == ".p12" {
				assets = append(assets, keystoreFinding("PKCS#12 keystore", "PKCS#12 (RSA/ECC keys + certificates)", fileName, path,
					"A PKCS#12 keystore was found; it typically holds quantum-vulnerable RSA/ECC private keys and certificates."))
			} else if strings.Contains(lowerDir, ".gnupg") && (fileName == "secring.gpg" || fileName == "pubring.kbx" || strings.Contains(lowerDir, "private-keys-v1.d") || ext == ".gpg" || ext == ".key") {
				assets = append(assets, keystoreFinding("GPG keyring", "OpenPGP (RSA/ECC keys)", fileName, path,
					"A GnuPG keyring was found; OpenPGP keys are typically RSA or ECC and quantum-vulnerable."))
			} else if strings.Contains(content, "-----BEGIN ") {
				for i, cert := range pemCertificates(content) {
					if cert != nil {
						walkCerts[len(assets)+i] = newWalkCert(cert)
					}
				}
				assets = append(assets, AuditPEMBundle(content, fileName, path)...)
			} else if cert, err := x509.ParseCertificate(contentBytes); err == nil {
				// Binary DER certificate (.cer, .crt, .der)
				audit := AuditDERCertificate(cert, fileName, path)
				walkCerts[len(assets)] = newWalkCert(cert)
				assets = append(assets, audit)
			} else if block := derPrivateKey(contentBytes); block != nil {
				assets = append(assets, AuditPEMCertificate(string(pem.EncodeToMemory(block)), fileName, path))
			} else if strings.Contains(strings.ToLower(fileName), "known_hosts") {
				assets = append(assets, AuditKnownHosts(content, fileName, path)...)
			} else if isSSHKeyType(trimmed) || strings.Contains(strings.ToLower(fileName), "authorized_keys") {
				// SSH public key, or a list of them
				assets = append(assets, AuditSSHPublicKeys(content, fileName, path)...)
			} else if strings.HasSuffix(fileName, ".conf") || strings.HasSuffix(fileName, ".config") ||
				strings.Contains(fileName, "sshd_config") || strings.Contains(fileName, "nginx.conf") ||
				strings.HasSuffix(fileName, ".ovpn") || strings.HasSuffix(fileName, ".cfg") ||
				strings.HasSuffix(fileName, ".cnf") || strings.HasSuffix(fileName, ".env") ||
				strings.HasSuffix(fileName, ".yaml") || strings.HasSuffix(fileName, ".yml") {
				// Server / VPN Config Auditor
				audit := AuditConfigFile(fileName, content)
				if audit.IsVulnerable {
					for i, v := range audit.Violations {
						threat := "Symmetric/Protocol Config"
						algo := "Symmetric/Protocol Config"
						if strings.Contains(v.Issue, "Grover") || strings.Contains(v.Issue, "AES-128") || strings.Contains(v.Issue, "3DES") {
							threat = "Grover's Algorithm (Key Halving)"
							algo = "AES-128 / Symmetric Cipher"
						} else if strings.Contains(v.Issue, "Diffie-Hellman") || strings.Contains(v.Issue, "Shor") {
							threat = "Shor's Algorithm (Discrete Log)"
							algo = "Diffie-Hellman (Classical KEX)"
						} else if strings.Contains(v.Issue, "HNDL") || strings.Contains(v.Issue, "Harvest Now") || strings.Contains(v.Issue, "TLS") {
							threat = "Harvest Now, Decrypt Later (HNDL)"
							algo = "Classical TLS / KEX Protocol"
						}
						configViolations = append(configViolations, AuditResult{
							ID:                   fmt.Sprintf("cli-cfg-%s-%d", generateID(), i),
							Type:                 "config",
							Name:                 fmt.Sprintf("%s:Line %d", fileName, v.LineNumber),
							Path:                 path,
							Algorithm:            algo,
							QuantumThreat:        threat,
							IsVulnerable:         true,
							RiskLevel:            v.RiskLevel,
							Status:               "Quantum Vulnerable",
							Description:          fmt.Sprintf("%s (%s)", v.Issue, path),
							Recommendation:       v.Fix,
							Explainer:            fmt.Sprintf("Configuration at line %d permits: \"%s\"", v.LineNumber, v.LineContent),
							ComplianceViolations: []string{"CNSA 2.0", "EO 14028"},
						})
					}
				}
			}

			return nil
		})

		if ctx != nil && ctx.Err() != nil {
			return assets, scannedFilesCount, ctx.Err()
		}
	}

	// Audit Native Operating System Certificate Stores & TLS Configurations (Windows, macOS, Linux)
	storeDesc := "Operating System Native Security Store"
	if osName == "windows" {
		storeDesc = "Windows Certificate Store (Cert:\\LocalMachine, Cert:\\CurrentUser) & Schannel"
	} else if osName == "darwin" {
		storeDesc = "macOS Security Keychains (/Library/Keychains, login.keychain) & System TLS"
	} else if osName == "linux" {
		storeDesc = "Linux System Trust Stores (/etc/ssl/certs, /etc/pki) & Crypto Policies"
	}

	if onProgress != nil {
		onProgress(storeDesc, scannedFilesCount, len(assets)+len(configViolations))
	}
	sysAssets, sysViolations := AuditPlatformSystemStores()
	if osName == "linux" {
		assets = mergeTrustStore(assets, walkCerts, sysAssets)
	} else {
		assets = append(assets, sysAssets...)
	}
	scannedFilesCount += len(sysAssets)
	if len(sysViolations) > 0 {
		configViolations = append(configViolations, sysViolations...)
	}

	allFindings := append(assets, configViolations...)
	if allFindings == nil {
		allFindings = []AuditResult{}
	}
	return allFindings, scannedFilesCount, nil
}

// guiExit turns the result of StartGUI into the closing message and exit code. A
// second instance (or the Exit button) closes the server on purpose: not a failure.
func guiExit(err error) (string, int) {
	switch {
	case err == nil:
		return "", 0
	case errors.Is(err, http.ErrServerClosed):
		return "✓ Post-Quantum Guard GUI closed.", 0
	}
	return fmt.Sprintf("❌ Failed to start Post-Quantum Guard GUI: %v", err), 1
}

// linuxUninstall removes what install-linux.sh, the service and the GUI put on a Linux
// host, like uninstall-linux.sh. Only the fixed paths below are ever deleted. Each
// user's own scan history and enrollment (~/.quarkshield) are kept.
type linuxUninstall struct {
	root    string   // "/" (a temp directory in tests)
	homes   []string // home directories that may hold shortcuts or a per-user install
	isRoot  bool
	command func(name string, args ...string) error

	removed, failed, kept []string
}

func newLinuxUninstall() *linuxUninstall {
	u := &linuxUninstall{root: "/", isRoot: os.Geteuid() == 0, command: func(name string, args ...string) error {
		return exec.Command(name, args...).Run()
	}}
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		u.homes = append(u.homes, home)
	}
	// sudo points HOME at root's home; the shortcuts are in the invoking user's.
	if name := os.Getenv("SUDO_USER"); u.isRoot && name != "" {
		if usr, err := user.Lookup(name); err == nil && filepath.IsAbs(usr.HomeDir) && (len(u.homes) == 0 || usr.HomeDir != u.homes[0]) {
			u.homes = append(u.homes, usr.HomeDir)
		}
	}
	return u
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// remove deletes one known path and records the outcome. A missing path is ignored.
func (u *linuxUninstall) remove(path string, needsRoot bool) {
	if !exists(path) {
		return
	}
	if needsRoot && !u.isRoot {
		u.failed = append(u.failed, path+" (needs root)")
		return
	}
	if err := os.RemoveAll(path); err != nil {
		u.failed = append(u.failed, fmt.Sprintf("%s (%v)", path, err))
		return
	}
	u.removed = append(u.removed, path)
}

func (u *linuxUninstall) run() {
	sys := func(p string) string { return filepath.Join(u.root, p) }

	// The service goes first, so systemd does not restart a deleted binary.
	unit := sys("etc/systemd/system/quarkshield.service")
	if exists(unit) && u.isRoot {
		for _, action := range []string{"stop", "disable"} {
			if err := u.command("systemctl", action, "quarkshield.service"); err != nil {
				u.failed = append(u.failed, fmt.Sprintf("systemctl %s quarkshield.service (%v)", action, err))
			}
		}
		u.remove(unit, true)
		_ = u.command("systemctl", "daemon-reload")
	} else {
		u.remove(unit, true)
	}
	u.remove(sys("etc/quarkshield"), true)     // holds the enrollment token
	u.remove(sys("var/lib/quarkshield"), true) // the service's own state, enrollment included

	// The command: a link to /opt/quarkshield, or the binary itself from older
	// installers. A link to anywhere else was not made by the installer.
	appDir := sys("opt/quarkshield")
	for _, name := range []string{"quarkshield-scanner", "pqc-scanner"} {
		link := sys("usr/local/bin/" + name)
		if target, err := os.Readlink(link); err == nil && filepath.Dir(target) != appDir {
			u.kept = append(u.kept, fmt.Sprintf("%s (links to %s, not created by the installer)", link, target))
			continue
		}
		u.remove(link, true)
	}
	if exists(filepath.Join(appDir, "quarkshield-scanner")) {
		u.remove(appDir, true)
	} else if exists(appDir) {
		u.kept = append(u.kept, appDir+" (does not contain the agent)")
	}

	for _, home := range u.homes {
		u.remove(filepath.Join(home, ".local/share/applications/quarkshield.desktop"), false)
		u.remove(filepath.Join(home, "Desktop/quarkshield.desktop"), false)
		u.remove(filepath.Join(home, ".local/bin/quarkshield-scanner"), false)
		if data := filepath.Join(home, ".quarkshield"); exists(data) {
			u.kept = append(u.kept, data+" (scan history and enrollment)")
		}
	}
}

// report prints what happened and returns the exit code.
func (u *linuxUninstall) report(w io.Writer) int {
	list := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintln(w, title)
		for _, item := range items {
			fmt.Fprintf(w, "   • %s\n", item)
		}
	}
	fmt.Fprintln(w, "==================================================")
	fmt.Fprintln(w, " 🛡️ QuarkShield Post-Quantum Guard — Uninstall")
	list("Removed:", u.removed)
	list("Could not be removed:", u.failed)
	list("Left in place (delete manually if no longer needed):", u.kept)
	code := 0
	switch {
	case len(u.failed) > 0 && !u.isRoot:
		fmt.Fprintln(w, "❌ Uninstall is incomplete. Run it with sudo to remove the system service and files.")
		code = 1
	case len(u.failed) > 0:
		fmt.Fprintln(w, "❌ Uninstall is incomplete.")
		code = 1
	case len(u.removed) > 0:
		fmt.Fprintln(w, "✓ Uninstalled from this workstation.")
	default:
		fmt.Fprintln(w, "Nothing to remove: no installed service, command or shortcut was found.")
	}
	fmt.Fprintln(w, "==================================================")
	return code
}

func main() {
	// Internal push-upgrade entry points (updater.go), handled before anything else:
	//   --agent-version     print the version and exit (self-test of a staged build)
	//   --version           print the version and the FIPS 140-3 mode, for people
	//   --tls-probe-child   run one TLS probe outside FIPS mode (probe_isolation.go)
	//   --upgrade-watchdog  roll back an upgrade that is never confirmed
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "--agent-version":
			fmt.Println(AgentReleaseVersion)
			return
		case "--version":
			fmt.Printf("QuarkShield Post-Quantum Guard %s\n%s\n", AgentReleaseVersion, fipsModeLine())
			return
		case probeChildFlag:
			os.Exit(probeChildMain(os.Stdin, os.Stdout))
		case "--upgrade-watchdog":
			runUpgradeWatchdog()
			return
		}
	}
	tightenLocalPermissions()
	// 1. Define Command-Line Flags
	pathFlag := flag.String("path", ".", "Target local directory path to scan")
	serverFlag := flag.String("server", "https://quarkshield.ai", "QuarkShield central server URL")
	tokenFlag := flag.String("token", "", "QuarkShield.AI Fleet Enrollment Token or License Key (or set QS_TOKEN in the environment)")
	licenseFlag := flag.String("license", "", "QuarkShield Enterprise/Partner License Key")
	registerFlag := flag.Bool("register", false, "Register findings in the central fleet database")
	outputFlag := flag.String("output", "", "Output file path to save report")
	quickFlag := flag.Bool("quick", false, "Quick scan of common locations only: credential folders in your home directory (.ssh, .kube, .gnupg, .aws, .azure, certs, certificates, ssl, keys), your Downloads, Documents and Desktop folders, system certificate, SSH and VPN folders, and the system trust store. OS packages are not included unless the scan is sent to the fleet")
	cbomFlag := flag.Bool("cbom", false, "Format output as standardized CycloneDX 1.6 CBOM JSON")
	guiFlag := flag.Bool("gui", false, "Launch interactive Post-Quantum Guard Web GUI")
	versionFlag := flag.Bool("version", false, "Print the agent version and exit")
	uninstallFlag := flag.Bool("uninstall", false, "Uninstall Post-Quantum Guard from this workstation")
	probeFlag := flag.String("probe", "", "Active outbound TCP/TLS socket probe against target (e.g. microsoft.com:443)")
	adcsFlag := flag.Bool("adcs", false, "Discover Active Directory Certificate Services (Windows) and report the CA inventory to the server")
	pollFlag := flag.Bool("poll", false, "Check the server for pending on-demand commands (e.g. scan-now) and act on them")
	daemonFlag := flag.Bool("daemon", false, "Run as a persistent background service: continuously poll for on-demand commands and perform scheduled syncs (works with no GUI open)")
	sbomFlag := flag.Bool("sbom", true, "Collect the OS-package software bill of materials (openssh-server, nginx, postgresql, openssl, ...) in full and --path scans, and in any scan sent to the fleet. A --quick scan that is not sent to the fleet never includes it. The server uses these components to classify servers and map network services in the Threat Graph. Pass --sbom=false for a crypto-only scan.")

	flag.StringVar(pathFlag, "p", ".", "Target directory path (shorthand)")
	flag.StringVar(serverFlag, "s", "https://quarkshield.ai", "Server URL (shorthand)")
	flag.StringVar(tokenFlag, "t", "", "Fleet enrollment token or license key (shorthand)")
	flag.StringVar(licenseFlag, "l", "", "License key (shorthand)")
	flag.StringVar(licenseFlag, "key", "", "License key alias")
	flag.StringVar(licenseFlag, "k", "", "License key shorthand")
	flag.BoolVar(registerFlag, "r", false, "Register findings (shorthand)")
	flag.StringVar(outputFlag, "o", "", "Output file (shorthand)")
	flag.BoolVar(quickFlag, "q", false, "Quick scan mode (shorthand)")
	flag.BoolVar(cbomFlag, "c", false, "CycloneDX CBOM format (shorthand)")
	flag.BoolVar(guiFlag, "g", false, "Launch Post-Quantum Guard Web GUI (shorthand)")
	flag.BoolVar(uninstallFlag, "u", false, "Uninstall shorthand")

	// Filter out macOS Finder Process Serial Number arguments (e.g. -psn_0_1234567)
	if runtime.GOOS == "darwin" {
		var filtered []string
		for _, a := range os.Args {
			if !strings.HasPrefix(a, "-psn_") {
				filtered = append(filtered, a)
			}
		}
		os.Args = filtered
	}

	flag.Parse()
	if *versionFlag {
		fmt.Println(AgentReleaseVersion)
		return
	}
	// Allow the token to come from the environment so service managers can keep it
	// in a 0600 EnvironmentFile instead of a world-readable unit file / process args.
	if *tokenFlag == "" {
		if envTok := strings.TrimSpace(os.Getenv("QS_TOKEN")); envTok != "" {
			*tokenFlag = envTok
		}
	}

	tokenVal := strings.TrimSpace(*tokenFlag)
	licVal := strings.TrimSpace(*licenseFlag)
	if licVal != "" {
		if tokenVal == "" {
			tokenVal = licVal
		}
		if _, err := ActivateLicense(licVal); err == nil {
			fmt.Println("✓ Local license successfully activated.")
		}
	} else if strings.HasPrefix(strings.ToUpper(tokenVal), "QS-") {
		if _, err := ActivateLicense(tokenVal); err == nil {
			fmt.Println("✓ Local license successfully activated from license key.")
		}
	}

	// Persistent background service (DEF-39): headless, always-on loop that polls for
	// on-demand commands (admin "Pull Telemetry" / bulk pull) every 2 min AND performs
	// the scheduled daily sync — so pulls land even when no GUI app is open. Installed
	// via launchd (macOS), systemd (Linux), or a Windows scheduled task/service.
	if *daemonFlag {
		// Hide any console window when launched as a background service (no-op off Windows).
		detachConsole()
		token := strings.TrimSpace(*tokenFlag)
		if token == "" {
			token = strings.TrimSpace(*licenseFlag)
		}
		if token == "" {
			if cfg := LoadEnrollmentConfig(); cfg.Token != "" {
				token = cfg.Token
			}
		}
		if token == "" {
			fmt.Println("❌ --daemon requires a fleet enrollment token (--token) or a prior enrollment.")
			os.Exit(1)
		}
		server := strings.TrimSpace(*serverFlag)
		if server == "" {
			server = "https://quarkshield.ai"
		}
		hn, _ := os.Hostname()
		fmt.Println("🛡️  QuarkShield agent started in persistent daemon mode (command polling + scheduled sync).")

		runSync := func(reason string) {
			// DEF-55: reproduce the host's REAL inventory (the operator's last scan scope),
			// not a hardcoded quick scan — re-push cached findings first for instant console
			// feedback, then a fresh same-scope rescan. Fixes console pulls under-reporting a
			// custom/full-scanned host; also covers the scheduled daily sync.
			fmt.Printf("📡 %s — reproducing last scan scope and syncing...\n", reason)
			n := runOnDemandPull(server, token, hn, "")
			fmt.Printf("✅ Synced %d assets.\n", n)
		}

		// runProbe handles an on-demand `probe` command: it runs the TLS prober
		// against each validated target and UPLOADS the resulting network_probe
		// findings via the telemetry sync (unlike the standalone --probe CLI,
		// which only prints). This is what populates the Threat & Risk Graph's
		// connects_to / serves arrows.
		runProbe := func(targets []string) {
			if ProbeDisabledLocally() {
				fmt.Println("⏭️  Remote probing is disabled on this host (local opt-out); ignoring probe command.")
				return
			}
			clean := ValidateProbeTargets(targets)
			if len(clean) == 0 {
				fmt.Println("⚠️  Probe command carried no valid targets.")
				return
			}
			fmt.Printf("🌐 On-demand probe of %d target(s) requested by server...\n", len(clean))
			var collected []AuditResult
			for _, t := range clean {
				findings, err := ProbeEndpoint(t)
				if err != nil {
					fmt.Printf("   ✗ %s: %v\n", t, err)
					continue
				}
				fmt.Printf("   ✓ %s: %d finding(s)\n", t, len(findings))
				collected = append(collected, findings...)
			}
			if len(collected) == 0 {
				fmt.Println("⚠️  Probe produced no findings to upload.")
				return
			}
			lic := GetLicenseInfo()
			if err := SendFleetTelemetry(server, token, hn, runtime.GOOS, runtime.GOARCH, "", collected, lic.LicenseKey, lic.TenantName); err != nil {
				fmt.Printf("❌ Probe telemetry failed: %v\n", err)
				return
			}
			fmt.Printf("✅ Uploaded %d network_probe finding(s) from %d endpoint(s).\n", len(collected), len(clean))
		}

		lastSync := time.Time{}
		if cfg := LoadEnrollmentConfig(); cfg.LastSyncTime != "" {
			if t, err := time.Parse(time.RFC3339, cfg.LastSyncTime); err == nil {
				lastSync = t
			}
		}

		recordSelfIdentity()
		AdoptPendingUpgrade()
		ticker := time.NewTicker(2 * time.Minute)
		for {
			// 0. Another process (GUI upgrade, rollback, re-install) replaced our binary.
			restartIfBinaryReplaced()
			// 1. On-demand commands queued by an admin (Pull Telemetry / bulk pull / probe / upgrade).
			if cmds, err := FetchAgentCommands(server, token); err == nil {
				for _, c := range cmds {
					switch c.Command {
					case "scan_and_sync":
						runSync("On-demand pull requested by server")
						lastSync = time.Now()
					case "probe":
						runProbe(c.Args.Targets)
					case "upgrade":
						// Verified download → swap → restart (updater.go). On success this
						// process restarts into the new build and never returns here.
						fmt.Println("⬆️  Agent upgrade requested by server — verifying...")
						if err := PerformUpgrade(server, c.Args); err != nil {
							fmt.Printf("❌ Upgrade not applied: %v\n", err)
						}
					}
				}
			}
			// 2. Scheduled sync (daily by default; honors the enrollment config interval).
			cfg := LoadEnrollmentConfig()
			interval := cfg.SyncIntervalMin
			if interval <= 0 {
				interval = 1440
			}
			if cfg.AutoSyncEnabled && (lastSync.IsZero() || time.Since(lastSync) >= time.Duration(interval)*time.Minute) {
				runSync("Scheduled sync")
				lastSync = time.Now()
			}
			<-ticker.C
		}
	}

	// Handle on-demand command polling (DEF-38): pick up a queued "scan now" and
	// run a scan + telemetry sync in response.
	if *pollFlag {
		token := *tokenFlag
		if token == "" {
			token = *licenseFlag
		}
		if token == "" {
			fmt.Println("❌ --poll requires a fleet enrollment token (--token).")
			os.Exit(1)
		}
		cmds, err := FetchAgentCommands(*serverFlag, token)
		if err != nil {
			fmt.Printf("❌ Failed to check for commands: %v\n", err)
			os.Exit(1)
		}
		wantScan := false
		var probeTargets []string
		for _, c := range cmds {
			switch c.Command {
			case "scan_and_sync":
				wantScan = true
			case "probe":
				probeTargets = append(probeTargets, c.Args.Targets...)
			case "upgrade":
				// One-shot poll mode (Intune/Jamf/cron): apply the verified upgrade.
				// On success the process restarts into the new build.
				fmt.Println("⬆️  Agent upgrade requested by server — verifying...")
				if err := PerformUpgrade(*serverFlag, c.Args); err != nil {
					fmt.Printf("❌ Upgrade not applied: %v\n", err)
				}
			}
		}
		if !wantScan && len(probeTargets) == 0 {
			fmt.Println("✓ No pending commands.")
			os.Exit(0)
		}
		hn, _ := os.Hostname()
		lic := GetLicenseInfo()

		// Collect findings from a scan and/or probe, then upload them together.
		var upload []AuditResult
		if wantScan {
			fmt.Println("📡 On-demand scan requested by the server — scanning...")
			findings, _, scanErr := headlessScan(true, "", *sbomFlag)
			if scanErr != nil {
				fmt.Printf("❌ Scan failed: %v\n", scanErr)
				os.Exit(1)
			}
			upload = append(upload, findings...)
		}
		if len(probeTargets) > 0 {
			if ProbeDisabledLocally() {
				fmt.Println("⏭️  Remote probing is disabled on this host (local opt-out); ignoring probe targets.")
			} else {
				clean := ValidateProbeTargets(probeTargets)
				fmt.Printf("🌐 On-demand probe of %d target(s) requested by server...\n", len(clean))
				for _, t := range clean {
					findings, perr := ProbeEndpoint(t)
					if perr != nil {
						fmt.Printf("   ✗ %s: %v\n", t, perr)
						continue
					}
					fmt.Printf("   ✓ %s: %d finding(s)\n", t, len(findings))
					upload = append(upload, findings...)
				}
			}
		}
		if len(upload) == 0 {
			fmt.Println("✓ Nothing to upload.")
			os.Exit(0)
		}
		if err := SendFleetTelemetry(*serverFlag, token, hn, runtime.GOOS, runtime.GOARCH, "", upload, lic.LicenseKey, lic.TenantName); err != nil {
			fmt.Printf("❌ Telemetry failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("✅ On-demand command complete; %d finding(s) synced.\n", len(upload))
		os.Exit(0)
	}

	// Handle AD CS discovery (Windows, domain-joined host) and report to server.
	if *adcsFlag {
		fmt.Printf("==================================================\n")
		fmt.Printf(" 🏛️  QuarkShield Active Directory Certificate Services Discovery\n")
		fmt.Printf("==================================================\n")
		token := *tokenFlag
		if token == "" {
			token = *licenseFlag
		}
		if token == "" {
			fmt.Println("❌ A fleet enrollment token is required (--token) to report AD CS inventory.")
			os.Exit(1)
		}
		assets, caName, err := DiscoverADCS()
		if err != nil {
			fmt.Printf("❌ AD CS discovery failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("✦ Discovered %d AD CS objects from CA '%s'.\n", len(assets), caName)
		if err := ReportADCS(*serverFlag, token, caName, assets); err != nil {
			fmt.Printf("❌ Failed to report AD CS inventory: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("✅ AD CS inventory reported to QuarkShield.")
		os.Exit(0)
	}

	// Handle Active Network & TLS Probe
	if *probeFlag != "" {
		fmt.Printf("==================================================\n")
		fmt.Printf(" 🌐 QuarkShield Active Network & TLS PQC Prober\n")
		fmt.Printf(" Target: %s\n", *probeFlag)
		fmt.Printf("==================================================\n")

		findings, err := ProbeEndpoint(*probeFlag)
		if err != nil {
			fmt.Printf("❌ Probe error: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("✦ Captured %d cryptographic findings from %s:\n\n", len(findings), *probeFlag)
		for i, f := range findings {
			statusIcon := "❌"
			if !f.IsVulnerable {
				statusIcon = "✅"
			}
			fmt.Printf(" [%d] %s %s [%s]\n", i+1, statusIcon, f.Name, f.Status)
			fmt.Printf("     Algorithm: %s (Key Size: %d)\n", f.Algorithm, f.KeySize)
			fmt.Printf("     Threat:    %s\n", f.QuantumThreat)
			fmt.Printf("     Detail:    %s\n", f.Description)
			fmt.Printf("     Fix:       %s\n\n", f.Recommendation)
		}

		if *outputFlag != "" {
			var outData []byte
			var err error
			if *cbomFlag {
				hName, _ := os.Hostname()
				outData, err = GenerateCycloneDXCBOM(findings, hName, runtime.GOOS)
			} else {
				outData, err = json.MarshalIndent(findings, "", "  ")
			}
			if err == nil {
				err = os.WriteFile(*outputFlag, outData, 0644)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "❌ Failed to write report to %s: %v\n", *outputFlag, err)
				os.Exit(1)
			}
			fmt.Printf("✦ Report saved to: %s\n", *outputFlag)
		}
		return
	}

	// Handle Uninstall
	if *uninstallFlag {
		if runtime.GOOS == "linux" {
			u := newLinuxUninstall()
			u.run()
			os.Exit(u.report(os.Stdout))
		}
		removeBackgroundService()
		unregisterWindowsUninstall()
		fmt.Println("==================================================")
		fmt.Println(" 🛡️ QuarkShield Post-Quantum Guard")
		fmt.Println("    Uninstalled successfully from this workstation.")
		fmt.Println("    Background services & registry removed.")
		fmt.Println("==================================================")
		if runtime.GOOS == "windows" {
			if exePath, err := os.Executable(); err == nil {
				scheduleSelfDelete(exePath)
			}
		}
		os.Exit(0)
	}

	// 2. Interactive Post-Quantum Guard GUI Mode
	// If executed with zero arguments (double-clicked in Windows/Mac/Linux Explorer) OR explicitly with --gui:
	if len(os.Args) == 1 || *guiFlag {
		msg, code := guiExit(StartGUI(48291, *serverFlag, *tokenFlag))
		if msg != "" {
			fmt.Println(msg)
		}
		os.Exit(code)
	}

	// 3. Headless CLI Mode (for scripts, Intune, Jamf, Ansible, CI/CD)
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown-host"
	}
	localIP := getLocalIP()
	osName := runtime.GOOS
	archName := runtime.GOARCH

	// When the report itself goes to stdout, everything for humans goes to stderr so
	// stdout is exactly one JSON document (e.g. `--cbom | jq`).
	sendingTelemetry := tokenVal != "" || *registerFlag
	reportToStdout := *outputFlag == "" && !sendingTelemetry
	var out io.Writer = os.Stdout
	if reportToStdout {
		out = os.Stderr
	}

	fmt.Fprintf(out, "==================================================\n")
	fmt.Fprintf(out, " 🛡️ QuarkShield.AI Host PQC Scanner (v%s)\n", AgentReleaseVersion)
	fmt.Fprintf(out, " Host: %s (%s/%s) | IP: %s\n", hostname, osName, archName, localIP)
	fmt.Fprintf(out, "==================================================\n")

	if *quickFlag {
		fmt.Fprintf(out, "✦ Quick Mode: Auditing standard credential directories...\n")
	} else {
		fmt.Fprintf(out, "Scanning target: %s\n", *pathFlag)
	}

	// Include the OS-package SBOM audit whenever we are enrolling/syncing to the
	// fleet (so the server can classify this host and draw service nodes), or for a
	// full local scan. A pure --quick scan that is NOT syncing stays crypto-only so
	// its stdout output is unchanged. --sbom=false opts out entirely.
	includeSbom := *sbomFlag && (sendingTelemetry || !*quickFlag)
	if includeSbom {
		fmt.Fprintf(out, "✦ Including OS-package SBOM audit (software bill of materials)...\n")
	}

	// Only a path the user asked for has to be readable; the default is best effort.
	scanPath := ""
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "path" || f.Name == "p" {
			scanPath = *pathFlag
		}
	})

	allFindings, scannedFilesCount, err := headlessScan(*quickFlag, scanPath, includeSbom)
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ Scan error: %v\n", err)
		os.Exit(1)
	}

	assetsCount := 0
	configCount := 0
	for _, f := range allFindings {
		if f.Type == "config" {
			configCount++
		} else {
			assetsCount++
		}
	}

	fmt.Fprintf(out, "--------------------------------------------------\n")
	fmt.Fprintf(out, " Scan Complete:\n")
	fmt.Fprintf(out, " • Scanned Files: %d\n", scannedFilesCount)
	fmt.Fprintf(out, " • Cryptographic Assets: %d\n", assetsCount)
	fmt.Fprintf(out, " • Configuration Vulnerabilities: %d\n", configCount)
	fmt.Fprintf(out, " • Total Findings: %d\n", len(allFindings))
	fmt.Fprintf(out, "--------------------------------------------------\n")

	// 4. Serialize Output (CycloneDX 1.6 CBOM vs Standard JSON)
	var outputBytes []byte
	if *cbomFlag {
		cbomData, err := GenerateCycloneDXCBOM(allFindings, hostname, osName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to generate CycloneDX CBOM: %v\n", err)
			outputBytes, _ = json.MarshalIndent(allFindings, "", "  ")
		} else {
			outputBytes = cbomData
		}
	} else {
		outputBytes, _ = json.MarshalIndent(allFindings, "", "  ")
	}

	// 5. Save to Local Scan History & Optional Output File
	cliScanType := "full"
	if *quickFlag {
		cliScanType = "quick"
	} else if *pathFlag != "" {
		cliScanType = "custom"
	}
	_, _ = SaveScanResult(cliScanType, *pathFlag, scannedFilesCount, allFindings)

	reportFailed := false
	if *outputFlag != "" {
		err := os.WriteFile(*outputFlag, outputBytes, 0644)
		if err != nil {
			reportFailed = true
			fmt.Fprintf(os.Stderr, "❌ Failed to write report to %s: %v\n", *outputFlag, err)
		} else {
			fmt.Printf("✓ Report saved to %s\n", *outputFlag)
		}
	} else if reportToStdout {
		fmt.Println(string(outputBytes))
	}

	// 6. Send Telemetry to QuarkShield.AI Central Platform
	if sendingTelemetry {
		lic := GetLicenseInfo()

		// If a license key was provided or token starts with QS-, try activating if not yet licensed
		if !lic.IsLicensed && strings.HasPrefix(strings.ToUpper(tokenVal), "QS-") {
			_, _ = ActivateLicense(tokenVal)
			lic = GetLicenseInfo()
		}

		// Only block if NEITHER a token/key was supplied NOR does the machine have an active license
		if tokenVal == "" && (!lic.IsLicensed || lic.Tier == "trial" || lic.IsExpired) {
			fmt.Println("❌ Error: Fleet synchronization requires an active License Key or Fleet Enrollment Token.")
			fmt.Println("   Pass --token <TOKEN_OR_KEY> or --license <KEY> to enroll this device.")
			os.Exit(1)
		}

		fmt.Printf("📡 Transmitting telemetry to QuarkShield server at %s...\n", *serverFlag)
		err := SendFleetTelemetry(*serverFlag, tokenVal, hostname, osName, archName, localIP, allFindings, lic.LicenseKey, lic.TenantName)
		if err != nil {
			fmt.Printf("❌ Telemetry failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("✓ Success! Machine '%s' enrolled and %d assets synchronized.\n", hostname, len(allFindings))
	}
	if reportFailed {
		os.Exit(1)
	}
}
