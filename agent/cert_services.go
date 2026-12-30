package main

// Which web server uses which certificate (Nginx and Apache).
//
// Configuration is READ, never executed: running "nginx -T" or "apachectl" as root
// during a scan would run another program and its modules. One TLS handshake per
// service then shows whether the running server really serves the configured file.
//
// Handshake addresses come only from local configuration files and must belong to this
// host. Nothing the server sends can add or change one, so the loopback block in
// probe_targets.go (which vets server-supplied targets) is not affected.

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	maxCertServices     = 500
	maxServiceChecks    = 60
	serviceCheckTimeout = 2 * time.Second
	serviceCheckBudget  = 20 * time.Second
	maxConfigFiles      = 1000
	maxIncludeDepth     = 10
	maxStandardCerts    = 1000
	inventoryCacheTTL   = time.Minute
)

// CertService is one TLS service and the certificate its configuration names.
type CertService struct {
	Server      string      `json:"server"` // "nginx" | "apache"
	ServerNames []string    `json:"serverNames,omitempty"`
	Listener    string      `json:"listener"` // "*:443", "10.0.0.5:8443"
	ConfigPath  string      `json:"configPath"`
	CertPath    string      `json:"certPath"`
	KeyPath     string      `json:"keyPath,omitempty"`
	Certificate *CertDetail `json:"certificate,omitempty"` // nil when the file could not be read
	KeyMatch    string      `json:"keyMatch"`              // "match" | "mismatch" | "not_checked"
	LiveCheck   string      `json:"liveCheck"`             // "match" | "different" | "unreachable" | "not_checked"
	Served      *CertDetail `json:"served,omitempty"`      // set only when LiveCheck is "different"

	sni     string // "" = connect without a name
	canTest bool   // false when the handshake could not identify this block
	pair    string // services sharing a listener and name, e.g. RSA and ECDSA certificates
}

// CertInventory is sent with every scan upload. Its presence tells the server that this
// is a full picture of the host, so locations missing from it are gone.
type CertInventory struct {
	Version      int           `json:"version"`
	Certificates []*CertDetail `json:"certificates"`
	Services     []CertService `json:"services"`
	Truncated    bool          `json:"truncated,omitempty"`
}

var (
	inventoryMu  sync.Mutex
	inventoryAt  time.Time
	inventoryVal *CertInventory
)

// HostCertInventory collects the inventory, reusing a result under a minute old because
// an on-demand pull uploads twice (cached findings, then fresh ones).
func HostCertInventory() *CertInventory {
	inventoryMu.Lock()
	defer inventoryMu.Unlock()
	if inventoryVal != nil && time.Since(inventoryAt) < inventoryCacheTTL {
		return inventoryVal
	}
	inv := &CertInventory{Version: 1, Certificates: []*CertDetail{}, Services: []CertService{}}
	if runtime.GOOS != "windows" {
		inv.Certificates, inv.Truncated = collectStandardCerts(standardCertDirs)
		services := append(nginxServices(nginxConfigs), apacheServices(apacheConfigs)...)
		if len(services) > maxCertServices {
			services, inv.Truncated = services[:maxCertServices], true
		}
		for i := range services {
			readServiceFiles(&services[i])
		}
		if !ProbeDisabledLocally() {
			checkServices(services)
		}
		inv.Services = append(inv.Services, services...)
	}
	inventoryVal, inventoryAt = inv, time.Now()
	return inv
}

// certInventoryFor returns nil for an upload that holds only probe results: it says
// nothing about the host's own certificates and must not replace them.
func certInventoryFor(assets []AuditResult) *CertInventory {
	probeOnly := len(assets) > 0
	for _, a := range assets {
		if a.Type != "network_probe" {
			probeOnly = false
			break
		}
	}
	if probeOnly {
		return nil
	}
	return HostCertInventory()
}

// Folders where services and administrators keep their own certificates. Always read,
// because the operator may have chosen a scan path that does not cover them.
var standardCertDirs = []string{
	"/etc/letsencrypt/live",
	"/etc/nginx",
	"/etc/apache2",
	"/etc/httpd",
	"/etc/haproxy",
	"/etc/pki/tls/certs",
	"/etc/pki/ca-trust/source/anchors",
	"/etc/ssl/certs",
	"/usr/local/share/ca-certificates",
	"/etc/kubernetes/pki",
	"/var/lib/kubelet/pki",
	"/etc/docker/certs.d",
}

func collectStandardCerts(dirs []string) ([]*CertDetail, bool) {
	out := []*CertDetail{}
	truncated := false
	for _, dir := range dirs {
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if strings.Count(strings.TrimPrefix(path, dir), "/") > 4 {
					return filepath.SkipDir
				}
				return nil
			}
			switch strings.ToLower(filepath.Ext(path)) {
			case ".pem", ".crt", ".cer", ".der":
			default:
				return nil
			}
			for _, cert := range readCertificates(path) {
				detail := inventoryDetail(cert, path)
				if detail == nil {
					continue
				}
				if len(out) >= maxStandardCerts {
					truncated = true
					return filepath.SkipAll
				}
				out = append(out, detail)
			}
			return nil
		})
	}
	return out, truncated
}

// readCertificates returns every certificate in a PEM or DER file, in file order.
func readCertificates(path string) []*x509.Certificate {
	data, ok := readScanFile(path)
	if !ok {
		return nil
	}
	var out []*x509.Certificate
	for rest := data; len(rest) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" || block.Type == "TRUSTED CERTIFICATE" {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				out = append(out, c)
			}
		}
	}
	if len(out) == 0 {
		if c, err := x509.ParseCertificate(data); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// readServiceFiles loads the configured certificate and compares its key file. Only the
// result of the comparison leaves this function; no key material is kept or sent.
func readServiceFiles(s *CertService) {
	s.KeyMatch, s.LiveCheck = "not_checked", "not_checked"
	certs := readCertificates(s.CertPath)
	if len(certs) == 0 {
		return
	}
	s.Certificate = newCertDetail(certs[0], s.CertPath)
	if s.KeyPath == "" {
		return
	}
	if pub := readKeyPublicPart(s.KeyPath); pub != nil {
		if eq, ok := certs[0].PublicKey.(interface{ Equal(crypto.PublicKey) bool }); ok {
			if eq.Equal(pub) {
				s.KeyMatch = "match"
			} else {
				s.KeyMatch = "mismatch"
			}
		}
	}
}

// readKeyPublicPart returns nil for a missing, encrypted or unsupported key file.
func readKeyPublicPart(path string) crypto.PublicKey {
	data, ok := readScanFile(path)
	if !ok {
		return nil
	}
	for rest := data; len(rest) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil
		}
		if !strings.HasSuffix(block.Type, "PRIVATE KEY") || strings.Contains(block.Type, "ENCRYPTED") {
			continue
		}
		var key any
		if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			key = k
		} else if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			key = k
		} else if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			key = k
		}
		if signer, ok := key.(crypto.Signer); ok {
			return signer.Public()
		}
	}
	return nil
}

// checkServices makes one handshake per listener and name, then compares what was served
// with what is configured. Services sharing both (an RSA and an ECDSA certificate on one
// site) count as different only when NONE of them was served.
func checkServices(services []CertService) {
	deadline := time.Now().Add(serviceCheckBudget)
	local := localAddresses()
	checks := 0
	done := map[string]bool{}
	for i := range services {
		pair := services[i].pair
		if !services[i].canTest || done[pair] {
			continue
		}
		done[pair] = true
		if checks >= maxServiceChecks || time.Now().After(deadline) {
			return
		}
		addrs := dialAddresses(services[i].Listener, local)
		if len(addrs) == 0 {
			continue
		}
		checks++
		served, checked := servedCertificate(addrs, services[i].sni)
		if !checked {
			// The handshake could not be run at all (FIPS mode and no probe child).
			// Leave "not_checked": the service was not found unreachable.
			continue
		}

		var group []int
		matched := false
		for j := i; j < len(services); j++ {
			if services[j].pair != pair || services[j].Certificate == nil {
				continue
			}
			group = append(group, j)
			if served != nil && services[j].Certificate.SHA256 == newCertDetail(served, "").SHA256 {
				services[j].LiveCheck, matched = "match", true
			}
		}
		for _, j := range group {
			switch {
			case served == nil:
				services[j].LiveCheck = "unreachable"
			case !matched:
				services[j].LiveCheck = "different"
				services[j].Served = newCertDetail(served, "")
			}
		}
	}
}

// servedCertificateInProcess makes the handshake in this process. Callers use
// servedCertificate (probe_isolation.go), which moves it to a child process when this
// process is in FIPS 140-3 mode.
func servedCertificateInProcess(addrs []string, sni string) *x509.Certificate {
	for _, addr := range addrs {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: serviceCheckTimeout}, "tcp", addr, &tls.Config{
			ServerName: sni,
			// The certificate is being identified, not trusted, and nothing is sent.
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS10,
		})
		if err != nil {
			continue
		}
		certs := conn.ConnectionState().PeerCertificates
		_ = conn.Close()
		if len(certs) > 0 {
			return certs[0]
		}
	}
	return nil
}

func localAddresses() map[string]bool {
	out := map[string]bool{"127.0.0.1": true, "::1": true}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				out[n.IP.String()] = true
			}
		}
	}
	return out
}

// dialAddresses turns a configured listener into addresses on THIS host, or none.
func dialAddresses(listener string, local map[string]bool) []string {
	host, port, err := net.SplitHostPort(listener)
	if err != nil {
		return nil
	}
	if host == "*" {
		return []string{net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("::1", port)}
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	if ip := net.ParseIP(host); ip != nil && local[ip.String()] {
		return []string{net.JoinHostPort(ip.String(), port)}
	}
	return nil
}

// normalizeListener parses an address from configuration. Both "any" addresses become
// "*", so a site listening on IPv4 and IPv6 is one service.
func normalizeListener(addr, defaultPort string) string {
	addr = strings.Trim(addr, `"'`)
	if addr == "" || strings.HasPrefix(addr, "unix:") {
		return ""
	}
	host, port := "", defaultPort
	switch {
	case isDigits(addr):
		port = addr
	case strings.HasPrefix(addr, "["):
		end := strings.Index(addr, "]")
		if end < 0 {
			return ""
		}
		host = addr[1:end]
		if strings.HasPrefix(addr[end+1:], ":") {
			port = addr[end+2:]
		}
	case strings.Contains(addr, ":"):
		i := strings.LastIndex(addr, ":")
		host, port = addr[:i], addr[i+1:]
	default:
		host = addr
	}
	if port == "*" {
		port = defaultPort
	}
	if !isDigits(port) {
		return ""
	}
	switch host {
	case "", "*", "::", "0.0.0.0", "_default_":
		return "*:" + port
	}
	return net.JoinHostPort(host, port)
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// testName picks the name to send. ok is false when only a pattern is configured.
func testName(names []string) (name string, ok bool) {
	for _, n := range names {
		if n != "" && n != "_" && !strings.ContainsAny(n, "*~$^") && !strings.HasPrefix(n, ".") && net.ParseIP(n) == nil {
			return n, true
		}
	}
	return "", false
}

// siteBlock is one Nginx server block or Apache virtual host, before its certificates
// are read.
type siteBlock struct {
	server     string
	configPath string
	names      []string
	listeners  []string
	isDefault  map[string]bool // listener -> explicitly marked default
	certs      [][2]string     // certificate path, key path
}

// sitesToServices decides what one handshake can prove. A web server answers an unknown
// or missing name with its DEFAULT site, and ignores a second site with the same name, so
// comparing those would report a difference that does not exist.
func sitesToServices(sites []siteBlock) []CertService {
	defaultSite := map[string]int{}
	firstWithName := map[string]int{}
	for i, s := range sites {
		for _, l := range s.listeners {
			if _, seen := defaultSite[l]; !seen {
				defaultSite[l] = i
			}
			for _, n := range s.names {
				key := l + "|" + strings.ToLower(n)
				if _, seen := firstWithName[key]; !seen {
					firstWithName[key] = i
				}
			}
		}
	}
	for i, s := range sites {
		for l := range s.isDefault {
			defaultSite[l] = i
		}
	}

	var out []CertService
	for i, s := range sites {
		for _, l := range s.listeners {
			name, named := testName(s.names)
			canTest := defaultSite[l] == i
			if named {
				canTest = firstWithName[l+"|"+strings.ToLower(name)] == i
			}
			for _, c := range s.certs {
				out = append(out, CertService{
					Server: s.server, ServerNames: capStrings(s.names, maxCertNames), Listener: l,
					ConfigPath: s.configPath, CertPath: c[0], KeyPath: c[1],
					sni: name, canTest: canTest, pair: s.server + "|" + l + "|" + name,
				})
			}
		}
	}
	return out
}

func capStrings(v []string, n int) []string {
	if len(v) > n {
		return v[:n]
	}
	return v
}

// expandInclude resolves an include pattern to regular files, in the order a web server
// loads them.
func expandInclude(pattern, base string) []string {
	if !filepath.IsAbs(pattern) {
		pattern = filepath.Join(base, pattern)
	}
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return nil
	}
	var files []string
	for _, m := range matches {
		if st, err := os.Stat(m); err == nil && st.Mode().IsRegular() {
			files = append(files, m)
		}
	}
	return files
}
