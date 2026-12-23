package main

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"time"
)

// IANA TLS supported-group codes for the hybrid ML-KEM groups. Declared by value
// because crypto/tls only names the two NIST-curve groups from Go 1.26.
const (
	groupSecP256r1MLKEM768  tls.CurveID = 0x11eb
	groupX25519MLKEM768     tls.CurveID = 0x11ec
	groupSecP384r1MLKEM1024 tls.CurveID = 0x11ed
)

// describeGroup names a negotiated key-exchange group and reports whether it is
// a hybrid ML-KEM group, with the size to record: the ML-KEM parameter set for
// hybrids, the curve size otherwise.
func describeGroup(id tls.CurveID) (name string, quantumSafe bool, size int) {
	switch id {
	case groupX25519MLKEM768:
		return "X25519MLKEM768 (NIST FIPS 203 Hybrid)", true, 768
	case groupSecP256r1MLKEM768:
		return "SecP256r1MLKEM768 (NIST FIPS 203 Hybrid)", true, 768
	case groupSecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024 (NIST FIPS 203 Hybrid)", true, 1024
	case tls.X25519:
		return "X25519 (Classical ECDH)", false, 256
	case tls.CurveP256:
		return "secp256r1 / P-256 (Classical ECDH)", false, 256
	case tls.CurveP384:
		return "secp384r1 / P-384 (Classical ECDH)", false, 384
	case tls.CurveP521:
		return "secp521r1 / P-521 (Classical ECDH)", false, 521
	}
	return fmt.Sprintf("Curve 0x%04x", uint16(id)), false, 256
}

// certNotes describes what is wrong with a served certificate beyond its
// algorithm: its validity dates and why its chain did not verify. It does not
// change the quantum risk level. Returns "" when there is nothing to report.
func certNotes(leaf *x509.Certificate, verifyErr error, host string, now time.Time) string {
	var notes string
	expiry := leaf.NotAfter.Format("2006-01-02")
	switch left := leaf.NotAfter.Sub(now); {
	case left < 0:
		notes += fmt.Sprintf(" NOTE: EXPIRED on %s.", expiry)
	case now.Before(leaf.NotBefore):
		notes += fmt.Sprintf(" NOTE: not yet valid until %s.", leaf.NotBefore.Format("2006-01-02"))
	case left <= 30*24*time.Hour:
		notes += fmt.Sprintf(" NOTE: expires in %d days (%s).", int(math.Ceil(left.Hours()/24)), expiry)
	}
	if verifyErr == nil {
		return notes
	}

	// Verification stops at the first failure, so check self-signature and
	// hostname separately rather than letting one hide the others.
	var reasons []string
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	var unknown x509.UnknownAuthorityError
	selfSigned := string(leaf.RawSubject) == string(leaf.RawIssuer) &&
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
	if errors.As(verifyErr, &invalid) && invalid.Reason == x509.Expired {
		reasons = append(reasons, "expired or not yet valid")
	}
	if selfSigned {
		reasons = append(reasons, "self-signed")
	} else if errors.As(verifyErr, &unknown) {
		reasons = append(reasons, "unknown authority")
	}
	if errors.As(verifyErr, &hostname) || leaf.VerifyHostname(host) != nil {
		reasons = append(reasons, "hostname mismatch")
	}
	if len(reasons) == 0 {
		reasons = append(reasons, verifyErr.Error())
	}
	return notes + fmt.Sprintf(" NOTE: certificate chain did not verify (%s).", strings.Join(reasons, ", "))
}

// ProbeEndpoint performs an active outbound TCP/TLS socket handshake against a target host:port
// and audits for active HNDL, Shor's algorithm, and Grover's algorithm vulnerabilities.
func ProbeEndpoint(rawTarget string) ([]AuditResult, error) {
	target := strings.TrimSpace(rawTarget)
	target = strings.TrimPrefix(target, "https://")
	target = strings.TrimPrefix(target, "http://")
	target = strings.Split(target, "/")[0] // strip paths

	host := target
	port := "443"
	if strings.Contains(target, ":") {
		h, p, err := net.SplitHostPort(target)
		if err == nil {
			host = h
			port = p
		}
	} else {
		target = net.JoinHostPort(host, port)
	}

	dialer := &net.Dialer{Timeout: 6 * time.Second}
	tlsConfig := &tls.Config{
		ServerName: host,
		CurvePreferences: []tls.CurveID{
			groupX25519MLKEM768,
			groupSecP256r1MLKEM768,
			groupSecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
			tls.CurveP521,
		},
		InsecureSkipVerify: false,
	}

	var verifyErr error // why the chain did not verify, reported on the leaf certificate
	conn, err := tls.DialWithDialer(dialer, "tcp", target, tlsConfig)
	if err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			verifyErr = certErr.Err
		}
		// If verification failed due to internal CA or self-signed cert, retry with InsecureSkipVerify
		// to still inspect the cryptographic parameters and certificate chain
		tlsConfig.InsecureSkipVerify = true
		conn, err = tls.DialWithDialer(dialer, "tcp", target, tlsConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to establish outbound TCP/TLS socket to %s: %w", target, err)
		}
	}
	defer conn.Close()

	cs := conn.ConnectionState()
	var findings []AuditResult

	// 1. Key Exchange Group / Curve (Active HNDL Threat Assessment)
	curveName, isQuantumSafeKEM, groupSize := describeGroup(cs.CurveID)

	if isQuantumSafeKEM {
		findings = append(findings, AuditResult{
			ID:                   generateID(),
			Type:                 "network_probe",
			Name:                 fmt.Sprintf("%s - TLS Key Exchange", host),
			Path:                 target,
			Algorithm:            curveName,
			KeySize:              groupSize,
			QuantumThreat:        "Post-Quantum Protected (NIST FIPS 203 ML-KEM)",
			IsVulnerable:         false,
			RiskLevel:            "low",
			Status:               "Post-Quantum Secure",
			Description:          fmt.Sprintf("Outbound TLS 1.3 socket to %s negotiated quantum-safe %s hybrid KEM.", host, curveName),
			Recommendation:       "Endpoint is actively hardened against Harvest Now, Decrypt Later (HNDL). Continue monitoring.",
			RemediationSteps:     []string{"No immediate action required for key encapsulation."},
			CodeSnippet:          fmt.Sprintf("# Negotiated Key Share: %s\n# Standard: NIST FIPS 203 ML-KEM-%d", curveName, groupSize),
			Explainer:            "Hybrid lattice-based key encapsulation protects ephemeral secrets against CRQC decryption.",
			ComplianceViolations: []string{},
		})
	} else {
		findings = append(findings, AuditResult{
			ID:             generateID(),
			Type:           "network_probe",
			Name:           fmt.Sprintf("%s - TLS Key Exchange", host),
			Path:           target,
			Algorithm:      curveName,
			KeySize:        groupSize,
			QuantumThreat:  "Harvest Now, Decrypt Later (HNDL) & Shor's Algorithm",
			IsVulnerable:   true,
			RiskLevel:      "critical",
			Status:         "Quantum Vulnerable",
			Description:    fmt.Sprintf("🚨 Outbound TLS socket to %s fell back to classical %s. Traffic is vulnerable to recording and retroactive decryption.", host, curveName),
			Recommendation: "Configure TLS reverse proxy / edge termination to negotiate X25519MLKEM768 hybrid KEM to eliminate active HNDL exposure.",
			RemediationSteps: []string{
				"Update server TLS configuration (Nginx, Envoy, Cloudflare) to enable Post-Quantum supported_groups.",
				"Mandate TLS 1.3 with X25519MLKEM768 (curve ID 0x11ec) hybrid key share.",
				"In Java / Spring Boot services, autowire PqcStarterLib HybridHandshakeOrchestrator to secure inter-service communication.",
			},
			CodeSnippet: `// Spring Boot (PqcStarterLib) Remediation: NIST FIPS 203 ML-KEM Session Key Exchange
@Autowired
private HybridHandshakeOrchestrator pqcHandshake;

HandshakeSession session = pqcHandshake.establishHybridSession("` + host + `");
byte[] sharedSecret = session.getDerivedKey(); // HKDF(ECDHE-P384 || Kyber-768)`,
			Explainer:            "Classical ECDH key exchange is completely solvable by Shor's Algorithm running on a future quantum computer.",
			ComplianceViolations: []string{"NIST FIPS 203", "NSA CNSA 2.0", "EO 14028"},
		})
	}

	// 2. Peer Certificates (Leaf, Intermediates, Root - Shor's Algorithm Assessment)
	for i, cert := range cs.PeerCertificates {
		certAlgo := "RSA"
		keySize := 2048
		switch cert.PublicKeyAlgorithm {
		case x509.RSA:
			certAlgo = "RSA"
			if rsaKey, ok := cert.PublicKey.(*rsa.PublicKey); ok && rsaKey != nil && rsaKey.N != nil {
				keySize = rsaKey.N.BitLen()
			}
		case x509.ECDSA:
			certAlgo = "ECDSA"
			keySize = 256
			if ecdsaKey, ok := cert.PublicKey.(*ecdsa.PublicKey); ok && ecdsaKey != nil && ecdsaKey.Params() != nil {
				keySize = ecdsaKey.Params().BitSize
			}
		default:
			certAlgo = cert.PublicKeyAlgorithm.String()
		}

		label := fmt.Sprintf("%s (Leaf Cert)", cert.Subject.CommonName)
		if i > 0 {
			label = fmt.Sprintf("%s (Intermediate CA %d)", cert.Subject.CommonName, i)
		}
		if cert.Subject.CommonName == cert.Issuer.CommonName {
			label = fmt.Sprintf("%s (Root Trust Anchor)", cert.Subject.CommonName)
		}

		desc := fmt.Sprintf("X.509 Certificate in peer chain. Subject: %s. Signature: %s. Expiry: %s.",
			cert.Subject.CommonName, cert.SignatureAlgorithm.String(), cert.NotAfter.Format("2006-01-02"))
		if i == 0 {
			desc += certNotes(cert, verifyErr, host, time.Now())
		}

		findings = append(findings, AuditResult{
			ID:             generateID(),
			Type:           "network_probe",
			Name:           label,
			Path:           target,
			Algorithm:      fmt.Sprintf("%s-%d", certAlgo, keySize),
			KeySize:        keySize,
			QuantumThreat:  "Shor's Algorithm (Asymmetric Factorization/DLP)",
			IsVulnerable:   algoIsQuantumVulnerable(certAlgo),
			RiskLevel:      "high",
			Status:         certStatus(algoIsQuantumVulnerable(certAlgo)),
			Description:    desc,
			Recommendation: fmt.Sprintf("⚠️ SHOR'S FORGERY RISK: Upgrade certificate chain to support NIST FIPS 204 (ML-DSA) composite signatures prior to CRQC realization."),
			RemediationSteps: []string{
				"Plan migration of public key infrastructure to dual-signature composite certificates (ML-DSA + classical).",
				"Audit issuing Certificate Authority roadmap for post-quantum intermediate root availability.",
				"Prepare client trust stores to accept NIST FIPS 204 (ML-DSA / Dilithium) certificates.",
			},
			CodeSnippet: `# Verify certificate chain and signature algorithms:
openssl s_client -connect ` + target + ` -servername ` + host + ` -showcerts`,
			Explainer:            "RSA and ECDSA signatures can be forged by Shor's algorithm, allowing adversaries to impersonate servers.",
			ComplianceViolations: []string{"NIST FIPS 204", "CNSA 2.0"},
			Certificate:          newCertDetail(cert, ""),
		})
	}

	// 3. Negotiated Symmetric Cipher Suite (Grover's Algorithm Assessment)
	cipherName := tls.CipherSuiteName(cs.CipherSuite)
	is128Bit := strings.Contains(cipherName, "128")
	if is128Bit {
		findings = append(findings, AuditResult{
			ID:             generateID(),
			Type:           "network_probe",
			Name:           fmt.Sprintf("%s - Symmetric Cipher (%s)", host, cipherName),
			Path:           target,
			Algorithm:      cipherName,
			KeySize:        128,
			QuantumThreat:  "Grover's Algorithm (Symmetric Halving to 64-bit)",
			IsVulnerable:   true,
			RiskLevel:      "medium",
			Status:         "Quantum Vulnerable",
			Description:    fmt.Sprintf("Negotiated 128-bit symmetric cipher (%s). Grover's algorithm halves effective quantum security to 64 bits.", cipherName),
			Recommendation: "Upgrade server and client cipher suites to mandate 256-bit encryption (TLS_AES_256_GCM_SHA384 / ChaCha20-Poly1305) satisfying CNSA 2.0.",
			RemediationSteps: []string{
				"Enforce TLS_AES_256_GCM_SHA384 in server cipher suite preferences.",
				"Deprecate 128-bit ciphers across TLS 1.3 and TLS 1.2 configurations.",
			},
			CodeSnippet:          "# Mandate 256-bit encryption for TLS 1.3 in Nginx:\nssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;",
			Explainer:            "Grover's quadratic speedup reduces 128-bit keys to 64 bits of security, making brute-force feasible on large quantum hardware.",
			ComplianceViolations: []string{"NSA CNSA 2.0"},
		})
	}

	return findings, nil
}
