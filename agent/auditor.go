package main

import (
	"bufio"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/rand"
	"strings"
	"time"
)

type AuditResult struct {
	ID                   string   `json:"id"`
	Type                 string   `json:"type"`
	Name                 string   `json:"name"`
	Path                 string   `json:"path,omitempty"`
	Algorithm            string   `json:"algorithm"`
	KeySize              int      `json:"keySize,omitempty"`
	HashAlgorithm        string   `json:"hashAlgorithm,omitempty"`
	QuantumThreat        string   `json:"quantumThreat,omitempty"`
	IsVulnerable         bool     `json:"isVulnerable"`
	RiskLevel            string   `json:"riskLevel"`
	Status               string   `json:"status"`
	Description          string   `json:"description"`
	Recommendation       string   `json:"recommendation"`
	RemediationSteps     []string `json:"remediationSteps,omitempty"`
	CodeSnippet          string   `json:"codeSnippet,omitempty"`
	Explainer            string   `json:"explainer"`
	ComplianceViolations []string `json:"complianceViolations"`
	Version              string   `json:"version,omitempty"`
	Ecosystem            string   `json:"ecosystem,omitempty"`
	CveID                string   `json:"cveId,omitempty"`
	Cvss                 float64  `json:"cvss,omitempty"`
	CveDetails           string   `json:"cveDetails,omitempty"`
	Purl                 string   `json:"purl,omitempty"`
	// CMVP/FIPS Stage 4: the host module that performs this finding's cryptography, as a
	// reference into the host module report, and why the two are tied. Empty for data
	// (certificate and key files), which no module on the host can be observed for.
	CryptoModule         string `json:"cryptoModule,omitempty"`
	CryptoModuleEvidence string `json:"cryptoModuleEvidence,omitempty"`
	// Structured facts for the certificate inventory. Nil for anything that is not a
	// certificate, and for public CAs in a trust store.
	Certificate *CertDetail `json:"certificate,omitempty"`
}

type LineViolation struct {
	LineNumber  int    `json:"lineNumber"`
	LineContent string `json:"lineContent"`
	Issue       string `json:"issue"`
	RiskLevel   string `json:"riskLevel"`
	Fix         string `json:"fix"`
}

type ConfigAuditResult struct {
	FileName       string          `json:"fileName"`
	IsVulnerable   bool            `json:"isVulnerable"`
	Violations     []LineViolation `json:"violations"`
	Summary        string          `json:"summary"`
	Recommendation string          `json:"recommendation"`
}

// The three helpers below sort a finding by what is known about it. index.html applies
// the same rules (posture); IsVulnerable alone cannot tell "safe" from "not assessed".

// isPostQuantum reports whether a finding is positively post-quantum. A package never is:
// "secure" on a package means that no known-vulnerable version rule matched.
func isPostQuantum(a AuditResult) bool {
	return !a.IsVulnerable && a.Type != "package" &&
		(a.RiskLevel == "secure" || strings.HasPrefix(a.Status, "Post-Quantum"))
}

// needsReview reports whether a finding could not be assessed.
func needsReview(a AuditResult) bool {
	return strings.HasPrefix(a.Status, "Needs Review")
}

// countsAsVulnerable leaves out findings that need review and informational ones: the
// CAs and remote host keys this computer trusts but does not own. Those keep
// IsVulnerable, because their algorithm is, and the server records it.
func countsAsVulnerable(a AuditResult) bool {
	return a.IsVulnerable && !needsReview(a) && !strings.HasSuffix(a.Status, "(informational)")
}

func generateID() string {
	rand.Seed(time.Now().UnixNano())
	chars := "abcdefghijklmnopqrstuvwxyz0123456789"
	result := make([]byte, 8)
	for i := range result {
		result[i] = chars[rand.Intn(len(chars))]
	}
	return string(result)
}

// parsePrivateKeyDetails reads the algorithm and key size of a PEM private-key block
// (PKCS#1, SEC1/EC, DSA, PKCS#8 or OpenSSH). A size of 0 means it cannot be known:
// traditional PEM encryption leaves only the algorithm readable, and encrypted PKCS#8
// not even that. Returns ok=false when the block is not a key.
func parsePrivateKeyDetails(block *pem.Block) (string, int, bool) {
	if block.Type == "ENCRYPTED PRIVATE KEY" {
		var k struct {
			Algorithm pkix.AlgorithmIdentifier
			Data      []byte
		}
		_, err := asn1.Unmarshal(block.Bytes, &k)
		return unknownEncryptedAlgo, 0, err == nil
	}
	if block.Type == "OPENSSH PRIVATE KEY" {
		algo, size, _, ok := opensshKeyFacts(block.Bytes)
		return algo, size, ok
	}
	if privateKeyEncrypted(block) {
		switch block.Type {
		case "RSA PRIVATE KEY":
			return "RSA", 0, true
		case "EC PRIVATE KEY":
			return "ECDSA", 0, true
		case "DSA PRIVATE KEY":
			return "DSA", 0, true
		}
		return unknownEncryptedAlgo, 0, true
	}
	switch block.Type {
	case "RSA PRIVATE KEY", "DSA PRIVATE KEY":
		if size := modulusBits(block.Bytes); size > 0 {
			return strings.TrimSuffix(block.Type, " PRIVATE KEY"), size, true
		}
	case "EC PRIVATE KEY":
		var k struct {
			Version    int
			PrivateKey []byte
			Curve      asn1.RawValue `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(block.Bytes, &k); err == nil {
			return "ECDSA", namedCurveBits(k.Curve.Bytes), true
		}
	}
	return pkcs8Facts(block.Bytes)
}

// unknownEncryptedAlgo is reported for a key whose algorithm is itself encrypted.
const unknownEncryptedAlgo = "Unknown (encrypted)"

// privateKeyEncrypted reports whether a private-key block is protected by a passphrase.
func privateKeyEncrypted(block *pem.Block) bool {
	if block.Type == "OPENSSH PRIVATE KEY" {
		_, _, encrypted, _ := opensshKeyFacts(block.Bytes)
		return encrypted
	}
	return block.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED")
}

// keyLabel names a key for display. Only families that come in several sizes under one
// name get a size suffix.
func keyLabel(algorithm string, keySize int) string {
	switch algorithm {
	case "RSA", "DSA", "DH", "ECDSA":
		if keySize > 0 {
			return fmt.Sprintf("%s-%d", algorithm, keySize)
		}
	}
	return algorithm
}

// classicalRisk rates a quantum-vulnerable key. The 2048-bit minimum applies to
// RSA/DSA/DH moduli only; a 384-bit elliptic curve key is not weak.
func classicalRisk(algorithm string, keySize int) string {
	switch algorithm {
	case "RSA", "DSA", "DH":
		if keySize > 0 && keySize < 2048 {
			return "critical"
		}
	}
	return "high"
}

// certNotes returns what an operator should know about a certificate beyond its quantum
// risk: its validity, and a classical signature over a post-quantum key.
func certNotes(cert *x509.Certificate, algorithm string, now time.Time) string {
	return classicalSignatureNote(cert, algorithm) + validityNote(cert, now)
}

func classicalSignatureNote(cert *x509.Certificate, algorithm string) string {
	if !algoIsQuantumVulnerable(algorithm) && algoIsQuantumVulnerable(publicKeyOIDNames[signatureOID(cert.Raw)]) {
		return " NOTE: the public key is post-quantum, but the certificate is signed with a classical algorithm."
	}
	return ""
}

// storeKeyFacts classifies the key of an operating system trust store certificate the
// way file scans do.
func storeKeyFacts(cert *x509.Certificate) (algorithm string, keySize int, riskLevel, explainer string) {
	algorithm, keySize = publicKeyFacts(cert)
	switch {
	case !algoIsQuantumVulnerable(algorithm):
		return algorithm, keySize, "secure", postQuantumExplainer
	case algorithm == "RSA":
		explainer = "RSA prime factorization is solved in polynomial time by Shor's Algorithm."
	default:
		explainer = "Elliptic curve discrete logarithm is solved in polynomial time by Shor's Algorithm."
	}
	return algorithm, keySize, classicalRisk(algorithm, keySize), explainer
}

// validityNote says when a certificate is expired, not yet valid, or within 30 days of
// expiry. It gives the date and no day count: the server derives asset ids from the
// description, so text that changed daily would give the same certificate a new id each day.
func validityNote(cert *x509.Certificate, now time.Time) string {
	switch left := cert.NotAfter.Sub(now); {
	case left < 0:
		return fmt.Sprintf(" NOTE: EXPIRED on %s.", cert.NotAfter.Format("2006-01-02"))
	case now.Before(cert.NotBefore):
		return fmt.Sprintf(" NOTE: not valid until %s.", cert.NotBefore.Format("2006-01-02"))
	case left <= 30*24*time.Hour:
		return fmt.Sprintf(" NOTE: expires soon, on %s.", cert.NotAfter.Format("2006-01-02"))
	}
	return ""
}

// postQuantumRecommendation replaces the migration plan for keys that need none.
const postQuantumRecommendation = "No migration needed: this key already uses a NIST post-quantum algorithm. Keep it monitored, and keep private keys in protected storage."

const postQuantumExplainer = "Post-quantum algorithm (NIST FIPS 203/204/205) — resistant to Shor's and Grover's algorithms."

// unparseablePEM reports a PEM file or block that could not be read. It states no
// algorithm and is not counted as vulnerable, but is listed so it is not silently missed.
func unparseablePEM(pemString, assetType, label, path, what string) AuditResult {
	if strings.Contains(pemString, "-----BEGIN PGP PRIVATE KEY") || strings.Contains(pemString, "-----BEGIN PGP PUBLIC KEY") {
		return keystoreFinding("OpenPGP key", "OpenPGP (RSA/ECC keys)", label, path,
			"An armored OpenPGP key was found; OpenPGP keys are typically RSA or ECC and quantum-vulnerable.")
	}
	return AuditResult{
		ID:             generateID(),
		Type:           assetType,
		Name:           label,
		Path:           path,
		Algorithm:      "Unknown",
		RiskLevel:      "low",
		Status:         "Needs Review",
		QuantumThreat:  "Not assessed",
		Description:    fmt.Sprintf("Unparseable %s: the content is damaged or in a format QuarkShield does not read, so no algorithm was determined.", what),
		Recommendation: "Check whether the file is damaged or a placeholder. If it holds real key material, inspect it with OpenSSL.",
		Explainer:      "Listed so the file is not silently missed. It is not evidence of a vulnerable key.",
	}
}

// AuditSSHKey audits public SSH key strings
func AuditSSHKey(keyString string, label string, path string) AuditResult {
	clean := strings.TrimSpace(keyString)
	parts := strings.Fields(clean)

	if len(parts) < 2 {
		return AuditResult{
			ID:             generateID(),
			Type:           "ssh_key",
			Name:           label,
			Path:           path,
			Algorithm:      "Unknown",
			IsVulnerable:   true,
			RiskLevel:      "critical",
			Status:         "Quantum Vulnerable",
			QuantumThreat:  "Shor's Algorithm (DLP/Factorization)",
			Description:    "Invalid or malformed SSH public key format.",
			Recommendation: "Ensure key is formatted as '<key-type> <base64> [comment]'.",
			Explainer:      "Failed to parse public key fields.",
		}
	}

	keyType := parts[0]
	base64Data := parts[1]
	comment := label
	if len(parts) > 2 {
		comment = strings.Join(parts[2:], " ")
	}

	algorithm := "Unknown"
	keySize := 0
	isVulnerable := true
	riskLevel := "high"
	description := ""
	recommendation := ""
	explainer := ""
	complianceViolations := []string{}
	quantumThreat := "Shor's Algorithm (DLP/Factorization)"

	switch keyType {
	case "ssh-rsa":
		algorithm = "RSA"
		if blob, err := base64.StdEncoding.DecodeString(base64Data); err == nil {
			_, keySize, _ = sshBlobFacts(blob)
		}
		isVulnerable = true
		riskLevel = classicalRisk(algorithm, keySize)
		description = fmt.Sprintf("Vulnerable SSH public key utilizing the %s algorithm.", keyLabel(algorithm, keySize))
		explainer = "RSA depends on prime factorization. Shor's algorithm running on a quantum computer solves integer factorization in cubic time, breaking RSA of any bit strength."
		// SSH keys are authentication (signature) keys → FIPS 204 (ML-DSA). SP 800-208 is the
		// LMS/XMSS stateful hash-based-signature standard and does not apply to SSH auth keys.
		complianceViolations = []string{"CNSA 2.0", "NIST FIPS 204 (ML-DSA)", "EO 14028"}
		if keySize > 0 && keySize < 2048 {
			complianceViolations = append(complianceViolations, "NIST SP 800-131A")
		}
		quantumThreat = "Shor's Algorithm (Asymmetric Factorization)"

	case "ssh-dss":
		algorithm = "DSA"
		keySize = 1024 // the only size ssh-dss allows
		isVulnerable = true
		riskLevel = "critical"
		description = "Legacy SSH public key using the insecure DSA algorithm."
		explainer = "DSA is classically broken and completely vulnerable to Shor's algorithm solving discrete logarithms."
		complianceViolations = []string{"NIST SP 800-131A", "CNSA 2.0", "EO 14028"}
		quantumThreat = "Shor's Algorithm (Classically Broken)"

	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ecdsa-sha2-nistp256@openssh.com":
		algorithm = "ECDSA"
		if strings.Contains(keyType, "nistp256") {
			keySize = 256
		} else if strings.Contains(keyType, "nistp384") {
			keySize = 384
		} else {
			keySize = 521
		}
		isVulnerable = true
		riskLevel = "high"
		description = fmt.Sprintf("Vulnerable Elliptic Curve signature (ECDSA) public key on curve P-%d.", keySize)
		explainer = "Elliptic curves rely on the discrete log problem. Shor's algorithm breaks elliptic curves even faster than RSA due to smaller key parameters."
		complianceViolations = []string{"CNSA 2.0", "NIST FIPS 204 (ML-DSA)", "EO 14028"}
		quantumThreat = "Shor's Algorithm (Discrete Log)"

	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		algorithm = "Ed25519"
		keySize = 256
		isVulnerable = true
		riskLevel = "high"
		description = "Vulnerable modern classical Elliptic Curve Signature (Ed25519) public key."
		explainer = "Although Ed25519 is classically secure, the elliptic curve discrete logarithm problem is easily solved by a quantum computer running Shor's algorithm."
		complianceViolations = []string{"CNSA 2.0", "NIST FIPS 204 (ML-DSA)"}
		quantumThreat = "Shor's Algorithm (Discrete Log)"

	case "sntrup761x25519-sha512@openssh.com":
		algorithm = "sntrup761-x25519 (Hybrid)"
		keySize = 858
		isVulnerable = false
		riskLevel = "secure"
		description = "Quantum-safe hybrid key exchange key combining Streamlined NTRU Prime 761 and Curve25519."
		recommendation = "Maintain deployment. Fully compliant with OpenSSH hybrid post-quantum standards."
		explainer = "Lattice-based NTRU Prime secures the exchange from quantum analysis; Curve25519 provides classical assurance."
		complianceViolations = []string{}
		quantumThreat = "Post-Quantum Resilient (Protected against Shor & HNDL)"

	default:
		if strings.Contains(strings.ToLower(keyType), "ml-dsa") || strings.Contains(strings.ToLower(keyType), "dilithium") {
			algorithm = "ML-DSA"
			isVulnerable = false
			riskLevel = "secure"
			description = "NIST Standard Post-Quantum Digital Signature Algorithm (ML-DSA)."
			recommendation = "Secure. Keep monitored."
			explainer = "ML-DSA lattice schemes are secure against both classical and quantum algorithms."
			complianceViolations = []string{}
			quantumThreat = "Post-Quantum Secure"
		} else {
			algorithm = keyType
			isVulnerable = true
			riskLevel = "medium"
			description = fmt.Sprintf("Unrecognized key type: %s.", keyType)
			explainer = "Assume any classical asymmetric key type is quantum-vulnerable unless mathematically proven otherwise."
			// Unrecognized type: we cannot name a specific NIST standard, only the CNSA 2.0
			// transition that applies to any classical asymmetric key.
			complianceViolations = []string{"CNSA 2.0"}
			quantumThreat = "Shor's Algorithm Risk"
		}
	}

	status := "Quantum Vulnerable"
	if !isVulnerable {
		status = "Post-Quantum Secure"
	}

	plan := GenerateRemediation("ssh_key", algorithm, keySize, label, description, path)
	if recommendation == "" {
		recommendation = plan.Recommendation
	}

	return AuditResult{
		ID:                   generateID(),
		Type:                 "ssh_key",
		Name:                 comment,
		Path:                 path,
		Algorithm:            algorithm,
		KeySize:              keySize,
		QuantumThreat:        quantumThreat,
		IsVulnerable:         isVulnerable,
		RiskLevel:            riskLevel,
		Status:               status,
		Description:          description,
		Recommendation:       recommendation,
		RemediationSteps:     plan.Steps,
		CodeSnippet:          plan.CodeSnippet,
		Explainer:            explainer,
		ComplianceViolations: complianceViolations,
	}
}

// isSSHKeyType reports whether s starts with an SSH public key type, including the
// "sk-" types of keys held on a security token.
func isSSHKeyType(s string) bool {
	s = strings.TrimPrefix(s, "sk-")
	return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-")
}

// authorizedKey returns the "<type> <base64> [comment]" part of an authorized_keys
// line, without the options that may precede it. Returns "" when there is no key.
func authorizedKey(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return ""
	}
	if !isSSHKeyType(line) {
		// Options end at the first space outside double quotes; \" is a literal quote.
		quoted, end := false, -1
		for i := 0; i < len(line) && end < 0; i++ {
			switch c := line[i]; {
			case c == '\\' && i+1 < len(line) && line[i+1] == '"':
				i++
			case c == '"':
				quoted = !quoted
			case (c == ' ' || c == '\t') && !quoted:
				end = i
			}
		}
		if end < 0 {
			return ""
		}
		line = strings.TrimSpace(line[end:])
	}
	if !isSSHKeyType(line) || len(strings.Fields(line)) < 2 {
		return ""
	}
	return line
}

// AuditSSHPublicKeys audits every key in a public key or authorized_keys file. Keys in
// a list are named by line. Options are never reported: they can hold commands.
func AuditSSHPublicKeys(content string, fileName string, path string) []AuditResult {
	var results []AuditResult
	for i, line := range strings.Split(content, "\n") {
		key := authorizedKey(line)
		if key == "" {
			continue
		}
		label := fmt.Sprintf("%s:Line %d", fileName, i+1)
		r := AuditSSHKey(key, label, path)
		if r.Name != label {
			r.Name = fmt.Sprintf("%s (%s)", label, r.Name)
		}
		results = append(results, r)
	}
	isList := strings.Contains(strings.ToLower(fileName), "authorized_keys")
	if !isList && len(results) < 2 {
		return []AuditResult{AuditSSHKey(content, fileName, path)}
	}
	return results
}

// AuditKnownHosts lists the server keys this computer trusts. They belong to other
// machines, so they are informational, like the CAs in a trust store. Host names are
// not reported: OpenSSH hashes them so that the file does not reveal them.
//
// They have their own type because the server grades "ssh_key" and "public_key" as this
// computer's keys; for other types it keeps the risk level sent here.
func AuditKnownHosts(content string, fileName string, path string) []AuditResult {
	var results []AuditResult
	for i, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.HasPrefix(fields[0], "@") {
			fields = fields[1:] // @cert-authority or @revoked
		}
		if len(fields) < 3 || strings.HasPrefix(fields[0], "#") || !isSSHKeyType(fields[1]) {
			continue
		}
		r := AuditSSHKey(fields[1]+" "+fields[2], fmt.Sprintf("%s:Line %d (remote host key)", fileName, i+1), path)
		r.Type = "remote_host_key"
		r.Description = fmt.Sprintf("SSH host key of a remote server (%s), trusted by this computer.", keyLabel(r.Algorithm, r.KeySize))
		if r.IsVulnerable {
			r.RiskLevel = "low"
			r.Status = "Remote Host Key (informational)"
			r.Recommendation = "Inventory/awareness only — this public key belongs to a remote SSH server. Its operator replaces it; there is no key on this computer to change. Remove the line only if you no longer connect to that server."
			r.Explainer = "A future quantum computer could forge this server's identity, but the key is managed by the server's operator — not an operator-owned key requiring re-key here."
		}
		r.RemediationSteps, r.CodeSnippet = nil, ""
		results = append(results, r)
	}
	return results
}

// AuditPEMCertificate audits raw PEM file blocks (certificates and keys)
func AuditPEMCertificate(pemString string, label string, path string) AuditResult {
	block, _ := pem.Decode([]byte(pemString))
	if block == nil {
		return unparseablePEM(pemString, "certificate", label, path, "PEM file")
	}

	assetType := "certificate"
	switch {
	case strings.Contains(block.Type, "PRIVATE KEY"):
		assetType = "private_key"
	case strings.HasSuffix(block.Type, "CERTIFICATE REQUEST"):
		assetType = "certificate_request"
	case strings.HasSuffix(block.Type, "PUBLIC KEY"):
		assetType = "public_key"
	case strings.HasSuffix(block.Type, "DH PARAMETERS"):
		assetType = "algorithm"
	}

	algorithm := ""
	keySize := 0
	description := ""
	explainer := "Asymmetric algorithm breakable via Shor's algorithm."
	notes := ""
	// Default when KeyUsage triage below sets neither flag: a certificate is a signed object,
	// so the PQC target is FIPS 204 (ML-DSA). (SP 800-208 = LMS/XMSS, not applicable.)
	complianceViolations := []string{"CNSA 2.0", "NIST FIPS 204 (ML-DSA)", "EO 14028"}
	quantumThreat := "Shor's Algorithm (Asymmetric Factorization/DLP)"

	isKeyEstablishment := false
	isSignature := false
	var certDetail *CertDetail

	parsed := false
	switch assetType {
	case "certificate":
		// "TRUSTED CERTIFICATE" blocks carry OpenSSL trust settings after the certificate.
		der := block.Bytes
		var first asn1.RawValue
		if _, err := asn1.Unmarshal(der, &first); err == nil {
			der = first.FullBytes
		}
		funcTag := "General TLS Certificate"
		if cert, err := x509.ParseCertificate(der); err == nil {
			parsed = true
			algorithm, keySize = publicKeyFacts(cert)
			certDetail = inventoryDetail(cert, path)
			isKeyEstablishment = cert.KeyUsage&(x509.KeyUsageKeyEncipherment|x509.KeyUsageDataEncipherment|x509.KeyUsageKeyAgreement) != 0
			isSignature = cert.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0

			for _, eku := range cert.ExtKeyUsage {
				if eku == x509.ExtKeyUsageServerAuth {
					isKeyEstablishment = true
				}
				if eku == x509.ExtKeyUsageClientAuth || eku == x509.ExtKeyUsageCodeSigning || eku == x509.ExtKeyUsageTimeStamping {
					isSignature = true
				}
			}

			switch algorithm {
			case "RSA":
				explainer = "RSA prime factorization is solved in polynomial time by Shor's Algorithm."
			case "ECDSA":
				explainer = "Elliptic curve discrete log problem is solved by Shor's Algorithm faster than RSA."
			}

			if isKeyEstablishment && !isSignature {
				funcTag = "Key Establishment / Encryption"
				quantumThreat = "Harvest Now, Decrypt Later (HNDL) & Shor's Algorithm"
				explainer = "Certificate utilized for Key Establishment. 🚨 Active HNDL concern: Encrypted traffic recorded today can be retroactively decrypted by a future quantum computer."
				complianceViolations = []string{"CNSA 2.0", "NIST FIPS 203 (ML-KEM)", "EO 14028"}
			} else if isSignature && !isKeyEstablishment {
				funcTag = "Authentication / Digital Signature"
				quantumThreat = "Shor's Algorithm — Future Signature Forgery"
				explainer = "Certificate used for Authentication / Digital Signature — this is an integrity / impersonation risk, NOT a confidentiality / HNDL one. No data-in-transit is exposed today; once a CRQC exists, Shor's algorithm could forge signatures or impersonate this certificate's identity. Migrate signatures to ML-DSA (FIPS 204)."
				complianceViolations = []string{"CNSA 2.0", "NIST FIPS 204 (ML-DSA)", "EO 14028"}
			} else if isKeyEstablishment && isSignature {
				funcTag = "Dual: Key Establishment (HNDL) & Authentication (Shor's)"
				quantumThreat = "Active HNDL (Key Exchange) & Shor's (Signatures)"
				explainer = "Dual-purpose certificate. Subject to both active Harvest Now Decrypt Later (HNDL) traffic recording and future Shor's signature forgery."
				complianceViolations = []string{"CNSA 2.0", "NIST FIPS 203 (ML-KEM)", "NIST FIPS 204 (ML-DSA)"}
			}

			notes = certNotes(cert, algorithm, time.Now())
		} else {
			algorithm, keySize, parsed = spkiFacts(certificateSPKI(der))
		}
		description = fmt.Sprintf("[%s] utilizing %s.", funcTag, keyLabel(algorithm, keySize))
	case "private_key":
		algorithm, keySize, parsed = parsePrivateKeyDetails(block)
		kind := "private key"
		if block.Type == "OPENSSH PRIVATE KEY" {
			kind = "openssh private key" // isSSHPrivateKey looks for this
		}
		description = fmt.Sprintf("%s %s.", keyLabel(algorithm, keySize), kind)
		explainer = "Private key parsed directly. Shor's Algorithm defeats RSA/ECC asymmetric keys; plaintext keys on disk are also a credential-harvesting risk."
		if privateKeyEncrypted(block) {
			explainer = "The key is protected by a passphrase, which does not change its quantum risk: Shor's Algorithm defeats RSA/ECC asymmetric keys."
			if keySize > 0 || !algoIsQuantumVulnerable(algorithm) {
				description = fmt.Sprintf("%s %s (encrypted).", keyLabel(algorithm, keySize), kind)
			} else {
				description = fmt.Sprintf("%s %s (encrypted — size not determinable).", algorithm, kind)
			}
		}
	case "certificate_request":
		algorithm, keySize, parsed = spkiFacts(requestSPKI(block.Bytes))
		description = fmt.Sprintf("certificate request (CSR) for a %s key.", keyLabel(algorithm, keySize))
	case "public_key":
		if block.Type == "RSA PUBLIC KEY" {
			algorithm, keySize = "RSA", modulusBits(block.Bytes)
			parsed = keySize > 0
		} else {
			algorithm, keySize, parsed = spkiFacts(block.Bytes)
		}
		description = fmt.Sprintf("%s public key.", keyLabel(algorithm, keySize))
	case "algorithm":
		algorithm, keySize = "DH", modulusBits(block.Bytes)
		parsed = keySize > 0
		description = fmt.Sprintf("%s key exchange parameters.", keyLabel(algorithm, keySize))
		complianceViolations = []string{"CNSA 2.0", "NIST FIPS 203 (ML-KEM)", "EO 14028"}
	}
	if !parsed {
		return unparseablePEM(pemString, assetType, label, path, strings.ToLower(block.Type)+" block")
	}

	// Decide from the ACTUAL parsed algorithm — otherwise a post-quantum key or
	// certificate (ML-DSA/ML-KEM/…) would be falsely reported as "Quantum Vulnerable"
	// and handed a migration recommendation.
	isVulnerable := algoIsQuantumVulnerable(algorithm)
	riskLevel := classicalRisk(algorithm, keySize)
	status := "Quantum Vulnerable"
	if isVulnerable {
		description = "Quantum-vulnerable " + description
	} else {
		description = "Post-quantum " + description
		quantumThreat = "Post-Quantum Secure"
		riskLevel = "secure"
		status = "Post-Quantum Secure"
		explainer = postQuantumExplainer
		complianceViolations = nil
	}
	if algorithm == unknownEncryptedAlgo {
		status = "Needs Review"
		description = "Encrypted private key — algorithm and size not determinable without the passphrase. Treated as quantum-vulnerable pending review."
	}
	description += notes

	plan := GenerateRemediationWithUsage(assetType, algorithm, keySize, label, description, path, isKeyEstablishment, isSignature)
	if !isVulnerable {
		plan = RemediationPlan{Recommendation: postQuantumRecommendation}
	}

	return AuditResult{
		ID:                   generateID(),
		Type:                 assetType,
		Name:                 label,
		Path:                 path,
		Algorithm:            algorithm,
		KeySize:              keySize,
		QuantumThreat:        quantumThreat,
		IsVulnerable:         isVulnerable,
		RiskLevel:            riskLevel,
		Status:               status,
		Description:          description,
		Recommendation:       plan.Recommendation,
		RemediationSteps:     plan.Steps,
		CodeSnippet:          plan.CodeSnippet,
		Explainer:            explainer,
		ComplianceViolations: complianceViolations,
		Certificate:          certDetail,
	}
}

// AuditConfigFile audits server configuration files for protocols
// redactConfigLine keeps a generic config/.env line's key and the matched
// indicator but strips the value, so secrets in .env-style files are never
// copied into a finding and shipped to the server. Structured protocol configs
// (nginx/ssh cipher lines) keep their raw content elsewhere; only the generic
// key=value branch is redacted, because that is where secret values live.
func redactConfigLine(line string) string {
	trimmed := strings.TrimSpace(line)
	for _, sep := range []string{"=", ":"} {
		if i := strings.Index(trimmed, sep); i > 0 {
			return strings.TrimSpace(trimmed[:i]) + sep + " [value redacted]"
		}
	}
	return "[redacted config line]"
}

// algoIsQuantumVulnerable reports whether a public-key algorithm name is broken
// by a quantum computer (Shor). PQC families (ML-KEM/ML-DSA/SLH-DSA/Kyber/
// Dilithium/SPHINCS/Falcon) are safe; symmetric/hash primitives are only
// Grover-weakened (handled separately, not "vulnerable" here). RSA, ECC/ECDSA,
// DSA, DH, Ed25519, X25519, ElGamal and unknown are vulnerable. Prevents a
// deployed FIPS 203/204 certificate from being mislabeled "Quantum Vulnerable".
func algoIsQuantumVulnerable(algo string) bool {
	a := strings.ToLower(algo)
	for _, safe := range []string{"ml-kem", "mlkem", "ml-dsa", "mldsa", "slh-dsa", "slhdsa", "kyber", "dilithium", "sphincs", "falcon"} {
		if strings.Contains(a, safe) {
			return false
		}
	}
	return true
}

// certStatus is the display status string for a certificate given its verdict.
func certStatus(vuln bool) string {
	if vuln {
		return "Quantum Vulnerable"
	}
	return "Post-Quantum Ready"
}

// AuditPEMBundle audits EVERY PEM block in a file, not just the first — so
// fullchain.pem, combined cert+key files and multi-cert bundles are fully
// classified instead of only their first block.
func AuditPEMBundle(content string, fileName string, path string) []AuditResult {
	var results []AuditResult
	parametersOnly := false
	rest := []byte(content)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "EC PARAMETERS" || block.Type == "DSA PARAMETERS" {
			parametersOnly = true // written ahead of a key by OpenSSL; not a key itself
			continue
		}
		results = append(results, AuditPEMCertificate(string(pem.EncodeToMemory(block)), fileName, path))
		if len(rest) == 0 {
			break
		}
	}
	if len(results) == 0 && !parametersOnly {
		results = append(results, AuditPEMCertificate(content, fileName, path))
	}
	return results
}

// keystoreFinding surfaces a binary keystore (PKCS#12/.pfx, GnuPG keyring) that
// QuarkShield cannot parse inline. Previously these were counted as scanned but
// produced zero findings — a silent miss. Report them as quantum-vulnerable
// pending review, since they hold RSA/ECC private keys by default.
func keystoreFinding(name, algo, fileName, path, desc string) AuditResult {
	return AuditResult{
		ID:                   generateID(),
		Type:                 "keystore",
		Name:                 fmt.Sprintf("%s: %s", name, fileName),
		Path:                 path,
		Algorithm:            algo,
		QuantumThreat:        "Shor's Algorithm (asymmetric keys inside keystore)",
		IsVulnerable:         true,
		RiskLevel:            "high",
		Status:               "Needs Review",
		Description:          desc,
		Recommendation:       "Inspect the keystore and migrate any RSA/ECC/DSA material to NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA).",
		Explainer:            "Keystore detected but not parsed inline (binary format); treated as quantum-vulnerable pending review so it is not silently missed.",
		ComplianceViolations: []string{"CNSA 2.0", "NIST FIPS 203", "NIST FIPS 204"},
	}
}

func AuditConfigFile(fileName string, content string) ConfigAuditResult {
	scanner := bufio.NewScanner(strings.NewReader(content))
	var violations []LineViolation
	isVulnerable := false
	lineNum := 0

	lowerName := strings.ToLower(fileName)
	isNginx := strings.Contains(lowerName, "nginx") || strings.Contains(content, "ssl_ciphers") || strings.Contains(content, "ssl_protocols")
	isSSH := strings.Contains(lowerName, "ssh") || strings.Contains(content, "KexAlgorithms") || strings.Contains(content, "Ciphers")

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		if isNginx {
			if strings.HasPrefix(line, "ssl_protocols") {
				if strings.Contains(line, "TLSv1.0") || strings.Contains(line, "TLSv1.1") {
					isVulnerable = true
					violations = append(violations, LineViolation{
						LineNumber:  lineNum,
						LineContent: line,
						Issue:       "Obsolete TLS versions (TLSv1.0/1.1) enabled.",
						RiskLevel:   "critical",
						Fix:         "Force TLSv1.3 and TLSv1.2 only.",
					})
				}
				if !strings.Contains(line, "TLSv1.3") {
					isVulnerable = true
					violations = append(violations, LineViolation{
						LineNumber:  lineNum,
						LineContent: line,
						Issue:       "TLSv1.3 is not explicitly enabled. TLSv1.3 is required for post-quantum curves.",
						RiskLevel:   "high",
						Fix:         "Update protocols to: 'ssl_protocols TLSv1.2 TLSv1.3;'",
					})
				}
			}

			if strings.HasPrefix(line, "ssl_ciphers") {
				if strings.Contains(line, "RC4") || strings.Contains(line, "3DES") || strings.Contains(line, "MD5") {
					isVulnerable = true
					violations = append(violations, LineViolation{
						LineNumber:  lineNum,
						LineContent: line,
						Issue:       "Classically broken / deprecated algorithms (RC4, 3DES, MD5) enabled — RC4 and MD5 are broken by classical attacks today; 3DES additionally has a weak 112-bit key. Disable regardless of quantum posture.",
						RiskLevel:   "critical",
						Fix:         "Replace with modern AEAD-only ciphers (AES-256-GCM / Chacha20-Poly1305).",
					})
				}
				if strings.Contains(line, "AES128") || strings.Contains(line, "aes128") {
					isVulnerable = true
					violations = append(violations, LineViolation{
						LineNumber:  lineNum,
						LineContent: line,
						Issue:       "Symmetric cipher AES-128 weakened by Grover's Algorithm (effective security halved to 64 bits).",
						RiskLevel:   "high",
						Fix:         "Use AES-256 suites (e.g. ECDHE-ECDSA-AES256-GCM-SHA384) to preserve 128-bit quantum resistance under CNSA 2.0. TLS 1.3 suites are set with ssl_conf_command Ciphersuites.",
					})
				}
			}

			// Key-exchange groups are set by ssl_ecdh_curve, never by ssl_ciphers.
			// When it is absent (or "auto") nginx uses OpenSSL's defaults, which the
			// file cannot tell us; the live TLS probe measures that case.
			if strings.HasPrefix(line, "ssl_ecdh_curve") {
				groups := strings.ToUpper(strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "ssl_ecdh_curve")), "\"'; "))
				if groups != "AUTO" && !strings.Contains(groups, "MLKEM") && !strings.Contains(groups, "KYBER") {
					isVulnerable = true
					violations = append(violations, LineViolation{
						LineNumber:  lineNum,
						LineContent: line,
						Issue:       "ssl_ecdh_curve lists only classical key-exchange groups: Active Harvest Now, Decrypt Later (HNDL) risk.",
						RiskLevel:   "medium",
						Fix:         "With OpenSSL 3.5 or later, use: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1; (older OpenSSL rejects the group name and nginx will not start).",
					})
				}
			}
		} else if isSSH {
			if strings.HasPrefix(line, "KexAlgorithms") {
				if strings.Contains(line, "diffie-hellman-group1-sha1") || strings.Contains(line, "diffie-hellman-group14-sha1") {
					isVulnerable = true
					violations = append(violations, LineViolation{
						LineNumber:  lineNum,
						LineContent: line,
						Issue:       "Weak Diffie-Hellman ciphers with SHA-1 enabled (broken classically + Shor factorization).",
						RiskLevel:   "critical",
						Fix:         "Decommission SHA-1 Diffie-Hellman algorithms.",
					})
				}
				if !strings.Contains(line, "sntrup761x25519") && !strings.Contains(line, "mlkem") {
					isVulnerable = true
					violations = append(violations, LineViolation{
						LineNumber:  lineNum,
						LineContent: line,
						Issue:       "Post-Quantum KEX (sntrup761x25519-sha512 / ML-KEM) not enabled: Active Harvest Now, Decrypt Later (HNDL) risk.",
						RiskLevel:   "medium",
						Fix:         "Prepend 'sntrup761x25519-sha512@openssh.com' to KexAlgorithms to protect SSH sessions against HNDL.",
					})
				}
			}
			if strings.HasPrefix(line, "Ciphers") {
				if strings.Contains(line, "aes128") || strings.Contains(line, "aes-128") {
					isVulnerable = true
					violations = append(violations, LineViolation{
						LineNumber:  lineNum,
						LineContent: line,
						Issue:       "Symmetric cipher AES-128 weakened by Grover's Algorithm (effective security halved to 64 bits).",
						RiskLevel:   "high",
						Fix:         "Upgrade symmetric ciphers to AES-256 (aes256-gcm@openssh.com / aes256-ctr) to maintain 128-bit quantum security.",
					})
				}
				if strings.Contains(line, "3des-cbc") || strings.Contains(line, "blowfish-cbc") || strings.Contains(line, "arcfour") {
					isVulnerable = true
					violations = append(violations, LineViolation{
						LineNumber:  lineNum,
						LineContent: line,
						Issue:       "Weak/legacy symmetric ciphers enabled — RC4 (arcfour) and Blowfish are classically broken; 3DES-CBC has a weak 112-bit key (Grover-relevant). Disable all of these.",
						RiskLevel:   "critical",
						Fix:         "Restrict ciphers to AES-256-GCM and Chacha20-Poly1305.",
					})
				}
			}
		} else {
			lineLower := strings.ToLower(line)
			if strings.Contains(lineLower, "sha1") || strings.Contains(lineLower, "md5") {
				isVulnerable = true
				violations = append(violations, LineViolation{
					LineNumber:  lineNum,
					LineContent: redactConfigLine(line),
					Issue:       "Insecure hash reference (SHA-1 / MD5) detected — these are broken by CLASSICAL collision attacks today (not a quantum/Grover issue). Replace them.",
					RiskLevel:   "high",
					Fix:         "Migrate hashing to SHA-384 or SHA-512 for CNSA 2.0 compliance.",
				})
			}
		}
	}

	summary := fmt.Sprintf("No obvious quantum-vulnerable configurations found in %s.", fileName)
	recommend := "Maintain config."
	if isVulnerable {
		summary = fmt.Sprintf("Discovered %d vulnerabilities in config %s.", len(violations), fileName)
		recommend = "Update configuration parameters to enforce post-quantum algorithms."
	}

	return ConfigAuditResult{
		FileName:       fileName,
		IsVulnerable:   isVulnerable,
		Violations:     violations,
		Summary:        summary,
		Recommendation: recommend,
	}
}

// CycloneDX 1.6 CBOM Data Structures
type CBOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type CBOMAlgoProperties struct {
	Primitive                string `json:"primitive"`
	Curve                    string `json:"curve,omitempty"`
	NistQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel"`
}

// cdxAssetType maps an internal asset type to a valid CycloneDX 1.6
// cryptoProperties.assetType enum value.
func cdxAssetType(t string) string {
	switch strings.ToLower(t) {
	case "certificate", "ca_root":
		return "certificate"
	case "private_key", "public_key", "ssh_key", "remote_host_key", "key", "certificate_request":
		return "related-crypto-material"
	case "network_probe", "protocol", "config":
		return "protocol"
	default:
		return "algorithm"
	}
}

// cdxPrimitive maps an algorithm name to a valid CycloneDX algorithmProperties.primitive.
func cdxPrimitive(algo string) string {
	a := strings.ToLower(algo)
	switch {
	case strings.Contains(a, "rsa"):
		return "pke"
	case strings.Contains(a, "ecdsa"), strings.Contains(a, "ed25519"), strings.Contains(a, "dsa"):
		return "signature"
	case strings.Contains(a, "ecdh"), strings.Contains(a, "kem"), strings.Contains(a, "mlkem"), strings.Contains(a, "x25519"):
		return "kem"
	case strings.Contains(a, "aes"), strings.Contains(a, "chacha"):
		return "ae"
	case strings.Contains(a, "hmac"):
		return "mac"
	case strings.Contains(a, "sha"), strings.Contains(a, "md5"):
		return "hash"
	default:
		return "unknown"
	}
}

type CBOMCryptoProperties struct {
	AssetType           string             `json:"assetType"`
	AlgorithmProperties CBOMAlgoProperties `json:"algorithmProperties"`
}

type CBOMComponent struct {
	Type             string                `json:"type"`
	BomRef           string                `json:"bom-ref"`
	Name             string                `json:"name"`
	Version          string                `json:"version,omitempty"`
	CryptoProperties *CBOMCryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []CBOMProperty        `json:"properties"`
}

type CBOMMetadata struct {
	Timestamp string `json:"timestamp"`
	Component struct {
		Type string `json:"type"`
		Name string `json:"name"`
	} `json:"component"`
}

type CycloneDXCBOM struct {
	BomFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     CBOMMetadata    `json:"metadata"`
	Components   []CBOMComponent `json:"components"`
}

// GenerateCycloneDXCBOM produces a standardized CycloneDX 1.6 Cryptographic Bill of Materials
func GenerateCycloneDXCBOM(assets []AuditResult, hostname string, osName string) ([]byte, error) {
	cbom := CycloneDXCBOM{
		Components:   []CBOMComponent{}, // the schema requires an array, never null
		BomFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: fmt.Sprintf("urn:uuid:quarkshield-cbom-%s-%d", generateID(), time.Now().Unix()),
		Version:      1,
	}
	cbom.Metadata.Timestamp = time.Now().UTC().Format(time.RFC3339)
	cbom.Metadata.Component.Type = "device"
	cbom.Metadata.Component.Name = fmt.Sprintf("%s (%s)", hostname, osName)

	for _, a := range assets {
		qLevel := 0
		if isPostQuantum(a) {
			qLevel = 3
		}

		curve := ""
		if strings.Contains(a.Algorithm, "P-") || strings.Contains(a.Algorithm, "25519") {
			curve = a.Algorithm
		}
		compType := "cryptographic-asset"
		if a.Type == "package" || a.Type == "sbom" || a.Type == "library" || a.Type == "dependency" {
			compType = "library"
		}

		comp := CBOMComponent{
			Type:   compType,
			BomRef: a.ID,
			Name:   a.Name,
			CryptoProperties: &CBOMCryptoProperties{
				AssetType: cdxAssetType(a.Type),
				AlgorithmProperties: CBOMAlgoProperties{
					Primitive:                cdxPrimitive(a.Algorithm),
					Curve:                    curve,
					NistQuantumSecurityLevel: qLevel,
				},
			},
			Properties: []CBOMProperty{
				{Name: "quarkshield:algorithm", Value: a.Algorithm},
				{Name: "quarkshield:keyLength", Value: fmt.Sprintf("%d", a.KeySize)},
				{Name: "quarkshield:quantumStatus", Value: a.Status},
				{Name: "quarkshield:riskLevel", Value: a.RiskLevel},
				{Name: "quarkshield:recommendation", Value: a.Recommendation},
				{Name: "quarkshield:explainer", Value: a.Explainer},
			},
		}
		cbom.Components = append(cbom.Components, comp)
	}

	return json.MarshalIndent(cbom, "", "  ")
}

// AuditDERCertificate audits binary DER encoded certificates (.cer, .crt, .der)
func AuditDERCertificate(cert *x509.Certificate, fileName string, path string) AuditResult {
	algorithm, keySize := publicKeyFacts(cert)
	isVulnerable := algoIsQuantumVulnerable(algorithm)
	riskLevel := classicalRisk(algorithm, keySize)

	subj := cert.Subject.CommonName
	if subj == "" {
		subj = cert.Subject.String()
	}
	if subj == "" {
		subj = fileName
	}

	// Analyze X.509 KeyUsage and ExtendedKeyUsage for functional PQC triaging
	isKeyEstablishment := cert.KeyUsage&(x509.KeyUsageKeyEncipherment|x509.KeyUsageDataEncipherment|x509.KeyUsageKeyAgreement) != 0
	isSignature := cert.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0

	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageServerAuth {
			isKeyEstablishment = true
		}
		if eku == x509.ExtKeyUsageClientAuth || eku == x509.ExtKeyUsageCodeSigning || eku == x509.ExtKeyUsageTimeStamping {
			isSignature = true
		}
	}

	quantumThreat := "Shor's Algorithm (Asymmetric Factorization/DLP)"
	explainer := "Asymmetric algorithm breakable via Shor's algorithm."
	complianceViolations := []string{"CNSA 2.0", "NIST FIPS 204", "EO 14028"}
	funcTag := "General Cryptographic Asset"

	if isKeyEstablishment && !isSignature {
		funcTag = "Key Establishment / Transport Encryption"
		quantumThreat = "Harvest Now, Decrypt Later (HNDL) & Shor's Algorithm"
		explainer = "Certificate utilized for Key Establishment. 🚨 Active HNDL concern: Encrypted traffic recorded today can be retroactively decrypted by a future quantum computer."
		complianceViolations = []string{"CNSA 2.0", "NIST FIPS 203 (ML-KEM)", "EO 14028"}
	} else if isSignature && !isKeyEstablishment {
		funcTag = "Authentication / Digital Signature"
		quantumThreat = "Shor's Algorithm — Future Signature Forgery"
		explainer = "Certificate used for Authentication / Digital Signature — this is an integrity / impersonation risk, NOT a confidentiality / HNDL one. No data-in-transit is exposed today; once a CRQC exists, Shor's algorithm could forge signatures or impersonate this certificate's identity. Migrate signatures to ML-DSA (FIPS 204)."
		complianceViolations = []string{"CNSA 2.0", "NIST FIPS 204 (ML-DSA)", "EO 14028"}
	} else if isKeyEstablishment && isSignature {
		funcTag = "Dual: Key Establishment (HNDL) & Authentication (Shor's)"
		quantumThreat = "Active HNDL (Key Exchange) & Shor's (Signatures)"
		explainer = "Dual-purpose certificate. Subject to both active Harvest Now Decrypt Later (HNDL) traffic recording and future Shor's signature forgery."
		complianceViolations = []string{"CNSA 2.0", "NIST FIPS 203 (ML-KEM)", "NIST FIPS 204 (ML-DSA)"}
	}

	if !isVulnerable {
		quantumThreat = "Post-Quantum Secure"
		riskLevel = "secure"
		explainer = postQuantumExplainer
		complianceViolations = nil
	}

	desc := fmt.Sprintf("X.509 DER Certificate [%s] at %s. Subject: %s. Expiry: %s", funcTag, path, subj, cert.NotAfter.Format("2006-01-02"))
	if notes := certNotes(cert, algorithm, time.Now()); notes != "" {
		desc += "." + notes // the server reads the expiry date up to the full stop
	}
	plan := GenerateRemediationWithUsage("certificate", algorithm, keySize, fileName, desc, path, isKeyEstablishment, isSignature)
	if !isVulnerable {
		plan = RemediationPlan{Recommendation: postQuantumRecommendation}
	}

	return AuditResult{
		ID:                   generateID(),
		Type:                 "certificate",
		Name:                 fmt.Sprintf("%s (%s)", fileName, keyLabel(algorithm, keySize)),
		Path:                 path,
		Algorithm:            keyLabel(algorithm, keySize),
		KeySize:              keySize,
		QuantumThreat:        quantumThreat,
		IsVulnerable:         isVulnerable,
		RiskLevel:            riskLevel,
		Status:               certStatus(isVulnerable),
		Description:          desc,
		Recommendation:       plan.Recommendation,
		RemediationSteps:     plan.Steps,
		CodeSnippet:          plan.CodeSnippet,
		Explainer:            explainer,
		ComplianceViolations: complianceViolations,
		Certificate:          inventoryDetail(cert, path),
	}
}
