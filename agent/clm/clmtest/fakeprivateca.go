package clmtest

// Pretend private certificate authorities: Vault's PKI signing, AWS Private CA and
// AD CS web enrollment. Each checks the credential the way the real one does and issues
// from the same throwaway CA as the pretend ACME server.

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// PrivateCA holds the knobs and the record of the pretend private CAs.
type PrivateCA struct {
	// Vault.
	VaultToken     string
	VaultRoleID    string
	VaultSecretID  string
	VaultNamespace string // when set, every request must name it
	VaultSealed    bool   // answer 503
	VaultLogins    int
	VaultLastSign  map[string]any

	// AWS Private CA.
	PCAArn          string
	PCADeny         bool
	PCAPendingPolls int
	PCAIssueCalls   int
	PCALastIssue    map[string]any
	pcaCerts        map[string]string // certificate ARN -> PEM leaf
	pcaTokens       map[string]string // idempotency token -> certificate ARN
	pcaPending      map[string]int

	// AD CS.
	ADCSUser     string
	ADCSPassword string
	ADCSTemplate string
	ADCSPending  bool // the request is held for a CA manager
	ADCSDeny     bool
	adcsCerts    map[string][]byte // request id -> leaf DER
}

func (ca *FakeCA) initPrivate() {
	ca.Private = PrivateCA{VaultToken: "hvs.testOnlyVaultToken0123456789", VaultRoleID: "role-0123", VaultSecretID: "secret-id-test-only",
		PCAArn:   "arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/11111111-2222-4333-8444-555555555555",
		pcaCerts: map[string]string{}, pcaTokens: map[string]string{}, pcaPending: map[string]int{},
		ADCSUser: `CORP\svc-clm`, ADCSPassword: "test-only-password", ADCSTemplate: "WebServer", adcsCerts: map[string][]byte{}}
}

// VaultSignURL is the address to put in directory_url for the pretend Vault.
func (ca *FakeCA) VaultSignURL() string { return ca.Server.URL + "/v1/pki_int/sign/web-servers" }

// PCAAPIBase is the address to put in aws_private_ca.api_base.
func (ca *FakeCA) PCAAPIBase() string { return ca.Server.URL + "/pca" }

// ADCSURL is the address to put in directory_url for the pretend AD CS.
func (ca *FakeCA) ADCSURL() string { return ca.Server.URL + "/adcs/certsrv" }

// issueFrom issues for the names in a PEM signing request and returns the leaf.
func (ca *FakeCA) issueFrom(csrPEM string, names []string) ([]byte, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, fmt.Errorf("not a signing request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, fmt.Errorf("the signing request cannot be read")
	}
	if names == nil {
		names = csr.DNSNames
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("the signing request has no names")
	}
	o := &order{names: names}
	if err := ca.issue(o, csr); err != nil {
		return nil, err
	}
	leaf, _ := pem.Decode([]byte(o.chain))
	return leaf.Bytes, nil
}

func certPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// pkcs7 wraps certificates the way AD CS returns a chain.
func pkcs7(certs ...[]byte) []byte {
	seq := func(class, tag int, parts ...[]byte) []byte {
		var all []byte
		for _, p := range parts {
			all = append(all, p...)
		}
		out, _ := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: true, Bytes: all})
		return out
	}
	oid := func(o ...int) []byte { out, _ := asn1.Marshal(asn1.ObjectIdentifier(o)); return out }
	version, _ := asn1.Marshal(1)
	signed := seq(0, 16, version, seq(0, 17), seq(0, 16, oid(1, 2, 840, 113549, 1, 7, 1)), seq(2, 0, certs...), seq(0, 17))
	return seq(0, 16, oid(1, 2, 840, 113549, 1, 7, 2), seq(2, 0, signed))
}

func (ca *FakeCA) servePrivate(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/v1/"):
		ca.serveVault(w, r, p, body)
	case strings.HasPrefix(p, "/pca"):
		ca.servePCA(w, r, body)
	default:
		ca.serveADCS(w, r, strings.TrimPrefix(p, "/adcs/certsrv"), body)
	}
}

func (ca *FakeCA) serveVault(w http.ResponseWriter, r *http.Request, path string, body []byte) {
	v := &ca.Private
	fail := func(status int, msg string) { jsonReply(w, status, map[string]any{"errors": []string{msg}}) }
	if v.VaultSealed {
		fail(503, "Vault is sealed")
		return
	}
	if v.VaultNamespace != "" && strings.Trim(r.Header.Get("X-Vault-Namespace"), "/") != v.VaultNamespace {
		fail(404, "no handler for route")
		return
	}
	var in map[string]any
	if r.Method != http.MethodPost || json.Unmarshal(body, &in) != nil {
		fail(400, "failed to parse JSON input")
		return
	}
	switch path {
	case "/v1/auth/approle/login":
		v.VaultLogins++
		if in["role_id"] != v.VaultRoleID || in["secret_id"] != v.VaultSecretID {
			fail(400, "invalid role or secret ID")
			return
		}
		jsonReply(w, 200, map[string]any{"auth": map[string]any{"client_token": v.VaultToken, "lease_duration": 1200}})
	case "/v1/pki_int/sign/web-servers":
		if r.Header.Get("X-Vault-Token") != v.VaultToken {
			fail(403, "permission denied")
			return
		}
		v.VaultLastSign = in
		csr, _ := in["csr"].(string)
		alt, _ := in["alt_names"].(string)
		if in["format"] != "pem" || alt == "" || in["common_name"] == "" {
			fail(400, "common_name and alt_names are required")
			return
		}
		leaf, err := ca.issueFrom(csr, strings.Split(alt, ","))
		if err != nil {
			fail(400, err.Error())
			return
		}
		// Vault's chain runs from the issuing CA to the root.
		jsonReply(w, 200, map[string]any{"data": map[string]any{"certificate": certPEM(leaf), "issuing_ca": certPEM(ca.inter.Raw),
			"ca_chain": []string{certPEM(ca.inter.Raw), certPEM(ca.root.Raw)}, "serial_number": "00:01"}})
	default:
		fail(404, "no handler for route")
	}
}

func (ca *FakeCA) servePCA(w http.ResponseWriter, r *http.Request, body []byte) {
	v := &ca.Private
	fail := func(kind, msg string) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(400)
		_ = json.NewEncoder(w).Encode(map[string]string{"__type": kind, "message": msg})
	}
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-amz-json-1.1" {
		fail("SerializationException", "POST with application/x-amz-json-1.1 only")
		return
	}
	if code, msg := ca.checkSigV4For(r, body, "us-east-1", "acm-pca"); code != "" {
		fail(code, msg)
		return
	}
	if v.PCADeny {
		fail("AccessDeniedException", "User is not authorized to perform: acm-pca:IssueCertificate")
		return
	}
	var in map[string]any
	if json.Unmarshal(body, &in) != nil || in["CertificateAuthorityArn"] != v.PCAArn {
		fail("ResourceNotFoundException", "The certificate authority does not exist")
		return
	}
	switch r.Header.Get("X-Amz-Target") {
	case "ACMPrivateCA.IssueCertificate":
		v.PCAIssueCalls++
		v.PCALastIssue = in
		token, _ := in["IdempotencyToken"].(string)
		if arn, ok := v.pcaTokens[token]; ok && token != "" {
			jsonReply(w, 200, map[string]string{"CertificateArn": arn})
			return
		}
		raw, err := base64.StdEncoding.DecodeString(fmt.Sprint(in["Csr"]))
		validity, _ := in["Validity"].(map[string]any)
		if err != nil || validity["Type"] != "DAYS" || in["SigningAlgorithm"] != "SHA256WITHECDSA" {
			fail("InvalidArgsException", "The request is not valid for this CA")
			return
		}
		leaf, err := ca.issueFrom(string(raw), nil)
		if err != nil {
			fail("MalformedCSRException", err.Error())
			return
		}
		ca.seq++
		arn := fmt.Sprintf("%s/certificate/%032x", v.PCAArn, ca.seq)
		v.pcaCerts[arn], v.pcaTokens[token], v.pcaPending[arn] = certPEM(leaf), arn, v.PCAPendingPolls
		jsonReply(w, 200, map[string]string{"CertificateArn": arn})
	case "ACMPrivateCA.GetCertificate":
		arn, _ := in["CertificateArn"].(string)
		leaf, ok := v.pcaCerts[arn]
		if !ok {
			fail("ResourceNotFoundException", "The certificate does not exist")
			return
		}
		if v.pcaPending[arn] > 0 {
			v.pcaPending[arn]--
			fail("RequestInProgressException", "Your request is already in progress.")
			return
		}
		jsonReply(w, 200, map[string]string{"Certificate": leaf, "CertificateChain": certPEM(ca.inter.Raw) + certPEM(ca.root.Raw)})
	default:
		fail("UnknownOperationException", "Unknown operation")
	}
}

func (ca *FakeCA) serveADCS(w http.ResponseWriter, r *http.Request, path string, body []byte) {
	v := &ca.Private
	user, pass, ok := r.BasicAuth()
	if !ok || user != v.ADCSUser || pass != v.ADCSPassword {
		w.Header().Set("WWW-Authenticate", `Basic realm="certsrv"`)
		w.WriteHeader(401)
		return
	}
	w.Header().Set("Content-Type", "text/html")
	switch {
	case path == "/certfnsh.asp" && r.Method == http.MethodPost:
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		_ = r.ParseForm()
		if r.PostForm.Get("Mode") != "newreq" || r.PostForm.Get("CertAttrib") != "CertificateTemplate:"+v.ADCSTemplate {
			fmt.Fprint(w, "<html><body>Certificate Request Denied. The request was Denied by Policy Module: the requested certificate template is not supported by this CA.</body></html>")
			return
		}
		if v.ADCSDeny {
			fmt.Fprint(w, "<html><body>Certificate Request Denied. Your certificate request was denied.</body></html>")
			return
		}
		ca.seq++
		id := fmt.Sprint(ca.seq)
		if v.ADCSPending {
			fmt.Fprintf(w, "<html><body><p>Certificate Pending</p>Your certificate request has been received. Your Request Id is %s.</body></html>", id)
			return
		}
		leaf, err := ca.issueFrom(r.PostForm.Get("CertRequest"), nil)
		if err != nil {
			fmt.Fprint(w, "<html><body>Certificate Request Denied. The request is not valid.</body></html>")
			return
		}
		v.adcsCerts[id] = leaf
		fmt.Fprintf(w, `<html><body>Certificate Issued<a href="certnew.cer?ReqID=%s&Enc=b64">Download certificate</a><a href="certnew.p7b?ReqID=%s&Enc=b64">Download certificate chain</a></body></html>`, id, id)
	case path == "/certnew.p7b" && r.Method == http.MethodGet:
		leaf, ok := v.adcsCerts[r.URL.Query().Get("ReqID")]
		if !ok || r.URL.Query().Get("Enc") != "b64" {
			w.WriteHeader(404)
			return
		}
		// AD CS labels the chain as a certificate, and puts the CA certificates first.
		w.Header().Set("Content-Type", "application/x-pkcs7-certificates")
		_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: pkcs7(ca.root.Raw, ca.inter.Raw, leaf)})
	default:
		w.WriteHeader(404)
	}
}
