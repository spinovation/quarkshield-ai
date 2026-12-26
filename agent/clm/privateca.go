package clm

// Private certificate authorities that issue without ACME: HashiCorp Vault's PKI secrets
// engine, AWS Private CA, and Microsoft AD CS web enrollment.
//
// These CAs ask for no DNS proof. What stands in its place is the CA's own policy (the
// Vault role, the AWS IAM policy and template, the AD CS template) and the runner's
// credential for it. The grant still decides which CA is asked and for which names: the
// runner sends the signing request the grant allows and refuses a certificate that
// carries anything else.
//
// The CA's credential is a file on the runner. It never goes to QuarkShield.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// VaultConfig is the "vault" part of a connector. The connector's directory_url is the
// signing address: https://<vault>/v1/<mount>/sign/<role>.
type VaultConfig struct {
	// TokenFile holds a Vault token. Use it, or an AppRole (RoleID and SecretIDFile).
	TokenFile    string `json:"token_file,omitempty"`
	RoleID       string `json:"role_id,omitempty"`
	SecretIDFile string `json:"secret_id_file,omitempty"`
	// AuthMount is where the AppRole method is mounted. Empty means approle.
	AuthMount string `json:"auth_mount,omitempty"`
	// Namespace is the Vault Enterprise or HCP namespace.
	Namespace string `json:"namespace,omitempty"`
	// TTL asks for a lifetime such as 720h. Empty means the role's default.
	TTL string `json:"ttl,omitempty"`
}

// AWSPrivateCAConfig is the "aws_private_ca" part of a connector. The connector's
// directory_url is AWSPrivateCAAddress(CAArn).
type AWSPrivateCAConfig struct {
	CAArn           string `json:"ca_arn"`
	CredentialsFile string `json:"credentials_file,omitempty"`
	InstanceRole    bool   `json:"instance_role,omitempty"`
	// SigningAlgorithm must fit the CA's key, for example SHA256WITHRSA or SHA384WITHECDSA.
	SigningAlgorithm string `json:"signing_algorithm"`
	ValidityDays     int    `json:"validity_days"`
	// TemplateArn is the certificate template. Empty means the server certificate
	// template, EndEntityServerAuthCertificate/V1.
	TemplateArn string `json:"template_arn,omitempty"`
	// APIBase replaces the service's public address, for a VPC endpoint or a test.
	APIBase string `json:"api_base,omitempty"`
}

// ADCSConfig is the "adcs" part of a connector. The connector's directory_url is the web
// enrollment address: https://<server>/certsrv.
type ADCSConfig struct {
	// Template is the certificate template's name (not its display name).
	Template string `json:"template"`
	// CredentialsFile holds {"username": "...", "password": "..."} for an account that
	// may enroll with the template. It is sent with HTTP Basic authentication over TLS.
	CredentialsFile string `json:"credentials_file"`
}

var (
	vaultPathRe      = regexp.MustCompile(`^/v1/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*/sign/[A-Za-z0-9._-]+$`)
	vaultIDRe        = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	vaultNamespaceRe = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*/?$`)
	vaultTTLRe       = regexp.MustCompile(`^[1-9][0-9]{0,5}[smhd]$`)
	awsPCAArnRe      = regexp.MustCompile(`^arn:(aws|aws-us-gov):acm-pca:([a-z]{2}(-gov)?-[a-z]+-[0-9]):([0-9]{12}):certificate-authority/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	awsTemplateArnRe = regexp.MustCompile(`^arn:(aws|aws-us-gov):acm-pca:::template/[A-Za-z0-9_]+/V[0-9]+$`)
	adcsTemplateRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	adcsReqIDRe      = regexp.MustCompile(`certnew\.cer\?ReqID=([0-9]{1,12})&`)
	adcsPendingRe    = regexp.MustCompile(`(?i)Your Request Id is ([0-9]{1,12})`)
	awsPCAAlgorithms = map[string]bool{"SHA256WITHRSA": true, "SHA384WITHRSA": true, "SHA512WITHRSA": true,
		"SHA256WITHECDSA": true, "SHA384WITHECDSA": true, "SHA512WITHECDSA": true}
)

// AWSPrivateCAAddress is the address that stands for an AWS Private CA in a grant and in
// runner.json:
//
//	https://acm-pca.<region>.amazonaws.com/<account>/certificate-authority/<CA id>
//
// It is the CA's ARN written as an address, so the approver pins the exact CA.
func AWSPrivateCAAddress(arn string) (string, error) {
	m := awsPCAArnRe.FindStringSubmatch(arn)
	if m == nil || (m[1] == "aws-us-gov") != strings.HasPrefix(m[2], "us-gov-") {
		return "", errors.New("ca_arn is not the ARN of an AWS Private CA")
	}
	return "https://acm-pca." + m[2] + ".amazonaws.com/" + m[4] + "/certificate-authority/" + m[5], nil
}

// checkPrivateCA checks a connector of a private CA type.
func (c *ConnectorConfig) checkPrivateCA() error {
	if c.DNS != (DNSConfig{}) || c.DNSCheck != "" || c.DNSWaitSeconds != 0 || c.NoFollowCNAME {
		return fmt.Errorf("a %s connector asks for no DNS proof, so dns, dns_check, dns_wait_seconds and no_follow_cname are not used", c.Type)
	}
	if c.TermsAgreed || c.ContactEmail != "" {
		return fmt.Errorf("terms_agreed and contact_email are not used with a %s connector", c.Type)
	}
	blocks := 0
	for _, set := range []bool{c.Vault != nil, c.AWSPrivateCA != nil, c.ADCS != nil} {
		if set {
			blocks++
		}
	}
	u, err := url.Parse(c.DirectoryURL)
	if err != nil {
		return errors.New("directory_url must be an https address")
	}
	switch c.Type {
	case "vault":
		v := c.Vault
		if v == nil || blocks != 1 {
			return errors.New(`a vault connector needs a "vault" part and no other CA part`)
		}
		if !vaultPathRe.MatchString(u.Path) {
			return errors.New("directory_url must be the Vault signing address, https://<vault>/v1/<mount>/sign/<role>")
		}
		approle := v.RoleID != "" || v.SecretIDFile != ""
		if (v.TokenFile != "") == approle {
			return errors.New("set vault.token_file, or vault.role_id with vault.secret_id_file")
		}
		if approle && (!vaultIDRe.MatchString(v.RoleID) || v.SecretIDFile == "") {
			return errors.New("an AppRole needs both vault.role_id and vault.secret_id_file")
		}
		if v.AuthMount != "" && (!approle || !vaultIDRe.MatchString(v.AuthMount)) {
			return errors.New("vault.auth_mount is the name the AppRole method is mounted under")
		}
		if v.Namespace != "" && (len(v.Namespace) > 200 || !vaultNamespaceRe.MatchString(v.Namespace)) {
			return errors.New("vault.namespace has characters that are not allowed")
		}
		if v.TTL != "" && !vaultTTLRe.MatchString(v.TTL) {
			return errors.New("vault.ttl must be a lifetime such as 720h or 30d")
		}
	case "aws-private-ca":
		a := c.AWSPrivateCA
		if a == nil || blocks != 1 {
			return errors.New(`an aws-private-ca connector needs an "aws_private_ca" part and no other CA part`)
		}
		address, err := AWSPrivateCAAddress(a.CAArn)
		if err != nil {
			return fmt.Errorf("aws_private_ca.%v", err)
		}
		if c.DirectoryURL != address {
			return fmt.Errorf("directory_url must be %s for this CA", address)
		}
		if (a.CredentialsFile != "") == a.InstanceRole {
			return errors.New("set exactly one of aws_private_ca.credentials_file and aws_private_ca.instance_role")
		}
		if !awsPCAAlgorithms[a.SigningAlgorithm] {
			return errors.New("aws_private_ca.signing_algorithm must fit the CA's key: SHA256WITHRSA, SHA384WITHRSA, SHA512WITHRSA, SHA256WITHECDSA, SHA384WITHECDSA or SHA512WITHECDSA")
		}
		if a.ValidityDays < 1 || a.ValidityDays > 825 {
			return errors.New("aws_private_ca.validity_days must be from 1 to 825")
		}
		if a.TemplateArn != "" && !awsTemplateArnRe.MatchString(a.TemplateArn) {
			return errors.New("aws_private_ca.template_arn is not the ARN of a certificate template")
		}
		if a.APIBase != "" && !urlRe.MatchString(a.APIBase) {
			return errors.New("aws_private_ca.api_base must be an https address")
		}
	case "adcs":
		a := c.ADCS
		if a == nil || blocks != 1 {
			return errors.New(`an adcs connector needs an "adcs" part and no other CA part`)
		}
		if !strings.HasSuffix(strings.ToLower(u.Path), "/certsrv") {
			return errors.New("directory_url must be the AD CS web enrollment address, https://<server>/certsrv")
		}
		if !adcsTemplateRe.MatchString(a.Template) {
			return errors.New("adcs.template must be the certificate template's name, without spaces")
		}
		if a.CredentialsFile == "" {
			return errors.New("adcs.credentials_file is required")
		}
	default:
		return errors.New("type must be acme, vault, aws-private-ca or adcs")
	}
	return nil
}

// CAError is a private CA's refusal or failure, with a short code for the job record.
type CAError struct {
	Code    string
	Message string
	Retry   bool
}

func (e *CAError) Error() string { return e.Message }

func caFail(code string, retry bool, format string, a ...any) *CAError {
	return &CAError{Code: code, Message: fmt.Sprintf(format, a...), Retry: retry}
}

// caStatus turns an HTTP status from a CA into an error. detail is the CA's own words.
func caStatus(what string, status int, detail string) *CAError {
	if detail != "" {
		detail = ": " + oneLine(detail)
	}
	switch {
	case status == 401 || status == 403:
		return caFail("ca_denied", false, "%s did not allow the request (status %d)%s", what, status, detail)
	case status == 429 || status >= 500:
		return caFail("ca_unavailable", true, "%s could not take the request now (status %d)%s", what, status, detail)
	}
	return caFail("ca_refused", false, "%s refused the request (status %d)%s", what, status, detail)
}

// caSend sends one request and returns the status and up to 4 MB of the body.
func caSend(client *http.Client, req *http.Request, what string) (int, []byte, error) {
	res, err := client.Do(req)
	if err != nil {
		// The error of a failed request can hold the address, never a header.
		return 0, nil, caFail("ca_unreachable", true, "%s could not be reached: %v", what, err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	return res.StatusCode, data, nil
}

// readJSONSecret reads a JSON credential file only its owner can read into out.
func readJSONSecret(path, shape string, out any) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s can be read by other users; set its mode to 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(out) != nil {
		// A decoding error can quote part of the file, so it is not passed on.
		return fmt.Errorf("%s is not a credentials file (%s)", path, shape)
	}
	return nil
}

// chainFor puts what a private CA returned in order: the certificate for pub first, then
// each issuing CA. A self-signed root is left out, as a server does not need to send it.
func chainFor(certs []*x509.Certificate, pub crypto.PublicKey) (string, error) {
	var leaf *x509.Certificate
	for _, c := range certs {
		if !c.IsCA && publicKeysEqual(c.PublicKey, pub) {
			leaf = c
			break
		}
	}
	if leaf == nil {
		return "", errors.New("the CA's answer holds no certificate for the key in the signing request")
	}
	var out bytes.Buffer
	current := leaf
	for depth := 0; depth < 8; depth++ {
		_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: current.Raw})
		var issuer *x509.Certificate
		for _, c := range certs {
			if c.IsCA && !bytes.Equal(c.Raw, current.Raw) && bytes.Equal(c.RawSubject, current.RawIssuer) && current.CheckSignatureFrom(c) == nil {
				issuer = c
				break
			}
		}
		if issuer == nil || bytes.Equal(issuer.RawSubject, issuer.RawIssuer) {
			break
		}
		current = issuer
	}
	return out.String(), nil
}

// parsePEMCerts reads every certificate in text. Anything else in it is an error.
func parsePEMCerts(text string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := []byte(text)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("the CA's answer holds a %s", block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("the CA's answer holds a certificate that cannot be read: %v", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 || len(certs) > 16 {
		return nil, errors.New("the CA's answer must hold 1 to 16 certificates")
	}
	return certs, nil
}

// issuePrivate asks the connector's private CA to sign the request and returns the chain.
func (c *ConnectorConfig) issuePrivate(ctx context.Context, client *http.Client, j *Job, g *Grant, csrPEM string, csr *x509.CertificateRequest, opt OrderOptions) (string, error) {
	progress := func(stage string) {
		if opt.Progress != nil {
			opt.Progress(stage)
		}
	}
	var certs []*x509.Certificate
	var err error
	switch c.Type {
	case "vault":
		certs, err = c.Vault.issue(ctx, client, c.DirectoryURL, csrPEM, g.Names, progress)
	case "aws-private-ca":
		certs, err = c.AWSPrivateCA.issue(ctx, client, j, csrPEM, opt.PollInterval, progress)
	case "adcs":
		certs, err = c.ADCS.issue(ctx, client, c.DirectoryURL, csrPEM, progress)
	default:
		err = caFail("runner_not_configured", false, "connector type %q is not known to this build", c.Type)
	}
	if err != nil {
		return "", err
	}
	chain, err := chainFor(certs, csr.PublicKey)
	if err != nil {
		return "", caFail("certificate_not_as_granted", false, "%v", err)
	}
	return chain, nil
}

// ---- HashiCorp Vault ----

type vaultReply struct {
	Errors []string `json:"errors"`
	Auth   struct {
		ClientToken string `json:"client_token"`
	} `json:"auth"`
	Data struct {
		Certificate string   `json:"certificate"`
		IssuingCA   string   `json:"issuing_ca"`
		CAChain     []string `json:"ca_chain"`
	} `json:"data"`
}

func (v *VaultConfig) post(ctx context.Context, client *http.Client, address, token string, body any) (*vaultReply, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if v.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", v.Namespace)
	}
	status, data, err := caSend(client, req, "Vault")
	if err != nil {
		return nil, err
	}
	var reply vaultReply
	parsed := json.Unmarshal(data, &reply) == nil
	if status != 200 {
		return nil, caStatus("Vault", status, strings.Join(reply.Errors, "; "))
	}
	if !parsed {
		return nil, caFail("ca_refused", false, "Vault's answer could not be read")
	}
	return &reply, nil
}

func (v *VaultConfig) issue(ctx context.Context, client *http.Client, signURL, csrPEM string, names []string, progress func(string)) ([]*x509.Certificate, error) {
	var token string
	if v.TokenFile != "" {
		t, err := readSecretFile(v.TokenFile)
		if err != nil {
			return nil, caFail("ca_credential", false, "the Vault token could not be used: %v", err)
		}
		token = t
	} else {
		secret, err := readSecretFile(v.SecretIDFile)
		if err != nil {
			return nil, caFail("ca_credential", false, "the AppRole secret ID could not be used: %v", err)
		}
		mount := v.AuthMount
		if mount == "" {
			mount = "approle"
		}
		base := signURL[:strings.Index(signURL, "/v1/")]
		reply, err := v.post(ctx, client, base+"/v1/auth/"+mount+"/login", "", map[string]string{"role_id": v.RoleID, "secret_id": secret})
		if err != nil {
			var ce *CAError
			if errors.As(err, &ce) && !ce.Retry {
				ce.Code = "ca_credential"
				ce.Message = "the AppRole login failed: " + ce.Message
			}
			return nil, err
		}
		if token = reply.Auth.ClientToken; token == "" {
			return nil, caFail("ca_credential", false, "the AppRole login returned no token")
		}
	}
	progress("order placed")
	// The names are sent beside the request, so a role that ignores the request's own
	// names still issues for exactly these.
	body := map[string]any{"csr": csrPEM, "common_name": names[0], "alt_names": strings.Join(names, ","), "format": "pem"}
	if v.TTL != "" {
		body["ttl"] = v.TTL
	}
	reply, err := v.post(ctx, client, signURL, token, body)
	if err != nil {
		return nil, err
	}
	text := reply.Data.Certificate + "\n" + strings.Join(reply.Data.CAChain, "\n")
	if len(reply.Data.CAChain) == 0 {
		text = reply.Data.Certificate + "\n" + reply.Data.IssuingCA
	}
	certs, err := parsePEMCerts(text)
	if err != nil {
		return nil, caFail("ca_refused", false, "%v", err)
	}
	return certs, nil
}

// ---- AWS Private CA ----

type awsPCAReply struct {
	Type             string `json:"__type"`
	Message          string `json:"message"`
	MessageUpper     string `json:"Message"`
	CertificateArn   string `json:"CertificateArn"`
	Certificate      string `json:"Certificate"`
	CertificateChain string `json:"CertificateChain"`
}

func (a *AWSPrivateCAConfig) call(ctx context.Context, client *http.Client, creds *AWSCredentials, region, action string, body any) (*awsPCAReply, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	base := a.APIBase
	if base == "" {
		base = "https://acm-pca." + region + ".amazonaws.com"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(base, "/")+"/", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "ACMPrivateCA."+action)
	signAWSv4(req, raw, creds, region, "acm-pca", time.Now())
	status, data, err := caSend(client, req, "AWS Private CA")
	if err != nil {
		return nil, err
	}
	var reply awsPCAReply
	parsed := json.Unmarshal(data, &reply) == nil
	if status != 200 {
		kind := reply.Type[strings.LastIndex(reply.Type, "#")+1:]
		detail := strings.TrimSpace(kind + " " + reply.Message + reply.MessageUpper)
		ce := caStatus("AWS Private CA", status, detail)
		switch kind {
		case "RequestInProgressException":
			ce.Code, ce.Retry = "ca_in_progress", true
		case "ThrottlingException", "LimitExceededException", "RequestFailedException":
			ce.Code, ce.Retry = "ca_unavailable", true
		case "AccessDeniedException", "UnrecognizedClientException", "InvalidSignatureException", "ExpiredTokenException",
			"SignatureDoesNotMatch", "InvalidClientTokenId", "MissingAuthenticationToken", "IncompleteSignatureException":
			ce.Code, ce.Retry = "ca_denied", false
		}
		return nil, ce
	}
	if !parsed {
		return nil, caFail("ca_refused", false, "AWS Private CA's answer could not be read")
	}
	return &reply, nil
}

func (a *AWSPrivateCAConfig) issue(ctx context.Context, client *http.Client, j *Job, csrPEM string, poll time.Duration, progress func(string)) ([]*x509.Certificate, error) {
	m := awsPCAArnRe.FindStringSubmatch(a.CAArn)
	if m == nil {
		return nil, caFail("runner_not_configured", false, "ca_arn is not the ARN of an AWS Private CA")
	}
	partition, region := m[1], m[2]
	var source AWSCredentialSource = &InstanceRoleCredentials{}
	if !a.InstanceRole {
		creds, err := readAWSCredentialsFile(a.CredentialsFile)
		if err != nil {
			return nil, caFail("ca_credential", false, "the AWS credential could not be used: %v", err)
		}
		source = staticAWSCredentials{creds}
	}
	creds, err := source.Credentials(ctx)
	if err != nil {
		return nil, caFail("ca_credential", true, "the AWS credential could not be read: %v", err)
	}
	if a.APIBase == "" {
		// The public service is reached with the system's roots, not the connector's.
		client = &http.Client{Timeout: 45 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	template := a.TemplateArn
	if template == "" {
		template = "arn:" + partition + ":acm-pca:::template/EndEntityServerAuthCertificate/V1"
	}
	// The same job and request ask for the same certificate again, so a step that is
	// repeated within a few minutes does not issue a second one.
	sum := sha256.Sum256([]byte(j.JobID + "\n" + csrPEM))
	issued, err := a.call(ctx, client, creds, region, "IssueCertificate", map[string]any{
		"CertificateAuthorityArn": a.CAArn, "Csr": base64.StdEncoding.EncodeToString([]byte(csrPEM)),
		"SigningAlgorithm": a.SigningAlgorithm, "TemplateArn": template,
		"Validity":         map[string]any{"Type": "DAYS", "Value": a.ValidityDays},
		"IdempotencyToken": hex.EncodeToString(sum[:16]),
	})
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(issued.CertificateArn, a.CAArn+"/certificate/") {
		return nil, caFail("ca_refused", false, "AWS Private CA returned no certificate ARN for this CA")
	}
	progress("order placed")
	if poll == 0 {
		poll = 2 * time.Second
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		reply, err := a.call(ctx, client, creds, region, "GetCertificate", map[string]any{
			"CertificateAuthorityArn": a.CAArn, "CertificateArn": issued.CertificateArn})
		if err == nil {
			certs, err := parsePEMCerts(reply.Certificate + "\n" + reply.CertificateChain)
			if err != nil {
				return nil, caFail("ca_refused", false, "%v", err)
			}
			return certs, nil
		}
		var ce *CAError
		if !errors.As(err, &ce) || ce.Code != "ca_in_progress" || time.Now().After(deadline) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, caFail("ca_in_progress", true, "the wait for AWS Private CA was stopped: %v", ctx.Err())
		case <-time.After(poll):
		}
	}
}

// ---- Microsoft AD CS web enrollment ----

type adcsCredentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// pkcs7Certs reads the certificates out of a PKCS #7 "certificates only" answer.
func pkcs7Certs(der []byte) ([]*x509.Certificate, error) {
	children := func(seq asn1.RawValue) ([]asn1.RawValue, error) {
		var out []asn1.RawValue
		rest := seq.Bytes
		for len(rest) > 0 {
			var v asn1.RawValue
			var err error
			if rest, err = asn1.Unmarshal(rest, &v); err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	bad := errors.New("the CA's answer is not a PKCS #7 certificate chain")
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(der, &outer); err != nil || !outer.IsCompound {
		return nil, bad
	}
	top, err := children(outer)
	if err != nil || len(top) != 2 || top[1].Class != asn1.ClassContextSpecific || top[1].Tag != 0 {
		return nil, bad
	}
	var signed asn1.RawValue
	if _, err := asn1.Unmarshal(top[1].Bytes, &signed); err != nil || !signed.IsCompound {
		return nil, bad
	}
	parts, err := children(signed)
	if err != nil {
		return nil, bad
	}
	for _, p := range parts {
		if p.Class == asn1.ClassContextSpecific && p.Tag == 0 {
			certs, err := x509.ParseCertificates(p.Bytes)
			if err != nil || len(certs) == 0 || len(certs) > 16 {
				return nil, bad
			}
			return certs, nil
		}
	}
	return nil, bad
}

func (a *ADCSConfig) issue(ctx context.Context, client *http.Client, base, csrPEM string, progress func(string)) ([]*x509.Certificate, error) {
	var creds adcsCredentials
	if err := readJSONSecret(a.CredentialsFile, "JSON with username and password", &creds); err != nil {
		return nil, caFail("ca_credential", false, "the AD CS credential could not be used: %v", err)
	}
	if creds.Username == "" || creds.Password == "" || strings.ContainsAny(creds.Username+creds.Password, "\r\n") {
		return nil, caFail("ca_credential", false, "%s must hold a username and a password", a.CredentialsFile)
	}
	send := func(method, path string, form url.Values) (int, []byte, error) {
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(base, "/")+path, body)
		if err != nil {
			return 0, nil, err
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		req.SetBasicAuth(creds.Username, creds.Password)
		return caSend(client, req, "AD CS")
	}
	status, page, err := send(http.MethodPost, "/certfnsh.asp", url.Values{
		"Mode": {"newreq"}, "CertRequest": {csrPEM}, "CertAttrib": {"CertificateTemplate:" + a.Template},
		"TargetStoreFlags": {"0"}, "SaveCert": {"yes"}})
	if err != nil {
		return nil, err
	}
	if status == 401 {
		return nil, caFail("ca_credential", false, "AD CS did not accept the account. Web enrollment must allow Basic authentication over HTTPS; this build does not sign in with Kerberos or NTLM")
	}
	if status != 200 {
		return nil, caStatus("AD CS", status, "")
	}
	m := adcsReqIDRe.FindSubmatch(page)
	if m == nil {
		if p := adcsPendingRe.FindSubmatch(page); p != nil && bytes.Contains(bytes.ToLower(page), []byte("pending")) {
			return nil, caFail("ca_pending_approval", false, "AD CS holds request %s for a CA manager to approve. This build cannot collect a certificate that is approved later; use a template that issues without approval", p[1])
		}
		if bytes.Contains(bytes.ToLower(page), []byte("denied")) {
			return nil, caFail("ca_denied", false, "AD CS denied the request. Check that the account may enroll with template %q and that the template allows the names in the request", a.Template)
		}
		return nil, caFail("ca_refused", false, "AD CS did not issue a certificate, and its answer gave no request number")
	}
	progress("order placed")
	id := string(m[1])
	if _, err := strconv.Atoi(id); err != nil {
		return nil, caFail("ca_refused", false, "AD CS returned a request number that cannot be used")
	}
	status, data, err := send(http.MethodGet, "/certnew.p7b?ReqID="+id+"&Enc=b64", nil)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, caStatus("AD CS", status, "")
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, caFail("ca_refused", false, "AD CS returned something other than the certificate chain for request %s", id)
	}
	certs, err := pkcs7Certs(block.Bytes)
	if err != nil {
		return nil, caFail("ca_refused", false, "%v", err)
	}
	return certs, nil
}
