package clm

// What a device does for each step of a renewal job.
//
// This file holds the first two steps: the helper creates the key and the signing
// request, and the runner orders the certificate. Installing, verifying and cleaning up
// are in install.go.

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// StepError is a failure with a short code for the job record. Retry says whether the
// same step may be tried again later.
type StepError struct {
	Code       string
	Message    string
	Retry      bool
	RetryAfter time.Duration
}

func (e *StepError) Error() string { return e.Message }

func stepFail(code, format string, a ...any) *StepError {
	return &StepError{Code: code, Message: fmt.Sprintf(format, a...)}
}

// PendingDir is where a helper keeps the new key of a job until the certificate is
// installed. One directory per job, readable only by the service account.
func PendingDir(dir string, j *Job) string {
	return filepath.Join(dir, "pending", j.BindingID, j.JobID)
}

// writeNew writes a file that must not exist yet, readable only by the owner.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

// GenerateKeyAndCSR is the helper's first step. It creates a new private key for the
// job, keeps it on this host, and returns the signing request.
//
// If the job already has a key here (the step ran, and its report was lost), that key is
// used again, so the request the runner gets always matches the key this host holds.
func GenerateKeyAndCSR(dir string, j *Job, g *Grant) (string, error) {
	if err := CheckProfile(g.CryptoProfile); err != nil {
		return "", stepFail("profile_not_supported", "%v", err)
	}
	pending := PendingDir(dir, j)
	keyPath := filepath.Join(pending, "key.pem")
	if err := os.MkdirAll(pending, 0o700); err != nil {
		return "", &StepError{Code: "key_storage", Message: err.Error(), Retry: true}
	}
	var csr []byte
	if data, err := os.ReadFile(keyPath); err == nil {
		key, err := ParseKeyPEM(data)
		if err != nil {
			return "", stepFail("key_storage", "the key kept for this job cannot be read: %v", err)
		}
		if csr, err = BuildCSR(key, g); err != nil {
			return "", stepFail("key_mismatch", "the key kept for this job does not fit the grant: %v", err)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		key, err := GenerateCertKey(g.CryptoProfile)
		if err != nil {
			return "", stepFail("key_generation", "%v", err)
		}
		keyPEM, err := MarshalKeyPEM(key)
		if err != nil {
			return "", stepFail("key_generation", "%v", err)
		}
		if csr, err = BuildCSR(key, g); err != nil {
			return "", stepFail("csr", "%v", err)
		}
		if err := writeNew(keyPath, keyPEM); err != nil {
			return "", &StepError{Code: "key_storage", Message: err.Error(), Retry: true}
		}
	} else {
		return "", &StepError{Code: "key_storage", Message: err.Error(), Retry: true}
	}
	// The request is checked the way the runner will check it, so a fault shows up here.
	if _, err := CheckCSR(string(csr), g); err != nil {
		return "", stepFail("csr", "%v", err)
	}
	return string(csr), nil
}

// loadAccountKey reads the runner's account key for a connector, or creates it.
func loadAccountKey(dir, connector string) (*ecdsa.PrivateKey, error) {
	acmeDir := filepath.Join(dir, "acme")
	if err := os.MkdirAll(acmeDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(acmeDir, connector+".account.key")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err := NewACMEAccountKey()
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err := writeNew(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
			return nil, err
		}
		return key, nil
	}
	if err != nil {
		return nil, err
	}
	s, err := ParseKeyPEM(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	key, ok := s.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an ECDSA key", path)
	}
	return key, nil
}

// OrderOptions are the parts of an order a test replaces.
type OrderOptions struct {
	Resolver     Resolver
	PollInterval time.Duration
	Progress     func(stage string)
	// ReplacesPEM is the certificate in use that this order renews, when the server
	// sent it. It is only used to tell the CA which certificate is being replaced.
	ReplacesPEM string
	// UseBackupCA orders from the backup connector the grant names. Only an emergency
	// order signed by the approver sets it.
	UseBackupCA bool
}

// Order is the runner's step. It checks the signing request against the grant, orders
// the certificate from the CA the grant names, and checks what comes back.
func Order(ctx context.Context, dir string, j *Job, g *Grant, csrPEM string, opt OrderOptions) (*IssuedCert, error) {
	csr, err := CheckCSR(csrPEM, g)
	if err != nil {
		return nil, stepFail("csr_not_as_granted", "%v", err)
	}
	cfg, err := LoadRunnerConfig(filepath.Join(dir, "runner.json"))
	if err != nil {
		return nil, stepFail("runner_not_configured", "the runner's configuration could not be used: %v", err)
	}
	if opt.UseBackupCA {
		// The grant approves the backup by its connector name. Where that connector
		// points is set on the runner, as for every connector. From here on the order
		// runs exactly as it would at the usual CA.
		if g.CA.BackupConnector == "" {
			return nil, stepFail("no_backup_ca", "the emergency order asks for the backup certificate authority, and the grant names none")
		}
		backup, ok := cfg.Connectors[g.CA.BackupConnector]
		if !ok {
			return nil, stepFail("connector_unknown", "the grant names the backup connector %q, which this runner does not have", g.CA.BackupConnector)
		}
		use := *g
		use.CA = GrantCA{Connector: g.CA.BackupConnector, DirectoryURL: backup.DirectoryURL}
		g = &use
	}
	conn, ok := cfg.Connectors[g.CA.Connector]
	if !ok {
		return nil, stepFail("connector_unknown", "the grant names the connector %q, which this runner does not have", g.CA.Connector)
	}
	// The grant decides which CA is used. A connector of the same name that points
	// somewhere else is a mistake on one side, and the runner does not guess.
	if conn.DirectoryURL != g.CA.DirectoryURL {
		return nil, stepFail("connector_mismatch", "the grant names %s for connector %q, but this runner has %s", g.CA.DirectoryURL, g.CA.Connector, conn.DirectoryURL)
	}
	httpClient, err := conn.HTTPClientFor()
	if err != nil {
		return nil, stepFail("runner_not_configured", "%v", err)
	}
	var chain string
	if conn.Type != "" && conn.Type != "acme" {
		// A private CA: no account, no terms and no DNS proof. Its own policy and the
		// runner's credential for it decide whether it issues.
		chain, err = conn.issuePrivate(ctx, httpClient, j, g, csrPEM, csr, opt)
		if err != nil {
			var ce *CAError
			if errors.As(err, &ce) {
				return nil, &StepError{Code: ce.Code, Message: ce.Message, Retry: ce.Retry}
			}
			return nil, stepFail("order_failed", "%v", err)
		}
	} else if chain, err = orderACME(ctx, dir, j, g, conn, httpClient, csr, opt); err != nil {
		return nil, err
	}
	issued, err := CheckIssued(chain, g, csr.PublicKey, time.Now())
	if err != nil {
		// The CA issued something the grant does not allow. It is not passed on.
		return nil, stepFail("certificate_not_as_granted", "%v", err)
	}
	return issued, nil
}

// orderACME orders from an ACME CA and proves control of the names through DNS or HTTP.
func orderACME(ctx context.Context, dir string, j *Job, g *Grant, conn *ConnectorConfig, httpClient *http.Client, csr *x509.CertificateRequest, opt OrderOptions) (string, error) {
	if !conn.TermsAgreed {
		return "", stepFail("terms_not_accepted", "connector %q has terms_agreed set to false in the runner's configuration", g.CA.Connector)
	}
	var solver DNSSolver
	var httpSolver HTTPSolver
	var err error
	if conn.Challenge == "http-01" {
		for _, n := range csr.DNSNames {
			if strings.HasPrefix(n, "*.") {
				return "", stepFail("wildcard_needs_dns", "%s is a wildcard, and connector %q proves names over HTTP; a wildcard can be proven only through DNS", n, g.CA.Connector)
			}
		}
		if httpSolver, err = conn.HTTPSolverFor(); err != nil {
			return "", stepFail("runner_not_configured", "%v", err)
		}
	} else if solver, err = conn.Solver(httpClient); err != nil {
		// A private gateway (dns.api_base) is reached with the connector's roots.
		return "", stepFail("dns_credential", "the DNS credential could not be used: %v", err)
	}
	eab, err := conn.eabKey()
	if err != nil {
		return "", stepFail("eab_credential", "the external account binding key could not be used: %v", err)
	}
	account, err := loadAccountKey(dir, g.CA.Connector)
	if err != nil {
		return "", &StepError{Code: "account_key", Message: err.Error(), Retry: true}
	}
	resolver := opt.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	client := &ACMEClient{
		DirectoryURL: conn.DirectoryURL, AccountKey: account, HTTP: httpClient, Contact: conn.ContactEmail,
		TermsAgreed: conn.TermsAgreed, Solver: solver, Resolver: resolver,
		Challenge: conn.Challenge, HTTPSolver: httpSolver, EAB: eab,
		CheckDNS: conn.DNSCheck != "wait", Wait: time.Duration(conn.DNSWaitSeconds) * time.Second,
		FollowCNAME: !conn.NoFollowCNAME, Progress: opt.Progress, PollInterval: opt.PollInterval,
	}
	if g.Renewal.UseARI && opt.ReplacesPEM != "" {
		// A certificate that cannot be read only costs the link, not the renewal.
		client.Replaces, _ = firstCertificate(opt.ReplacesPEM)
	}
	// The order's address is kept while it is open, so a step that is tried again
	// picks the same order up and no second certificate is issued.
	note := savedOrder{DirectoryURL: conn.DirectoryURL, CSRSHA256: csrDigest(csr), Account: JWKThumbprint(&account.PublicKey)}
	client.ResumeURL = loadSavedOrder(dir, j, note.DirectoryURL, note.CSRSHA256, note.Account)
	client.OnOrder = func(orderURL string) {
		note.OrderURL, note.SavedAt = orderURL, time.Now().UTC().Format(time.RFC3339)
		saveOrder(dir, j, note)
	}
	chain, err := client.Obtain(ctx, csr)
	if err == nil {
		forgetOrder(dir, j, time.Now())
	}
	if err != nil {
		var ae *ACMEError
		if errors.As(err, &ae) {
			return "", &StepError{Code: ae.Code(), Message: ae.Error(), Retry: ae.Temporary(), RetryAfter: ae.RetryAfter}
		}
		var se *StepError
		if errors.As(err, &se) {
			return "", &StepError{Code: se.Code, Message: err.Error(), Retry: se.Retry}
		}
		return "", stepFail("order_failed", "%v", err)
	}
	return chain, nil
}
