package clm

// Two things the runner keeps or asks about between orders: the address of an order it
// has placed, so a step that is tried again picks the order up, and the CA's renewal
// information for a certificate (ARI, RFC 9773).

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// savedOrder is the note the runner keeps while an order is open.
type savedOrder struct {
	OrderURL     string `json:"order_url"`
	DirectoryURL string `json:"directory_url"`
	CSRSHA256    string `json:"csr_sha256"`
	Account      string `json:"account"` // the account key's thumbprint
	SavedAt      string `json:"saved_at"`
}

const savedOrderMaxAge = 14 * 24 * time.Hour

func savedOrderPath(dir string, j *Job) string {
	return filepath.Join(dir, "acme", "orders", j.JobID+".json")
}

func csrDigest(csr *x509.CertificateRequest) string {
	sum := sha256.Sum256(csr.Raw)
	return hex.EncodeToString(sum[:])
}

// loadSavedOrder returns the address of the order this job placed earlier, when the note
// is for the same CA, the same request and the same account. Anything else is ignored.
func loadSavedOrder(dir string, j *Job, directoryURL, csrSHA256, account string) string {
	data, err := os.ReadFile(savedOrderPath(dir, j))
	if err != nil {
		return ""
	}
	var o savedOrder
	if json.Unmarshal(data, &o) != nil || o.DirectoryURL != directoryURL || o.CSRSHA256 != csrSHA256 || o.Account != account {
		return ""
	}
	return o.OrderURL
}

// saveOrder writes the note. A failure is not fatal: the order goes on, and a later try
// places a new one, as it did before notes were kept.
func saveOrder(dir string, j *Job, o savedOrder) {
	path := savedOrderPath(dir, j)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	data, err := json.Marshal(o)
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
	}
}

// forgetOrder removes this job's note and any note older than two weeks, which belongs
// to a job that ended without a certificate.
func forgetOrder(dir string, j *Job, now time.Time) {
	_ = os.Remove(savedOrderPath(dir, j))
	entries, err := os.ReadDir(filepath.Join(dir, "acme", "orders"))
	if err != nil {
		return
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil && !e.IsDir() && now.Sub(info.ModTime()) > savedOrderMaxAge {
			_ = os.Remove(filepath.Join(dir, "acme", "orders", e.Name()))
		}
	}
}

// firstCertificate reads the first certificate of a PEM text.
func firstCertificate(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("the text holds no certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// RenewalWindow asks the CA named in the grant when the certificate should be renewed.
// It returns ErrNoRenewalInfo when the grant does not ask for renewal information, when
// the grant's connector is not an ACME connector of this runner, or when the CA does not
// offer it.
func RenewalWindow(ctx context.Context, dir string, g *Grant, certPEM string) (*RenewalInfo, error) {
	if !g.Renewal.UseARI {
		return nil, ErrNoRenewalInfo
	}
	cert, err := firstCertificate(certPEM)
	if err != nil {
		return nil, err
	}
	cfg, err := LoadRunnerConfig(filepath.Join(dir, "runner.json"))
	if err != nil {
		return nil, err
	}
	conn, ok := cfg.Connectors[g.CA.Connector]
	if !ok || conn.DirectoryURL != g.CA.DirectoryURL || (conn.Type != "" && conn.Type != "acme") {
		return nil, ErrNoRenewalInfo
	}
	httpClient, err := conn.HTTPClientFor()
	if err != nil {
		return nil, err
	}
	return (&ACMEClient{DirectoryURL: conn.DirectoryURL, HTTP: httpClient}).RenewalInfo(ctx, cert)
}

// CertFingerprint is the SHA-256 of the first certificate of a PEM text, in hex.
func CertFingerprint(certPEM string) (string, error) {
	cert, err := firstCertificate(certPEM)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}
