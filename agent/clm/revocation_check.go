package clm

// Confirming a revocation.
//
// "The certificate authority accepted the request" and "the world can see that the
// certificate is revoked" are two different facts. The second one is true only when
// the authority publishes it. This file checks that: it fetches the certificate
// revocation list (CRL) the certificate itself names, checks that the list is signed by
// the certificate's issuer, and looks for the certificate's serial number in it.
//
// The runner does this, not the server: the runner already talks to the certificate
// authority, and the server never fetches an address taken from a certificate.
//
// What is fetched comes only from the certificate the approver named in the signed
// order. Nothing that is fetched is trusted until a signature ties it to that
// certificate: the issuer certificate must have signed the certificate, and the list
// must be signed by that issuer.
//
// OCSP is not queried. A certificate that names an OCSP responder and no CRL is
// reported as "not published in a list".

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Outcomes of one check.
const (
	RevocationConfirmed    = "confirmed"     // the serial number is in a list signed by the issuer
	RevocationNotYet       = "not_yet"       // a current, signed list does not hold the serial number
	RevocationNotPublished = "not_published" // the certificate names no list
	RevocationUnavailable  = "unavailable"   // no list could be fetched and checked this time
	RevocationCertExpired  = "expired"       // the certificate has expired; authorities drop expired certificates from lists
)

const (
	maxIssuerCertBytes = 64 * 1024
	maxCRLBytes        = 64 * 1024 * 1024
	maxCRLURLs         = 4
)

// RevocationCheck is the result of one look at the authority's published list.
type RevocationCheck struct {
	Outcome   string
	SourceURL string    // the list that gave the answer
	RevokedAt time.Time // from the list, when Outcome is confirmed
	ListDate  time.Time // when the list that gave the answer was issued
	Message   string
}

// httpURLs keeps the http and https addresses of a list, in order.
func httpURLs(all []string) []string {
	out := []string{}
	for _, raw := range all {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || len(raw) > 500 {
			continue
		}
		out = append(out, raw)
	}
	return out
}

func fetchLimited(ctx context.Context, hc *http.Client, address string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("the answer is larger than %d bytes", limit)
	}
	return data, nil
}

// derOf accepts DER, or PEM of the given type, and returns DER.
func derOf(data []byte, pemType string) []byte {
	if block, _ := pem.Decode(data); block != nil && block.Type == pemType {
		return block.Bytes
	}
	return data
}

// issuerOf finds the certificate that signed cert: among the other certificates of the
// PEM text first, then at the addresses the certificate names. A candidate counts only
// when its key verifies the certificate's signature.
func issuerOf(ctx context.Context, hc *http.Client, cert *x509.Certificate, certPEM string) (*x509.Certificate, error) {
	rest := []byte(certPEM)
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil && cert.CheckSignatureFrom(c) == nil {
			return c, nil
		}
	}
	urls := httpURLs(cert.IssuingCertificateURL)
	if len(urls) == 0 {
		return nil, errors.New("the certificate does not say where its issuer's certificate is")
	}
	var last error
	for _, address := range urls {
		data, err := fetchLimited(ctx, hc, address, maxIssuerCertBytes)
		if err != nil {
			last = fmt.Errorf("%s: %v", address, err)
			continue
		}
		c, err := x509.ParseCertificate(derOf(data, "CERTIFICATE"))
		if err != nil {
			last = fmt.Errorf("%s: not a certificate", address)
			continue
		}
		if err := cert.CheckSignatureFrom(c); err != nil {
			last = fmt.Errorf("%s: that certificate did not sign this one", address)
			continue
		}
		return c, nil
	}
	return nil, last
}

// CheckRevocationPublished looks for the first certificate of certPEM in the revocation
// list it names. hc is used for every fetch; nil gives a client with a 60 second limit.
func CheckRevocationPublished(ctx context.Context, certPEM string, hc *http.Client, now time.Time) RevocationCheck {
	cert, err := firstCertificate(certPEM)
	if err != nil {
		return RevocationCheck{Outcome: RevocationUnavailable, Message: err.Error()}
	}
	if !now.Before(cert.NotAfter) {
		return RevocationCheck{Outcome: RevocationCertExpired, Message: "the certificate expired on " + cert.NotAfter.UTC().Format("2006-01-02")}
	}
	lists := httpURLs(cert.CRLDistributionPoints)
	if len(lists) == 0 {
		msg := "the certificate names no revocation list"
		if len(cert.OCSPServer) > 0 {
			msg += "; it names an OCSP responder, which this build does not query"
		}
		return RevocationCheck{Outcome: RevocationNotPublished, Message: msg}
	}
	if len(lists) > maxCRLURLs {
		lists = lists[:maxCRLURLs]
	}
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	issuer, err := issuerOf(ctx, hc, cert, certPEM)
	if err != nil {
		return RevocationCheck{Outcome: RevocationUnavailable, Message: "the issuer's certificate could not be obtained: " + err.Error()}
	}

	problems := []string{}
	var notYet *RevocationCheck
	for _, address := range lists {
		data, err := fetchLimited(ctx, hc, address, maxCRLBytes)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", address, err))
			continue
		}
		list, err := x509.ParseRevocationList(derOf(data, "X509 CRL"))
		if err != nil {
			problems = append(problems, address+": not a revocation list")
			continue
		}
		if err := list.CheckSignatureFrom(issuer); err != nil {
			problems = append(problems, address+": the list is not signed by the certificate's issuer")
			continue
		}
		for _, entry := range list.RevokedCertificateEntries {
			if entry.SerialNumber != nil && entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				return RevocationCheck{Outcome: RevocationConfirmed, SourceURL: address, RevokedAt: entry.RevocationTime.UTC(), ListDate: list.ThisUpdate.UTC()}
			}
		}
		// A list that has run out says nothing about what the authority publishes now.
		if !list.NextUpdate.IsZero() && now.After(list.NextUpdate) {
			problems = append(problems, fmt.Sprintf("%s: the list ran out on %s", address, list.NextUpdate.UTC().Format(time.RFC3339)))
			continue
		}
		if notYet == nil {
			notYet = &RevocationCheck{Outcome: RevocationNotYet, SourceURL: address, ListDate: list.ThisUpdate.UTC(),
				Message: "the list issued " + list.ThisUpdate.UTC().Format(time.RFC3339) + " does not hold the certificate"}
		}
	}
	if notYet != nil {
		return *notYet
	}
	return RevocationCheck{Outcome: RevocationUnavailable, Message: strings.Join(problems, "; ")}
}

// Report is the check in the form the server takes.
func (c RevocationCheck) Report(fingerprint string) map[string]any {
	out := map[string]any{"outcome": c.Outcome, "fingerprint_sha256": fingerprint}
	if c.SourceURL != "" {
		out["source_url"] = c.SourceURL
	}
	if !c.RevokedAt.IsZero() {
		out["revoked_at"] = c.RevokedAt.Format(time.RFC3339)
	}
	if !c.ListDate.IsZero() {
		out["list_issued_at"] = c.ListDate.Format(time.RFC3339)
	}
	if c.Message != "" {
		msg := c.Message
		if len(msg) > 480 {
			msg = msg[:480]
		}
		out["message"] = msg
	}
	return out
}
