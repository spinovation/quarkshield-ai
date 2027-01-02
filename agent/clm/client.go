package clm

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client sends signed requests from a device to QuarkShield.
type Client struct {
	Server string // scheme and host, for example https://quarkshield.ai
	Key    ed25519.PrivateKey
	HTTP   *http.Client
}

// StatusError is an answer outside the 2xx range.
type StatusError struct {
	Status  int
	Message string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("the server answered %d: %s", e.Status, e.Message)
}

// Do sends one signed request and decodes the JSON answer into out. Every call uses a
// new nonce, so a request is never sent twice with the same signature.
func (c *Client) Do(method, path string, payload any, out any) error {
	var body []byte
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return err
		}
	}
	h, err := SignRequest(c.Key, method, path, "", body, time.Now(), NewNonce())
	if err != nil {
		return err
	}
	req, err := http.NewRequest(method, c.Server+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Digest", h.ContentDigest)
	req.Header.Set("Signature-Input", h.SignatureInput)
	req.Header.Set("Signature", h.Signature)
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // a signed request is for one address only
		}}
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(data))
		}
		return &StatusError{Status: res.StatusCode, Message: e.Error}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// LeasedJob is the answer to a lease request. Job is the exact job text, to be read
// with ParseJob. Data holds public material the step needs: the signing request for
// the runner, the issued certificate for the helper. A device checks both against the
// grant before using them.
type LeasedJob struct {
	Job  json.RawMessage `json:"job"`
	Data struct {
		CSRPEM         string `json:"csr_pem"`
		CertificatePEM string `json:"certificate_pem"`
		// ReplacesPEM comes with an ORDER step: the certificate in use that the order
		// renews, when the grant asks for renewal information.
		ReplacesPEM string `json:"replaces_certificate_pem"`
		// EmergencyOrder comes with every step of an emergency job: the approver's
		// signed order. The device checks it against the approver key it pinned.
		EmergencyOrder *Signed `json:"emergency_order"`
	} `json:"data"`
}

// Lease asks for the next job step this device may carry out. It returns nil when
// there is none.
func (c *Client) Lease() (*LeasedJob, error) {
	var out LeasedJob
	if err := c.Do("POST", "/api/clm/device/lease", map[string]any{}, &out); err != nil {
		return nil, err
	}
	if len(out.Job) == 0 || string(out.Job) == "null" {
		return nil, nil
	}
	return &out, nil
}

// Report sends the outcome of a step. result holds the step, the outcome and any
// public material, as the server's job rules describe.
func (c *Client) Report(jobID string, result map[string]any) error {
	return c.Do("POST", "/api/clm/device/jobs/"+jobID+"/result", result, nil)
}

// RenewalCheck is one certificate a runner is asked to get renewal information for.
type RenewalCheck struct {
	BindingID      string `json:"binding_id"`
	CertificatePEM string `json:"certificate_pem"`
}

// RenewalChecks lists the certificates in use under grants that name this runner and
// ask for renewal information.
func (c *Client) RenewalChecks() ([]RenewalCheck, error) {
	var out struct {
		Bindings []RenewalCheck `json:"bindings"`
	}
	if err := c.Do("GET", "/api/clm/device/renewal-info", nil, &out); err != nil {
		return nil, err
	}
	return out.Bindings, nil
}

// ReportRenewalInfo passes on what the CA said about one certificate.
func (c *Client) ReportRenewalInfo(bindingID, fingerprintSHA256 string, info *RenewalInfo) error {
	body := map[string]any{"fingerprint_sha256": fingerprintSHA256,
		"window_start": info.WindowStart.UTC().Format(time.RFC3339), "window_end": info.WindowEnd.UTC().Format(time.RFC3339)}
	if info.ExplanationURL != "" {
		body["explanation_url"] = info.ExplanationURL
	}
	return c.Do("POST", "/api/clm/device/bindings/"+bindingID+"/renewal-info", body, nil)
}

// ReportInstalled tells the server which certificate is installed for a binding, so it
// can work out when the next renewal is due.
func (c *Client) ReportInstalled(bindingID, certPEM string) error {
	return c.Do("POST", "/api/clm/device/bindings/"+bindingID+"/installed", map[string]any{"certificate_pem": certPEM}, nil)
}

// LeasedRevocation is a revocation order handed to a runner. Signed is the approver's
// order; the runner checks it against the pinned approver key. CertificatePEM is public
// and is checked against the order before it is used.
type LeasedRevocation struct {
	ID             string `json:"id"`
	Signed         Signed `json:"signed"`
	CertificatePEM string `json:"certificate_pem"`
}

// LeaseRevocation asks for the next revocation order this runner may carry out. It
// returns nil when there is none.
func (c *Client) LeaseRevocation() (*LeasedRevocation, error) {
	var out struct {
		Revocation *LeasedRevocation `json:"revocation"`
	}
	if err := c.Do("POST", "/api/clm/device/revocations/lease", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return out.Revocation, nil
}

// ReportRevocation sends the outcome of a revocation order.
func (c *Client) ReportRevocation(id string, result map[string]any) error {
	return c.Do("POST", "/api/clm/device/revocations/"+id+"/result", result, nil)
}

// LeaseRevocationCheck asks for the next accepted revocation whose publication this
// runner should look for. It returns nil when there is none.
func (c *Client) LeaseRevocationCheck() (*LeasedRevocation, error) {
	var out struct {
		Revocation *LeasedRevocation `json:"revocation"`
	}
	if err := c.Do("POST", "/api/clm/device/revocations/confirmations/lease", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return out.Revocation, nil
}

// ReportRevocationCheck sends what one look at the authority's revocation list found.
func (c *Client) ReportRevocationCheck(id string, result map[string]any) error {
	return c.Do("POST", "/api/clm/device/revocations/"+id+"/confirmation", result, nil)
}

// RevocationOrders lists the approver's revocation orders for the bindings of this
// device. A helper uses them to know which certificates must not be put back in service.
func (c *Client) RevocationOrders() ([]Signed, error) {
	var out struct {
		Revocations []struct {
			Signed Signed `json:"signed"`
		} `json:"revocations"`
	}
	if err := c.Do("GET", "/api/clm/device/revocations", nil, &out); err != nil {
		return nil, err
	}
	orders := make([]Signed, 0, len(out.Revocations))
	for _, r := range out.Revocations {
		orders = append(orders, r.Signed)
	}
	return orders, nil
}
