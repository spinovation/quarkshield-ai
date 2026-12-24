package clm

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// The CLM audit log is a hash chain per tenant. Each event's hash covers its own
// content and the hash of the event before it, so removing, reordering or editing an
// event breaks every hash after it.
//
// The chain proves the log is internally consistent. To prove nothing was cut from
// the end, compare the head hash with a copy kept outside QuarkShield.

// GenesisHash is the prev_hash of the first event.
var GenesisHash = strings.Repeat("0", 64)

// AuditEvent is one entry in an export.
type AuditEvent struct {
	Seq       int64  `json:"seq"`
	EventType string `json:"event_type"`
	JobID     string `json:"job_id"` // empty when the event is not about a job
	Actor     string `json:"actor"`
	Body      string `json:"body"` // canonical JSON text
	PrevHash  string `json:"prev_hash"`
	Hash      string `json:"hash"`
	CreatedAt string `json:"created_at"`
}

// AuditExport is what GET /api/clm/audit/export returns.
type AuditExport struct {
	Tenant     string       `json:"tenant"`
	ExportedAt string       `json:"exported_at"`
	Count      int          `json:"count"`
	HeadHash   string       `json:"head_hash"`
	Events     []AuditEvent `json:"events"`
}

// EventHash computes the hash of an event for a tenant.
func EventHash(tenant string, e AuditEvent) (string, error) {
	canon, err := Canonical(map[string]interface{}{
		"tenant": tenant, "seq": json.Number(fmt.Sprintf("%d", e.Seq)), "event_type": e.EventType, "job_id": e.JobID,
		"actor": e.Actor, "body": e.Body, "prev_hash": e.PrevHash, "created_at": e.CreatedAt,
	})
	if err != nil {
		return "", err
	}
	return SHA256Hex(canon), nil
}

// VerifyAuditExport checks every link of an exported chain. The export must start at
// the first event.
func VerifyAuditExport(data []byte) (*AuditExport, error) {
	var x AuditExport
	if err := json.Unmarshal(data, &x); err != nil {
		return nil, fmt.Errorf("not a CLM audit export: %w", err)
	}
	if x.Tenant == "" {
		return nil, errors.New("the export names no tenant")
	}
	if x.Count != len(x.Events) {
		return nil, fmt.Errorf("the export says %d events but holds %d", x.Count, len(x.Events))
	}
	prev := GenesisHash
	for i, e := range x.Events {
		if e.Seq != int64(i+1) {
			return nil, fmt.Errorf("event %d is missing or out of order (found seq %d)", i+1, e.Seq)
		}
		if e.PrevHash != prev {
			return nil, fmt.Errorf("event %d does not follow the event before it", e.Seq)
		}
		if _, err := ParseCanonical([]byte(e.Body)); err != nil {
			return nil, fmt.Errorf("event %d has a body that is not canonical JSON", e.Seq)
		}
		h, err := EventHash(x.Tenant, e)
		if err != nil {
			return nil, fmt.Errorf("event %d: %w", e.Seq, err)
		}
		if h != e.Hash {
			return nil, fmt.Errorf("event %d was changed after it was written", e.Seq)
		}
		prev = e.Hash
	}
	if x.HeadHash != prev {
		return nil, errors.New("the head hash does not match the last event")
	}
	return &x, nil
}
