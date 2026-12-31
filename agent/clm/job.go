package clm

import (
	"errors"
	"fmt"
	"time"
)

// Job is what the SaaS sends a device. It carries no names, paths, commands or
// algorithms: those come only from the grant the job points at.
type Job struct {
	JobID          string
	BindingID      string
	GrantID        string
	GrantVersion   int
	Kind           string
	Step           string
	Trigger        string
	LeaseExpiresAt time.Time
}

// JobSteps are the only steps a device will carry out. A helper that deploys or
// verifies also rolls back on the host when that fails, so rollback is not a step the
// console can order.
var JobSteps = []string{"GENERATE_KEY_AND_CSR", "ORDER", "DEPLOY", "VERIFY", "CLEANUP"}

// StepRole says which kind of device carries out a step. The private key never leaves
// the helper, and only the runner talks to a certificate authority.
func StepRole(step string) string {
	switch step {
	case "GENERATE_KEY_AND_CSR", "DEPLOY", "VERIFY", "CLEANUP":
		return "helper"
	case "ORDER":
		return "runner"
	}
	return ""
}

// JobTriggers a job may state. An emergency job also needs an order signed by the
// approver that names the binding and its grant (emergency.go).
var JobTriggers = []string{"expiry", "ari", "policy", "manual", "emergency"}

// CheckJobForDevice is CheckJobWithOrder plus the two questions only the device can
// answer: is this grant for me, and is this step mine to do? order is the emergency
// order that came with the job, already verified against the approver key, or nil.
func CheckJobForDevice(j *Job, g *Grant, order *Emergency, tenant, role, keySHA256 string, now time.Time) error {
	if err := CheckJobWithOrder(j, g, order, now); err != nil {
		return err
	}
	if err := g.AuthorizesDevice(tenant, role, keySHA256); err != nil {
		return err
	}
	if StepRole(j.Step) != role {
		return fmt.Errorf("step %s is not a %s step", j.Step, role)
	}
	return nil
}

// ParseJob reads a job and refuses any field it does not know.
func ParseJob(data []byte) (*Job, error) {
	v, err := DecodeStrict(data)
	if err != nil {
		return nil, err
	}
	f, err := objectAt("job", v, "job_id", "binding_id", "grant_id", "grant_version", "kind", "step", "trigger", "lease_expires_at")
	if err != nil {
		return nil, err
	}
	j := &Job{}
	if j.JobID, err = f.str("job_id", idRe); err != nil {
		return nil, err
	}
	if j.BindingID, err = f.str("binding_id", idRe); err != nil {
		return nil, err
	}
	if j.GrantID, err = f.str("grant_id", idRe); err != nil {
		return nil, err
	}
	if j.GrantVersion, err = f.integer("grant_version", 1, 999999999); err != nil {
		return nil, err
	}
	if j.Kind, err = f.oneOf("kind", KindCertificate, KindKeyExchange); err != nil {
		return nil, err
	}
	if j.Step, err = f.oneOf("step", JobSteps...); err != nil {
		return nil, err
	}
	if j.Trigger, err = f.oneOf("trigger", JobTriggers...); err != nil {
		return nil, err
	}
	if j.LeaseExpiresAt, err = parseTime(f, "lease_expires_at"); err != nil {
		return nil, err
	}
	return j, nil
}

// CheckJob decides whether a device may act on a job. The grant must be the one the
// device has verified and has on record for the binding. The device runs this check
// itself, so a compromised console cannot widen what a job does.
func CheckJob(j *Job, g *Grant, now time.Time) error {
	return CheckJobWithOrder(j, g, nil, now)
}

// CheckJobWithOrder is CheckJob for a job that may have come with an emergency order.
// The order must already be verified against the pinned approver key. An emergency job
// without one is refused, and so is an order handed over with an ordinary job: a
// console cannot use an order to make a renewal skip its maintenance window.
func CheckJobWithOrder(j *Job, g *Grant, order *Emergency, now time.Time) error {
	if StepRole(j.Step) == "" {
		return errors.New("the job names a step that does not exist")
	}
	if j.BindingID != g.BindingID {
		return errors.New("the job is for a different binding than the grant")
	}
	if j.GrantID != g.GrantID {
		return errors.New("the job names a different grant")
	}
	// A job cannot make a grant mean something else: a certificate job under a key
	// exchange grant, or the other way round, is refused.
	if j.Kind != g.Kind {
		return fmt.Errorf("the job is a %s job, but the grant on record is a %s grant", j.Kind, g.Kind)
	}
	if g.Kind == KindKeyExchange && (j.Step == "GENERATE_KEY_AND_CSR" || j.Step == "ORDER") {
		return fmt.Errorf("a key exchange job has no step %s", j.Step)
	}
	if j.GrantVersion != g.Version {
		return fmt.Errorf("the job names grant version %d, but version %d is on record", j.GrantVersion, g.Version)
	}
	if j.Trigger == "emergency" {
		if order == nil {
			return errors.New("an emergency job needs an order signed by the approver")
		}
		if err := order.Authorizes(j, g, now); err != nil {
			return err
		}
	} else if order != nil {
		return errors.New("an emergency order came with a job that is not an emergency job")
	}
	if !g.ExpiresAt.After(now) {
		return errors.New("the grant has expired")
	}
	if !j.LeaseExpiresAt.After(now) {
		return errors.New("the lease on this job has expired")
	}
	return nil
}
