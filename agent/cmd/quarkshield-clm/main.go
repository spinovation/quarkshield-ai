// quarkshield-clm is the device side of QuarkShield certificate lifecycle management.
// It runs on a host the customer has opted in: a web server (role "helper") or the
// dedicated host that talks to certificate authorities (role "runner").
//
// This build creates the device key, enrolls the device, fetches and checks the grants
// that name it, and carries out a renewal: the helper creates the certificate key and
// signing request, the runner orders the certificate, and the helper installs it,
// reloads the web server, checks what the server presents, and puts the old
// certificate back if that check fails.
//
// A runner also carries out revocation orders. Each one is signed by the approver for
// one certificate; the console cannot order a revocation. A helper keeps a list of the
// certificates ordered revoked, and never puts one of them back in service.
//
// A helper also carries out key exchange jobs. Under a key exchange grant it sets the
// TLS key exchange groups of one Nginx listener to a hybrid post-quantum profile,
// checks the result with two handshakes, and puts the old setting back if a check
// fails. The certificate in use is not touched.
//
// The device trusts one thing: the approver's public key, given to it at enrollment.
// Every grant is checked against that key here, on the device. Nothing the QuarkShield
// console sends can widen what a grant allows.
//
// Usage:
//
//	quarkshield-clm keygen      --dir /etc/quarkshield-clm
//	quarkshield-clm enroll      --dir /etc/quarkshield-clm --server https://quarkshield.ai \
//	                            --code <one-time code> --enrollment enrollment.signed.json --approver-key <base64>
//	quarkshield-clm status      --dir /etc/quarkshield-clm
//	quarkshield-clm sync-grants --dir /etc/quarkshield-clm
//	quarkshield-clm next-job    --dir /etc/quarkshield-clm
//	quarkshield-clm run         --dir /etc/quarkshield-clm [--once] [--interval 60s]
//	quarkshield-clm adopt       --dir /etc/quarkshield-clm --binding <binding id> \
//	                            --cert fullchain.pem --key privkey.pem
//	quarkshield-clm kex-setup   --dir /etc/quarkshield-clm --binding <binding id>
//	quarkshield-clm kex-status  --dir /etc/quarkshield-clm --binding <binding id>
//
// kex-setup creates the file a key exchange binding writes its setting to, and prints
// the include line to add to the server block once. kex-status makes the two test
// handshakes against the listener and says what it negotiates now; it changes nothing.
//
// adopt takes the certificate and key a service uses today in as the first version, so
// the service can be pointed at certs/<binding>/current/ before the first renewal.
//
// next-job fetches one job, checks it and hands it back. run fetches jobs and carries
// them out, until stopped. A runner reads its CA and DNS settings from runner.json in
// the directory. A helper uses built-in commands to test and reload Nginx or Apache;
// helper.json in the directory can name other commands.
//
// Set QUARKSHIELD_DISABLE_CLM=1, or create a file named clm.disabled in the directory,
// to stop this program from doing anything.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"quarkshield-scanner/clm"
)

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "quarkshield-clm: "+format+"\n", a...)
	os.Exit(1)
}

// state is what the device remembers. It holds no secrets, but a change to it could
// make the device forget a newer grant, so it is kept root-only like the key.
type state struct {
	Server            string                 `json:"server"`
	Tenant            string                 `json:"tenant"`
	Role              string                 `json:"role"`
	Host              string                 `json:"host"`
	DeviceID          string                 `json:"device_id"`
	ApproverPublicKey string                 `json:"approver_public_key"`
	Grants            map[string]storedGrant `json:"grants"` // by binding id
}

type storedGrant struct {
	Version    int        `json:"version"`
	BodySHA256 string     `json:"body_sha256"`
	Kind       string     `json:"kind,omitempty"` // empty means certificate
	Signed     clm.Signed `json:"signed"`
}

func loadState(dir string) *state {
	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		die("this device is not enrolled (%v)", err)
	}
	var s state
	if err := json.Unmarshal(data, &s); err != nil || s.DeviceID == "" {
		die("state.json is damaged")
	}
	if s.Grants == nil {
		s.Grants = map[string]storedGrant{}
	}
	return &s
}

func saveState(dir string, s *state) {
	out, _ := json.MarshalIndent(s, "", "  ")
	tmp := filepath.Join(dir, "state.json.tmp")
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		die("%v", err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "state.json")); err != nil {
		die("%v", err)
	}
}

func checkServer(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil {
		die("--server must be an address such as https://quarkshield.ai")
	}
	local := u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		die("--server must use https")
	}
	return u.Scheme + "://" + u.Host
}

// call sends one signed request and decodes the JSON answer into out.
func call(server string, key ed25519.PrivateKey, method, path string, payload any, out any) error {
	return (&clm.Client{Server: server, Key: key}).Do(method, path, payload, out)
}

// report sends a step result and names the job in any error.
func report(client *clm.Client, job *clm.Job, result map[string]any) error {
	result["step"] = job.Step
	if err := client.Report(job.JobID, result); err != nil {
		return fmt.Errorf("job %s: the result could not be reported: %w", job.JobID, err)
	}
	return nil
}

// reportFailure turns a step failure into "retry" or "failed" for the job record.
func reportFailure(client *clm.Client, job *clm.Job, err error) error {
	result := map[string]any{"outcome": "failed", "error_code": "step_failed", "message": err.Error()}
	var se *clm.StepError
	if errors.As(err, &se) {
		result["error_code"] = se.Code
		if se.Retry {
			result["outcome"] = "retry"
			if secs := int(se.RetryAfter / time.Second); secs > 0 {
				result["retry_after_seconds"] = min(secs, 86400)
			}
		}
	}
	fmt.Printf("%-8s job %s (%s): %v\n", result["outcome"], job.JobID, job.Step, err)
	return report(client, job, result)
}

// runOne leases one job and carries out its step. It returns false when no job was waiting.
func runOne(dir string, s *state, key ed25519.PrivateKey, approver ed25519.PublicKey, client *clm.Client) (bool, error) {
	leased, err := client.Lease()
	if err != nil {
		return false, err
	}
	if leased == nil {
		return false, nil
	}
	// The job is only a pointer. Everything it may do comes from the grant this device
	// has already verified and stored.
	job, err := clm.ParseJob(leased.Job)
	if err != nil {
		return true, fmt.Errorf("the server sent a job that was refused, and it could not be reported: %v", err)
	}
	var g *clm.Grant
	// An emergency job comes with the approver's signed order. It is checked against
	// the approver key this device pinned, like a grant.
	var order *clm.Emergency
	reason := ""
	if leased.Data.EmergencyOrder != nil {
		if order, err = clm.VerifyEmergency(*leased.Data.EmergencyOrder, approver); err != nil {
			reason = "the emergency order that came with the job does not verify: " + err.Error()
		}
	}
	if reason != "" {
		// refused below
	} else if stored, ok := s.Grants[job.BindingID]; !ok {
		reason = "this device has no grant for the binding"
	} else if g, err = clm.VerifyGrant(stored.Signed, approver); err != nil {
		reason = "the stored grant no longer verifies: " + err.Error()
	} else if err := clm.CheckJobForDevice(job, g, order, s.Tenant, s.Role, clm.KeyID(key.Public().(ed25519.PublicKey)), time.Now()); err != nil {
		reason = err.Error()
	}
	if reason != "" {
		fmt.Printf("REFUSED  job %s (%s): %s\n", job.JobID, job.Step, reason)
		return true, report(client, job, map[string]any{"outcome": "refused", "message": reason})
	}
	switch job.Step {
	case "GENERATE_KEY_AND_CSR":
		csr, err := clm.GenerateKeyAndCSR(dir, job, g)
		if err != nil {
			return true, reportFailure(client, job, err)
		}
		fmt.Printf("done     job %s: new key kept on this host, signing request sent for %s\n", job.JobID, strings.Join(g.Names, ", "))
		return true, report(client, job, map[string]any{"outcome": "done", "csr_pem": csr})

	case "ORDER":
		// The lease lasts ten minutes. Each progress report renews it while the CA works.
		last := time.Time{}
		progress := func(stage string) {
			if time.Since(last) < 2*time.Minute && stage != "order placed" && stage != "order picked up" {
				return
			}
			last = time.Now()
			if err := report(client, job, map[string]any{"outcome": "progress", "message": stage}); err != nil {
				fmt.Fprintf(os.Stderr, "quarkshield-clm: %v\n", err)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
		defer cancel()
		issued, err := clm.Order(ctx, dir, job, g, leased.Data.CSRPEM, clm.OrderOptions{Progress: progress, ReplacesPEM: leased.Data.ReplacesPEM,
			UseBackupCA: order != nil && order.UseBackupCA})
		if err != nil {
			return true, reportFailure(client, job, err)
		}
		fmt.Printf("done     job %s: certificate issued, valid until %s, fingerprint %s\n", job.JobID, issued.Leaf.NotAfter.UTC().Format("2006-01-02"), issued.FingerprintSHA256)
		return true, report(client, job, map[string]any{"outcome": "done", "certificate_pem": issued.ChainPEM})
	}
	// The host steps. The helper says what happened; it never leaves a switch half done.
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	var out clm.Outcome
	if job.Step == "DEPLOY" && order != nil {
		fmt.Printf("emergency job %s: order %s (%s) skips the maintenance windows of the grant\n", job.JobID, order.OrderID, order.Reason)
	} else if job.Step == "DEPLOY" {
		// The approver set when certificates may be switched on this host.
		if open, wait := clm.WindowOpen(g.Windows, time.Now()); !open {
			fmt.Printf("waiting  job %s: outside the maintenance windows of the grant; the next one opens in %s\n", job.JobID, wait.Round(time.Minute))
			return true, report(client, job, map[string]any{"outcome": "retry", "error_code": "outside_window",
				"message": "outside the maintenance windows of the grant", "retry_after_seconds": min(max(int(wait/time.Second), 60), 86400)})
		}
	}
	if g.Kind == clm.KindKeyExchange {
		switch job.Step {
		case "DEPLOY":
			out = clm.ApplyKex(ctx, dir, job, g, clm.KexOptions{})
		case "VERIFY":
			out = clm.VerifyKex(ctx, dir, job, g, clm.KexOptions{})
		case "CLEANUP":
			out = clm.CleanupKex(dir, job, g)
		}
		if out.Result == "done" {
			what := map[string]string{"DEPLOY": "key exchange groups written and the web server reloaded", "VERIFY": "the listener negotiates the hybrid group, and classical clients are treated as the grant says", "CLEANUP": "record of the previous setting removed, job closed"}[job.Step]
			fmt.Printf("done     job %s (%s): %s, hybrid group %s\n", job.JobID, job.Step, what, out.Group)
			return true, report(client, job, map[string]any{"outcome": "done", "key_exchange_group": out.Group})
		}
		fmt.Printf("%-8s job %s (%s): %s\n", out.Result, job.JobID, job.Step, out.Message)
		return true, report(client, job, map[string]any{"outcome": out.Result, "error_code": out.Code, "message": out.Message})
	}
	switch job.Step {
	case "DEPLOY":
		out = clm.Deploy(ctx, dir, job, g, leased.Data.CertificatePEM,
			clm.InstallOptions{OldKeyCompromised: order != nil && order.Reason == clm.EmergencyKeyCompromise})
	case "VERIFY":
		out = clm.Verify(ctx, dir, job, g, clm.InstallOptions{})
	case "CLEANUP":
		out = clm.Cleanup(dir, job, clm.InstallOptions{})
	default:
		fmt.Printf("waiting  job %s: this build cannot carry out step %s. Handing the job back.\n", job.JobID, job.Step)
		// Reported as "nothing handled", so the loop waits before it asks again.
		return false, report(client, job, map[string]any{"outcome": "released"})
	}
	if out.Result == "done" {
		what := map[string]string{"DEPLOY": "certificate installed and the service reloaded", "VERIFY": "the service presents the new certificate", "CLEANUP": "old files removed, job closed"}[job.Step]
		if g.Target.Action == "none" && job.Step != "CLEANUP" {
			what = map[string]string{"DEPLOY": "certificate files written; this binding has no reload action", "VERIFY": "certificate files are in place; the service was not checked, because this binding has no reload action"}[job.Step]
		}
		fmt.Printf("done     job %s (%s): %s, fingerprint %s\n", job.JobID, job.Step, what, out.Fingerprint)
		return true, report(client, job, map[string]any{"outcome": "done", "fingerprint_sha256": out.Fingerprint})
	}
	fmt.Printf("%-8s job %s (%s): %s\n", out.Result, job.JobID, job.Step, out.Message)
	return true, report(client, job, map[string]any{"outcome": out.Result, "error_code": out.Code, "message": out.Message})
}

// reportInstalled tells the server which certificate each binding has in use. A
// certificate is sent again when it changes, and once an hour otherwise.
func reportInstalled(dir string, s *state, client *clm.Client, sent map[string]string, last map[string]time.Time) {
	for binding := range s.Grants {
		certPEM, fingerprint, err := clm.InstalledCertPEM(dir, binding)
		if err != nil || certPEM == "" {
			continue
		}
		if sent[binding] == fingerprint && time.Since(last[binding]) < time.Hour {
			continue
		}
		if err := client.ReportInstalled(binding, certPEM); err != nil {
			if sent[binding] != "error:"+fingerprint {
				fmt.Fprintf(os.Stderr, "quarkshield-clm: the installed certificate of %s could not be reported: %v\n", binding, err)
			}
			sent[binding], last[binding] = "error:"+fingerprint, time.Now().Add(-55*time.Minute) // tried again in five minutes
			continue
		}
		if sent[binding] != fingerprint {
			fmt.Printf("reported binding %s: installed certificate %s\n", binding, fingerprint)
		}
		sent[binding], last[binding] = fingerprint, time.Now()
	}
}

// runRevocation leases one revocation order and carries it out. It returns false when
// none was waiting. Only a runner calls it.
func runRevocation(dir string, s *state, key ed25519.PrivateKey, approver ed25519.PublicKey, client *clm.Client) (bool, error) {
	leased, err := client.LeaseRevocation()
	if err != nil {
		return false, err
	}
	if leased == nil {
		return false, nil
	}
	send := func(result map[string]any) error {
		if err := client.ReportRevocation(leased.ID, result); err != nil {
			return fmt.Errorf("revocation %s: the result could not be reported: %w", leased.ID, err)
		}
		return nil
	}
	// The order is the approver's. Nothing the server says about it is used.
	order, err := clm.VerifyRevocation(leased.Signed, approver)
	reason := ""
	if err != nil {
		reason = "the revocation order does not verify: " + err.Error()
	} else {
		var g *clm.Grant
		if stored, ok := s.Grants[order.BindingID]; ok {
			if g, err = clm.VerifyGrant(stored.Signed, approver); err != nil {
				g = nil
			}
		}
		if err := clm.CheckRevocationForRunner(order, g, s.Tenant, clm.KeyID(key.Public().(ed25519.PublicKey)), leased.CertificatePEM, time.Now()); err != nil {
			reason = err.Error()
		}
	}
	if reason != "" {
		fmt.Printf("REFUSED  revocation %s: %s\n", leased.ID, reason)
		return true, send(map[string]any{"outcome": "refused", "message": reason})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	res, err := clm.Revoke(ctx, dir, order, leased.CertificatePEM)
	if err != nil {
		result := map[string]any{"outcome": "failed", "error_code": "revocation_failed", "message": err.Error()}
		var se *clm.StepError
		if errors.As(err, &se) {
			result["error_code"] = se.Code
			if se.Retry {
				result["outcome"] = "retry"
				if secs := int(se.RetryAfter / time.Second); secs > 0 {
					result["retry_after_seconds"] = min(secs, 86400)
				}
			}
		}
		fmt.Printf("%-8s revocation %s: %v\n", result["outcome"], leased.ID, err)
		return true, send(result)
	}
	if res.AlreadyRevoked {
		fmt.Printf("done     revocation %s: the certificate authority says %s was revoked already\n", leased.ID, order.FingerprintSHA256)
	} else {
		fmt.Printf("done     revocation %s: the certificate authority accepted the request for %s\n", leased.ID, order.FingerprintSHA256)
	}
	return true, send(map[string]any{"outcome": "done", "fingerprint_sha256": order.FingerprintSHA256, "already_revoked": res.AlreadyRevoked})
}

// runRevocationCheck leases one accepted revocation and looks for the certificate in
// the revocation list its certificate authority publishes. It returns false when none
// was due. Only a runner calls it.
func runRevocationCheck(s *state, approver ed25519.PublicKey, client *clm.Client) (bool, error) {
	leased, err := client.LeaseRevocationCheck()
	if err != nil {
		return false, err
	}
	if leased == nil {
		return false, nil
	}
	// Addresses are taken only from the certificate the approver's signed order names.
	// The order may have run out since it was carried out; that does not matter here.
	var check clm.RevocationCheck
	fingerprint := ""
	order, err := clm.VerifyRevocation(leased.Signed, approver)
	switch {
	case err != nil:
		check = clm.RevocationCheck{Outcome: clm.RevocationUnavailable, Message: "the revocation order does not verify: " + err.Error()}
	case order.Tenant != s.Tenant:
		check = clm.RevocationCheck{Outcome: clm.RevocationUnavailable, Message: "the revocation order is for a different tenant"}
	default:
		fingerprint = order.FingerprintSHA256
		if err := order.CheckCertificate(leased.CertificatePEM); err != nil {
			check = clm.RevocationCheck{Outcome: clm.RevocationUnavailable, Message: err.Error()}
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			check = clm.CheckRevocationPublished(ctx, leased.CertificatePEM, nil, time.Now())
			cancel()
		}
	}
	switch check.Outcome {
	case clm.RevocationConfirmed:
		fmt.Printf("checked  revocation %s: published in %s, revoked %s\n", leased.ID, check.SourceURL, check.RevokedAt.Format(time.RFC3339))
	default:
		fmt.Printf("checked  revocation %s: %s: %s\n", leased.ID, check.Outcome, check.Message)
	}
	if err := client.ReportRevocationCheck(leased.ID, check.Report(fingerprint)); err != nil {
		return true, fmt.Errorf("revocation %s: the check could not be reported: %w", leased.ID, err)
	}
	return true, nil
}

// syncRevoked fetches the approver's revocation orders for this helper's bindings and
// records the certificates they name. Each order is checked against the pinned approver
// key, so the console cannot add to the list. It asks every 15 minutes.
func syncRevoked(dir string, s *state, approver ed25519.PublicKey, client *clm.Client, last *time.Time) {
	if time.Since(*last) < 15*time.Minute {
		return
	}
	*last = time.Now()
	orders, err := client.RevocationOrders()
	if err != nil {
		var se *clm.StatusError
		if !errors.As(err, &se) || se.Status != 404 { // an older server has no such list
			fmt.Fprintf(os.Stderr, "quarkshield-clm: the list of revoked certificates could not be read: %v\n", err)
		}
		return
	}
	byBinding := map[string][]string{}
	for _, signed := range orders {
		order, err := clm.VerifyRevocation(signed, approver)
		if err != nil || order.Tenant != s.Tenant {
			continue
		}
		if _, ok := s.Grants[order.BindingID]; ok {
			byBinding[order.BindingID] = append(byBinding[order.BindingID], order.FingerprintSHA256)
		}
	}
	for binding, fingerprints := range byBinding {
		if err := clm.SaveRevoked(dir, binding, fingerprints); err != nil {
			fmt.Fprintf(os.Stderr, "quarkshield-clm: the revoked certificates of %s could not be recorded: %v\n", binding, err)
		}
	}
}

// renewalChecks is what a runner remembers between rounds about renewal information.
type renewalChecks struct {
	listed time.Time            // when the server was last asked which certificates to check
	next   map[string]time.Time // by certificate fingerprint: when the CA is asked again
}

// checkRenewalInfo asks each CA when the certificates in use should be renewed, for the
// grants that ask for it, and passes the answers to the server. The server is asked for
// the list every 15 minutes; each CA is asked as often as it says, between one hour and
// one day, and every six hours when it does not say.
func checkRenewalInfo(dir string, s *state, approver ed25519.PublicKey, client *clm.Client, rc *renewalChecks) {
	if time.Since(rc.listed) < 15*time.Minute {
		return
	}
	rc.listed = time.Now()
	checks, err := client.RenewalChecks()
	if err != nil {
		fmt.Fprintf(os.Stderr, "quarkshield-clm: the list of certificates to check for renewal could not be read: %v\n", err)
		return
	}
	for _, c := range checks {
		stored, ok := s.Grants[c.BindingID]
		if !ok {
			continue
		}
		g, err := clm.VerifyGrant(stored.Signed, approver)
		if err != nil {
			continue
		}
		fingerprint, err := clm.CertFingerprint(c.CertificatePEM)
		if err != nil || time.Now().Before(rc.next[fingerprint]) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		info, err := clm.RenewalWindow(ctx, dir, g, c.CertificatePEM)
		cancel()
		if errors.Is(err, clm.ErrNoRenewalInfo) {
			rc.next[fingerprint] = time.Now().Add(24 * time.Hour)
			continue
		}
		if err == nil {
			err = client.ReportRenewalInfo(c.BindingID, fingerprint, info)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "quarkshield-clm: renewal information for %s: %v\n", c.BindingID, err)
			rc.next[fingerprint] = time.Now().Add(time.Hour)
			continue
		}
		wait := info.RetryAfter
		if wait == 0 {
			wait = 6 * time.Hour
		}
		rc.next[fingerprint] = time.Now().Add(min(max(wait, time.Hour), 24*time.Hour))
		fmt.Printf("checked  binding %s: the certificate authority suggests renewing between %s and %s\n", c.BindingID,
			info.WindowStart.Format("2006-01-02 15:04"), info.WindowEnd.Format("2006-01-02 15:04 MST"))
	}
}

func main() {
	// The key exchange handshakes run in a child process when this one is in FIPS mode
	// (clm/kex_child.go). The child reads no file and takes no other argument.
	if len(os.Args) == 2 && os.Args[1] == clm.KexProbeChildFlag {
		os.Exit(clm.KexProbeChildMain(os.Stdin, os.Stdout))
	}
	if len(os.Args) < 2 {
		die("a command is required: keygen, enroll, status, sync-grants, next-job, run, adopt, kex-setup, kex-status, acme-thumbprint")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fs.String("dir", "/etc/quarkshield-clm", "directory for the device key and state")
	server := fs.String("server", "https://quarkshield.ai", "QuarkShield server address")
	code := fs.String("code", "", "one-time enrollment code from the console")
	enrollment := fs.String("enrollment", "", "enrollment file signed by the approver")
	approverKey := fs.String("approver-key", "", "the approver's base64 public key, from quarkshield-approver pubkey")
	once := fs.Bool("once", false, "run: handle at most one job, then stop")
	bindingID := fs.String("binding", "", "adopt, kex-setup, kex-status: the binding")
	certFile := fs.String("cert", "", "adopt: the certificate chain the service uses today, PEM, the service's certificate first")
	keyFile := fs.String("key", "", "adopt: that certificate's private key, PEM")
	connector := fs.String("connector", "", "acme-thumbprint: the connector's name in runner.json")
	interval := fs.Duration("interval", time.Minute, "run: how long to wait when no job is waiting")
	_ = fs.Parse(os.Args[2:])

	if os.Getenv("QUARKSHIELD_DISABLE_CLM") == "1" {
		die("certificate automation is turned off on this host (QUARKSHIELD_DISABLE_CLM=1)")
	}
	if _, err := os.Stat(filepath.Join(*dir, "clm.disabled")); err == nil {
		die("certificate automation is turned off on this host (%s exists)", filepath.Join(*dir, "clm.disabled"))
	}
	keyPath := filepath.Join(*dir, "device.key")

	switch os.Args[1] {
	case "keygen":
		if err := os.MkdirAll(*dir, 0o700); err != nil {
			die("%v", err)
		}
		pub, err := clm.CreateDeviceKeyFile(keyPath)
		if err != nil {
			die("%v", err)
		}
		fmt.Printf("Created %s\n\nGive these to your approver:\n  Device public key  %s\n  Key thumbprint     %s\n", keyPath, clm.EncodePublicKey(pub), clm.KeyID(pub))

	case "enroll":
		if _, err := os.Stat(filepath.Join(*dir, "state.json")); err == nil {
			die("this device is already enrolled; remove %s to enroll again", filepath.Join(*dir, "state.json"))
		}
		key, err := clm.OpenDeviceKeyFile(keyPath)
		if err != nil {
			die("%v", err)
		}
		approver, err := clm.ParsePublicKey(*approverKey)
		if err != nil {
			die("--approver-key: %v", err)
		}
		data, err := os.ReadFile(*enrollment)
		if err != nil {
			die("%v", err)
		}
		signed, err := clm.ParseSigned(data)
		if err != nil {
			die("the enrollment was refused: %v", err)
		}
		e, err := clm.VerifyEnrollment(signed, approver)
		if err != nil {
			die("the enrollment was refused: %v", err)
		}
		if e.DeviceKeySHA256 != clm.KeyID(key.Public().(ed25519.PublicKey)) {
			die("the enrollment is for a different device key")
		}
		srv := checkServer(*server)
		var out struct {
			DeviceID string `json:"deviceId"`
		}
		if err := call(srv, key, "POST", "/api/clm/device/enroll", map[string]any{"code": *code, "enrollment": signed}, &out); err != nil {
			die("%v", err)
		}
		if out.DeviceID == "" {
			die("the server did not return a device id")
		}
		saveState(*dir, &state{Server: srv, Tenant: e.Tenant, Role: e.Role, Host: e.Host, DeviceID: out.DeviceID,
			ApproverPublicKey: *approverKey, Grants: map[string]storedGrant{}})
		fmt.Printf("Enrolled as %s (%s, %s) for %s.\nApprover key pinned: %s\n", out.DeviceID, e.Role, e.Host, e.Tenant, clm.KeyID(approver))

	case "acme-thumbprint":
		// For the stateless HTTP-01 mode: the web server answers every challenge with
		// "<token>.<thumbprint>". The thumbprint is public; the account key stays here.
		tp, err := clm.AccountThumbprint(*dir, *connector)
		if err != nil {
			die("%v", err)
		}
		fmt.Println(tp)

	case "status":
		s := loadState(*dir)
		key, err := clm.OpenDeviceKeyFile(keyPath)
		if err != nil {
			die("%v", err)
		}
		var out struct {
			DeviceID string `json:"deviceId"`
			Tenant   string `json:"tenant"`
			Role     string `json:"role"`
			Status   string `json:"status"`
		}
		if err := call(s.Server, key, "GET", "/api/clm/device/self", nil, &out); err != nil {
			die("%v", err)
		}
		fmt.Printf("Device %s: %s, role %s, tenant %s.\nGrants on record: %d\n", out.DeviceID, out.Status, out.Role, out.Tenant, len(s.Grants))

	case "sync-grants":
		s := loadState(*dir)
		key, err := clm.OpenDeviceKeyFile(keyPath)
		if err != nil {
			die("%v", err)
		}
		approver, err := clm.ParsePublicKey(s.ApproverPublicKey)
		if err != nil {
			die("state.json is damaged")
		}
		var out struct {
			Grants []struct {
				Signed clm.Signed `json:"signed"`
			} `json:"grants"`
		}
		if err := call(s.Server, key, "GET", "/api/clm/device/grants", nil, &out); err != nil {
			die("%v", err)
		}
		own := clm.KeyID(key.Public().(ed25519.PublicKey))
		now := time.Now()
		refused := 0
		// Whatever the server says about a grant is ignored. Only the signed bytes count.
		for i, item := range out.Grants {
			g, err := clm.VerifyGrant(item.Signed, approver)
			if err == nil {
				err = g.CheckTime(now)
			}
			if err == nil {
				err = g.AuthorizesDevice(s.Tenant, s.Role, own)
			}
			if err == nil {
				var last *clm.GrantRecord
				if prev, ok := s.Grants[g.BindingID]; ok {
					last = &clm.GrantRecord{Version: prev.Version, BodySHA256: prev.BodySHA256, Kind: prev.Kind}
				}
				err = g.CheckSuccession(last)
			}
			if err != nil {
				refused++
				fmt.Printf("REFUSED  grant %d from the server: %v\n", i+1, err)
				continue
			}
			if prev, ok := s.Grants[g.BindingID]; ok && prev.Version == g.Version {
				fmt.Printf("current  %s version %d (%s)\n", g.BindingID, g.Version, strings.Join(g.Names, ", "))
				continue
			}
			s.Grants[g.BindingID] = storedGrant{Version: g.Version, BodySHA256: g.BodySHA256, Kind: g.Kind, Signed: item.Signed}
			if g.Kind == clm.KindKeyExchange {
				groups, _ := g.Kex.GroupList()
				fmt.Printf("accepted %s version %d (key exchange for %s: %s), expires %s\n", g.BindingID, g.Version, strings.Join(g.Names, ", "), groups, g.ExpiresAt.Format("2006-01-02"))
				continue
			}
			fmt.Printf("accepted %s version %d (%s), expires %s\n", g.BindingID, g.Version, strings.Join(g.Names, ", "), g.ExpiresAt.Format("2006-01-02"))
		}
		saveState(*dir, s)
		ids := make([]string, 0, len(s.Grants))
		for id := range s.Grants {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		fmt.Printf("Grants on record: %d %v\n", len(ids), ids)
		if refused > 0 {
			os.Exit(1)
		}

	case "next-job":
		s := loadState(*dir)
		key, err := clm.OpenDeviceKeyFile(keyPath)
		if err != nil {
			die("%v", err)
		}
		approver, err := clm.ParsePublicKey(s.ApproverPublicKey)
		if err != nil {
			die("state.json is damaged")
		}
		client := &clm.Client{Server: s.Server, Key: key}
		leased, err := client.Lease()
		if err != nil {
			die("%v", err)
		}
		if leased == nil {
			fmt.Println("No job is waiting for this device.")
			return
		}
		// The job is only a pointer. Everything it may do comes from the grant this
		// device has already verified and stored.
		job, err := clm.ParseJob(leased.Job)
		if err != nil {
			die("the server sent a job that was refused, and it could not be reported: %v", err)
		}
		reason := ""
		var order *clm.Emergency
		if leased.Data.EmergencyOrder != nil {
			if order, err = clm.VerifyEmergency(*leased.Data.EmergencyOrder, approver); err != nil {
				reason = "the emergency order that came with the job does not verify: " + err.Error()
			}
		}
		stored, ok := s.Grants[job.BindingID]
		if reason != "" {
			// refused below
		} else if !ok {
			reason = "this device has no grant for the binding"
		} else if g, err := clm.VerifyGrant(stored.Signed, approver); err != nil {
			reason = "the stored grant no longer verifies: " + err.Error()
		} else if err := clm.CheckJobForDevice(job, g, order, s.Tenant, s.Role, clm.KeyID(key.Public().(ed25519.PublicKey)), time.Now()); err != nil {
			reason = err.Error()
		}
		if reason != "" {
			fmt.Printf("REFUSED  job %s (%s): %s\n", job.JobID, job.Step, reason)
			if err := client.Report(job.JobID, map[string]any{"step": job.Step, "outcome": "refused", "message": reason}); err != nil {
				die("the refusal could not be reported: %v", err)
			}
			os.Exit(1)
		}
		fmt.Printf("valid    job %s: step %s for %s, under grant version %d\n", job.JobID, job.Step, job.BindingID, job.GrantVersion)
		fmt.Println("This build checks jobs but does not carry them out yet. Handing the job back.")
		if err := client.Report(job.JobID, map[string]any{"step": job.Step, "outcome": "released"}); err != nil {
			die("%v", err)
		}

	case "adopt":
		s := loadState(*dir)
		if s.Role != "helper" {
			die("adopt is for a helper; this device is a %s", s.Role)
		}
		if _, ok := s.Grants[*bindingID]; !ok {
			die("this device has no grant for binding %q; run sync-grants first", *bindingID)
		}
		if *certFile == "" || *keyFile == "" {
			die("--cert and --key are required")
		}
		chain, err := os.ReadFile(*certFile)
		if err != nil {
			die("%v", err)
		}
		keyPEM, err := os.ReadFile(*keyFile)
		if err != nil {
			die("%v", err)
		}
		current, err := clm.Adopt(*dir, *bindingID, chain, keyPEM, time.Now())
		if err != nil {
			die("%v", err)
		}
		fmt.Printf("Adopted. The certificate and key are copied to version 0001.\n\n")
		fmt.Printf("Point the service at these two files, then test and reload it yourself once:\n")
		fmt.Printf("  certificate: %s\n", filepath.Join(current, "fullchain.pem"))
		fmt.Printf("  key:         %s\n", filepath.Join(current, "privkey.pem"))
		fmt.Printf("\nThe original files were not changed.\n")

	case "kex-setup", "kex-status":
		s := loadState(*dir)
		if s.Role != "helper" {
			die("%s is for a helper; this device is a %s", os.Args[1], s.Role)
		}
		stored, ok := s.Grants[*bindingID]
		if !ok {
			die("this device has no grant for binding %q; run sync-grants first", *bindingID)
		}
		approver, err := clm.ParsePublicKey(s.ApproverPublicKey)
		if err != nil {
			die("the stored approver key cannot be read: %v", err)
		}
		g, err := clm.VerifyGrant(stored.Signed, approver)
		if err != nil {
			die("the stored grant no longer verifies: %v", err)
		}
		if g.Kind != clm.KindKeyExchange {
			die("binding %q has a %s grant, not a key exchange grant", *bindingID, g.Kind)
		}
		groups, err := g.Kex.GroupList()
		if err != nil {
			die("%v", err)
		}
		if os.Args[1] == "kex-setup" {
			file, include, err := clm.KexSetup(*dir, *bindingID)
			if err != nil {
				die("%v", err)
			}
			fmt.Printf("The file for this binding is ready:\n  %s\n\n", file)
			fmt.Printf("Add this line once, inside the default server block of the address and port that serves %s\n(the first server block listed for it, or the one marked default_server), then test and\nreload Nginx yourself:\n  %s\n\n", g.Target.VerifySNI, include)
			fmt.Printf("Nginx takes the key exchange groups from that block only, and they then hold for every\nname served on that address and port.\n\n")
			fmt.Printf("The file sets nothing yet. When a key exchange job runs, the helper writes\n  ssl_ecdh_curve %s;\ninto it. Remove any other ssl_ecdh_curve line from the configuration first: the helper\nrefuses to change a listener whose groups are also set somewhere else.\n", groups)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		hybrid, classical, problem := clm.KexStatus(ctx, g, clm.KexOptions{})
		fmt.Printf("Listener %s, as %s\n", g.Target.VerifyAddress, g.Target.VerifySNI)
		fmt.Printf("  A client that offers only the hybrid group     %s\n", hybrid)
		fmt.Printf("  A client that offers only classical groups     %s\n", classical)
		fmt.Printf("  The grant asks for                             %s, classical clients %s\n", groups, g.Kex.ClassicalClients)
		if problem != nil {
			fmt.Printf("\nNot as granted: %v\n", problem)
			os.Exit(2)
		}
		fmt.Printf("\nAs granted.\n")

	case "run":
		if *interval < 5*time.Second {
			die("--interval must be at least 5s")
		}
		s := loadState(*dir)
		key, err := clm.OpenDeviceKeyFile(keyPath)
		if err != nil {
			die("%v", err)
		}
		approver, err := clm.ParsePublicKey(s.ApproverPublicKey)
		if err != nil {
			die("state.json is damaged")
		}
		client := &clm.Client{Server: s.Server, Key: key}
		sentCerts, sentAt := map[string]string{}, map[string]time.Time{}
		renewals := &renewalChecks{next: map[string]time.Time{}}
		revokedSynced := time.Time{}
		for {
			// Grants are read again each round, so a sync-grants in another process is seen.
			s = loadState(*dir)
			if s.Role == "helper" {
				for binding := range s.Grants {
					_ = clm.PruneVersions(*dir, binding, time.Now())
				}
				reportInstalled(*dir, s, client, sentCerts, sentAt)
				// Before any job, so a roll back never restores a certificate ordered revoked.
				syncRevoked(*dir, s, approver, client, &revokedSynced)
			}
			revoked := false
			if s.Role == "runner" {
				checkRenewalInfo(*dir, s, approver, client, renewals)
				var rerr error
				if revoked, rerr = runRevocation(*dir, s, key, approver, client); rerr != nil {
					var se *clm.StatusError
					if !errors.As(rerr, &se) || se.Status != 404 { // an older server has no revocations
						fmt.Fprintf(os.Stderr, "quarkshield-clm: %v\n", rerr)
					}
				}
				if checked, cerr := runRevocationCheck(s, approver, client); cerr != nil {
					var se *clm.StatusError
					if !errors.As(cerr, &se) || se.Status != 404 { // an older server has no checks
						fmt.Fprintf(os.Stderr, "quarkshield-clm: %v\n", cerr)
					}
				} else if checked {
					revoked = true
				}
			}
			handled, err := runOne(*dir, s, key, approver, client)
			if err != nil {
				fmt.Fprintf(os.Stderr, "quarkshield-clm: %v\n", err)
			}
			handled = handled || revoked
			if *once {
				if err != nil {
					os.Exit(1)
				}
				return
			}
			if _, off := os.Stat(filepath.Join(*dir, "clm.disabled")); off == nil {
				die("certificate automation was turned off on this host (%s exists)", filepath.Join(*dir, "clm.disabled"))
			}
			if !handled || err != nil {
				time.Sleep(*interval)
			}
		}

	default:
		die("unknown command %q", os.Args[1])
	}
}
