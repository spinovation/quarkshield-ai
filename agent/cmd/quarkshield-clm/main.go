// quarkshield-clm is the device side of QuarkShield certificate lifecycle management.
// It runs on a host the customer has opted in: a web server (role "helper") or the
// dedicated host that talks to certificate authorities (role "runner").
//
// This build covers identity and authority only: it creates the device key, enrolls
// the device, fetches and checks the grants that name it, and checks a job against its
// grant. It does not yet renew or install anything: next-job hands a valid job back.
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
//
// Set QUARKSHIELD_DISABLE_CLM=1, or create a file named clm.disabled in the directory,
// to stop this program from doing anything.
package main

import (
	"crypto/ed25519"
	"encoding/json"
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

func main() {
	if len(os.Args) < 2 {
		die("a command is required: keygen, enroll, status, sync-grants, next-job")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fs.String("dir", "/etc/quarkshield-clm", "directory for the device key and state")
	server := fs.String("server", "https://quarkshield.ai", "QuarkShield server address")
	code := fs.String("code", "", "one-time enrollment code from the console")
	enrollment := fs.String("enrollment", "", "enrollment file signed by the approver")
	approverKey := fs.String("approver-key", "", "the approver's base64 public key, from quarkshield-approver pubkey")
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
					last = &clm.GrantRecord{Version: prev.Version, BodySHA256: prev.BodySHA256}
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
			s.Grants[g.BindingID] = storedGrant{Version: g.Version, BodySHA256: g.BodySHA256, Signed: item.Signed}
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
		stored, ok := s.Grants[job.BindingID]
		if !ok {
			reason = "this device has no grant for the binding"
		} else if g, err := clm.VerifyGrant(stored.Signed, approver); err != nil {
			reason = "the stored grant no longer verifies: " + err.Error()
		} else if err := clm.CheckJobForDevice(job, g, s.Tenant, s.Role, clm.KeyID(key.Public().(ed25519.PublicKey)), time.Now()); err != nil {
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

	default:
		die("unknown command %q", os.Args[1])
	}
}
