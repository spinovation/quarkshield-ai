// quarkshield-approver signs what QuarkShield certificate lifecycle management is
// allowed to do: grants, device enrollments and the approver's own key statement.
//
// It runs on the approver's machine. The private key stays in a passphrase-protected
// file there and is never sent to QuarkShield. Helpers and runners pin the approver's
// public key at enrollment and check every grant against it themselves, so a
// compromised console cannot authorize anything.
//
// Usage:
//
//	quarkshield-approver keygen          --key approver.key
//	quarkshield-approver pubkey          --key approver.key
//	quarkshield-approver register        --key approver.key --tenant acme --label "Ops approver"
//	quarkshield-approver example-grant   [--kind certificate|key-exchange]
//	quarkshield-approver sign-grant      --key approver.key --in grant.json --out grant.signed.json
//	quarkshield-approver sign-enrollment --key approver.key --tenant acme --role helper --host web04 --device-key <base64>
//	quarkshield-approver sign-revocation --key approver.key --grant grant.signed.json --cert cert.pem \\
//	                                     --reason key_compromise [--even-if-in-use] [--valid-days 7]
//	quarkshield-approver sign-emergency  --key approver.key --grant a.signed.json [--grant b.signed.json ...] \\
//	                                     --reason key_compromise|ca_incident [--backup-ca] [--valid-days 2]
//	quarkshield-approver verify          --key approver.key --in grant.signed.json
//	quarkshield-approver verify-audit    --in clm-audit.json
//
// sign-revocation orders one certificate revoked. It reads the tenant, the binding and
// the certificate authority from the binding's signed grant, and the fingerprint and
// serial number from the certificate file. A revocation cannot be undone.
//
// sign-emergency orders the certificates of one or more bindings replaced at once. It
// reads each binding and its grant version from that binding's signed grant. The order
// skips the maintenance windows and the weekly order limit of those grants, and nothing
// else. With the reason key_compromise the old certificate is never put back.
//
// The passphrase is read from the terminal, or from QS_APPROVER_PASSPHRASE.
package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"quarkshield-scanner/clm"
)

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "quarkshield-approver: "+format+"\n", a...)
	os.Exit(1)
}

func readPassphrase(prompt string) string {
	if p := os.Getenv("QS_APPROVER_PASSPHRASE"); p != "" {
		return p
	}
	fmt.Fprint(os.Stderr, prompt)
	hidden := false
	if runtime.GOOS != "windows" {
		off := exec.Command("stty", "-echo")
		off.Stdin = os.Stdin
		hidden = off.Run() == nil
	}
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if hidden {
		on := exec.Command("stty", "echo")
		on.Stdin = os.Stdin
		_ = on.Run()
		fmt.Fprintln(os.Stderr)
	}
	return strings.TrimRight(line, "\r\n")
}

func openKey(path string) ed25519.PrivateKey {
	if path == "" {
		die("--key is required")
	}
	priv, err := clm.OpenKeyFile(path, readPassphrase("Passphrase: "))
	if err != nil {
		die("%v", err)
	}
	return priv
}

func writeOut(path string, data []byte) {
	if path == "" || path == "-" {
		os.Stdout.Write(data)
		return
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		die("%v", err)
	}
	fmt.Fprintf(os.Stderr, "Wrote %s\n", path)
}

func confirm(question string, yes bool) {
	if yes {
		return
	}
	fmt.Fprintf(os.Stderr, "%s [y/N] ", question)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		die("nothing was signed")
	}
}

func describeGrant(g *clm.Grant) string {
	if g.Kind == clm.KindKeyExchange {
		return describeKexGrant(g)
	}
	backup := "none"
	if g.CA.BackupConnector != "" {
		backup = g.CA.BackupConnector
	}
	windows := "any time"
	if len(g.Windows) > 0 {
		parts := []string{}
		for _, w := range g.Windows {
			parts = append(parts, fmt.Sprintf("%s %s-%s UTC", strings.Join(w.Days, ","), w.StartUTC, w.EndUTC))
		}
		windows = strings.Join(parts, "; ")
	}
	return fmt.Sprintf(`  Grant            %s, version %d
  Tenant           %s
  Binding          %s
  Names            %s
  Certificate from %s (%s), backup: %s
  Crypto profile   %s, new key each renewal: %t
  On the host      %s, then check %s as %s
  Renewal          up to %d orders in 7 days, at %s of lifetime left, ARI: %t
  Allowed times    %s
  Helper key       %s
  Runner keys      %s
  Expires          %s
`, g.GrantID, g.Version, g.Tenant, g.BindingID, strings.Join(g.Names, ", "),
		g.CA.Connector, g.CA.DirectoryURL, backup, g.CryptoProfile, g.NewKeyEachRenewal,
		g.Target.Action, g.Target.VerifyAddress, g.Target.VerifySNI,
		g.Renewal.MaxOrdersPerSevenDays, g.Renewal.FallbackFraction, g.Renewal.UseARI,
		windows, g.DeviceKeySHA256, strings.Join(g.RunnerKeySHA256, ", "), g.ExpiresAt.Format(time.RFC3339))
}

func grantWindows(g *clm.Grant) string {
	if len(g.Windows) == 0 {
		return "any time"
	}
	parts := []string{}
	for _, w := range g.Windows {
		parts = append(parts, fmt.Sprintf("%s %s-%s UTC", strings.Join(w.Days, ","), w.StartUTC, w.EndUTC))
	}
	return strings.Join(parts, "; ")
}

func describeKexGrant(g *clm.Grant) string {
	groups, _ := g.Kex.GroupList()
	classical := "can still connect"
	if g.Kex.ClassicalClients == "refused" {
		classical = "ARE TURNED AWAY. Every client must support the hybrid group"
	}
	return fmt.Sprintf(`  Grant            %s, version %d (key exchange; no certificate is changed)
  Tenant           %s
  Binding          %s
  Listener names   %s
  Key exchange     profile %s: the web server offers %s
  Older clients    clients without hybrid key exchange %s
  On the host      write the setting to the binding's own file, %s, then check %s as %s
  Changes          up to %d in 7 days
  Allowed times    %s
  Helper key       %s
  Expires          %s
`, g.GrantID, g.Version, g.Tenant, g.BindingID, strings.Join(g.Names, ", "), g.Kex.Profile, groups, classical,
		g.Target.Action, g.Target.VerifyAddress, g.Target.VerifySNI, g.MaxChangesPerSevenDays,
		grantWindows(g), g.DeviceKeySHA256, g.ExpiresAt.Format(time.RFC3339))
}

const exampleKexGrant = `{
  "type": "quarkshield.clm.grant",
  "kind": "key_exchange",
  "version": 1,
  "grant_id": "grt_kex_01",
  "tenant": "examplecorp",
  "binding_id": "bnd_web04_kex",
  "device_key_sha256": "<helper device key thumbprint, 64 hex characters>",
  "names": ["portal.example.com"],
  "key_exchange": {
    "profile": "kex-hybrid-default",
    "classical_clients": "allowed"
  },
  "target": {
    "action": "nginx.reload",
    "verify": { "address": "127.0.0.1:443", "sni": "portal.example.com" }
  },
  "max_changes_per_7_days": 3,
  "maintenance_windows": [
    { "days": ["SAT", "SUN"], "start_utc": "01:00", "end_utc": "05:00" }
  ],
  "expires_at": "2027-12-16T00:00:00Z"
}
`

const exampleGrant = `{
  "type": "quarkshield.clm.grant",
  "kind": "certificate",
  "version": 1,
  "grant_id": "grt_01",
  "tenant": "examplecorp",
  "binding_id": "bnd_web04_portal",
  "device_key_sha256": "<helper device key thumbprint, 64 hex characters>",
  "runner_key_sha256": ["<runner device key thumbprint, 64 hex characters>"],
  "names": ["portal.example.com"],
  "ca": {
    "connector": "letsencrypt-prod",
    "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
    "backup_connector": null
  },
  "crypto_profile": "public-default",
  "new_key_each_renewal": true,
  "target": {
    "action": "nginx.reload",
    "verify": { "address": "127.0.0.1:443", "sni": "portal.example.com" }
  },
  "renewal": {
    "use_ari": true,
    "fallback_lifetime_fraction_remaining": 0.33,
    "max_orders_per_7_days": 3
  },
  "maintenance_windows": [
    { "days": ["SAT", "SUN"], "start_utc": "01:00", "end_utc": "05:00" }
  ],
  "expires_at": "2027-12-16T00:00:00Z"
}
`

// fileList is a flag that may be given more than once.
type fileList []string

func (f *fileList) String() string     { return strings.Join(*f, ", ") }
func (f *fileList) Set(v string) error { *f = append(*f, v); return nil }

func main() {
	if len(os.Args) < 2 {
		die("a command is required: keygen, pubkey, register, example-grant, sign-grant, sign-enrollment, sign-revocation, sign-emergency, verify, verify-audit")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	key := fs.String("key", "", "approver key file")
	in := fs.String("in", "", "input file")
	out := fs.String("out", "", "output file (default: standard output)")
	tenant := fs.String("tenant", "", "tenant name, lowercase, as shown in the console")
	label := fs.String("label", "Approver", "a name for this approver key")
	role := fs.String("role", "", "device role: helper or runner")
	host := fs.String("host", "", "host name of the device")
	deviceKey := fs.String("device-key", "", "the device's base64 Ed25519 public key")
	protection := fs.String("key-protection", "software", "how the device key is stored: software, tpm or pkcs11")
	kind := fs.String("kind", "certificate", "example-grant: certificate or key-exchange")
	yes := fs.Bool("yes", false, "sign without asking for confirmation")
	var grantFiles fileList
	fs.Var(&grantFiles, "grant", "sign-revocation: the binding's signed grant. sign-emergency: one per binding, given once for each")
	backupCA := fs.Bool("backup-ca", false, "sign-emergency: order from the backup certificate authority each grant names")
	certFile := fs.String("cert", "", "sign-revocation: the certificate to revoke, PEM")
	reason := fs.String("reason", "", "sign-revocation: unspecified, key_compromise, superseded or cessation_of_operation. sign-emergency: key_compromise or ca_incident")
	inUse := fs.Bool("even-if-in-use", false, "sign-revocation: revoke even when the service presents this certificate today")
	validDays := fs.Int("valid-days", 0, "how many days the order stays usable: sign-revocation 1 to 30 (default 7), sign-emergency 1 to 7 (default 2)")
	_ = fs.Parse(os.Args[2:])
	now := time.Now().UTC().Truncate(time.Second)

	switch os.Args[1] {
	case "keygen":
		if *key == "" {
			die("--key is required")
		}
		pass := readPassphrase(fmt.Sprintf("New passphrase (at least %d characters): ", clm.MinPassphraseLen))
		if os.Getenv("QS_APPROVER_PASSPHRASE") == "" && readPassphrase("Repeat the passphrase: ") != pass {
			die("the passphrases do not match")
		}
		pub, err := clm.CreateKeyFile(*key, pass)
		if err != nil {
			die("%v", err)
		}
		fmt.Fprintf(os.Stderr, "Created %s\nKey ID: %s\n\nBack this file up offline. If it is lost, every device must be enrolled again with a new key.\n", *key, clm.KeyID(pub))

	case "register":
		priv := openKey(*key)
		pub := priv.Public().(ed25519.PublicKey)
		stmt := clm.ApproverKey{Tenant: *tenant, PublicKey: clm.EncodePublicKey(pub), Label: *label, CreatedAt: now}
		body, err := stmt.Body()
		if err != nil {
			die("%v", err)
		}
		signed := clm.Sign(priv, body)
		if _, _, err := clm.VerifyApproverKey(signed); err != nil {
			die("%v", err)
		}
		writeOut(*out, signed.JSON())
		fmt.Fprintf(os.Stderr, "Key ID: %s\nPaste this statement into the console to register the approver key for %s.\n", clm.KeyID(pub), *tenant)

	case "pubkey":
		// Printed for the person who enrolls a device, which pins this key.
		pub := openKey(*key).Public().(ed25519.PublicKey)
		fmt.Printf("Approver public key  %s\nKey ID               %s\n", clm.EncodePublicKey(pub), clm.KeyID(pub))

	case "example-grant":
		switch *kind {
		case "certificate":
			writeOut(*out, []byte(exampleGrant))
		case "key-exchange", "key_exchange":
			writeOut(*out, []byte(exampleKexGrant))
		default:
			die("--kind must be certificate or key-exchange")
		}

	case "sign-grant":
		data, err := os.ReadFile(*in)
		if err != nil {
			die("%v", err)
		}
		v, err := clm.DecodeStrict(data)
		if err != nil {
			die("%v", err)
		}
		body, err := clm.Canonical(v)
		if err != nil {
			die("%v", err)
		}
		g, err := clm.ParseGrant(body)
		if err != nil {
			die("the grant was refused: %v", err)
		}
		if err := g.CheckTime(now); err != nil {
			die("the grant was refused: %v", err)
		}
		fmt.Fprintf(os.Stderr, "You are about to authorize:\n\n%s\n", describeGrant(g))
		priv := openKey(*key)
		confirm("Sign this grant?", *yes)
		writeOut(*out, clm.Sign(priv, body).JSON())

	case "sign-enrollment":
		pub, err := clm.ParsePublicKey(*deviceKey)
		if err != nil {
			die("--device-key: %v", err)
		}
		e := clm.Enrollment{Tenant: *tenant, Role: *role, Host: *host, DevicePublicKey: *deviceKey,
			DeviceKeySHA256: clm.KeyID(pub), KeyProtection: *protection, IssuedAt: now}
		body, err := e.Body()
		if err != nil {
			die("%v", err)
		}
		if _, err := clm.ParseEnrollment(body); err != nil {
			die("the enrollment was refused: %v", err)
		}
		fmt.Fprintf(os.Stderr, "You are about to enroll:\n\n  Tenant      %s\n  Host        %s\n  Role        %s\n  Device key  %s (%s)\n\n",
			e.Tenant, e.Host, e.Role, e.DeviceKeySHA256, e.KeyProtection)
		priv := openKey(*key)
		confirm("Sign this enrollment?", *yes)
		writeOut(*out, clm.Sign(priv, body).JSON())

	case "sign-revocation":
		if len(grantFiles) != 1 || *certFile == "" || *reason == "" {
			die("--grant (once), --cert and --reason are required")
		}
		if *validDays == 0 {
			*validDays = 7
		}
		if *validDays < 1 || *validDays > 30 {
			die("--valid-days must be from 1 to 30")
		}
		gdata, err := os.ReadFile(grantFiles[0])
		if err != nil {
			die("%v", err)
		}
		gsigned, err := clm.ParseSigned(gdata)
		if err != nil {
			die("--grant: %v", err)
		}
		certPEM, err := os.ReadFile(*certFile)
		if err != nil {
			die("%v", err)
		}
		fingerprint, serial, summary, err := clm.DescribeCertificate(string(certPEM))
		if err != nil {
			die("--cert: %v", err)
		}
		priv := openKey(*key)
		g, err := clm.VerifyGrant(gsigned, priv.Public().(ed25519.PublicKey))
		if err != nil {
			die("--grant is not a grant signed by this key: %v", err)
		}
		if g.Kind != clm.KindCertificate {
			die("--grant is a key exchange grant. It has no certificate; use the grant of the certificate's own binding")
		}
		order := clm.Revocation{OrderID: clm.NewRevocationID(), Tenant: g.Tenant, BindingID: g.BindingID,
			FingerprintSHA256: fingerprint, Serial: serial, Reason: *reason,
			CA:          clm.GrantCA{Connector: g.CA.Connector, DirectoryURL: g.CA.DirectoryURL},
			RevokeInUse: *inUse, IssuedAt: now, ExpiresAt: now.Add(time.Duration(*validDays) * 24 * time.Hour)}
		body, err := order.Body()
		if err != nil {
			die("%v", err)
		}
		checked, err := clm.ParseRevocation(body)
		if err != nil {
			die("the revocation order was refused: %v", err)
		}
		fmt.Fprintf(os.Stderr, "You are about to order this certificate REVOKED. This cannot be undone.\n\n  %s\n%s\n", summary, clm.DescribeRevocation(checked))
		confirm("Sign this revocation order?", *yes)
		writeOut(*out, clm.Sign(priv, body).JSON())

	case "sign-emergency":
		if len(grantFiles) == 0 || *reason == "" {
			die("--grant (one for each binding) and --reason are required")
		}
		if len(grantFiles) > clm.MaxEmergencyBindings {
			die("one order may name at most %d bindings; sign a second order for the rest", clm.MaxEmergencyBindings)
		}
		if *validDays == 0 {
			*validDays = 2
		}
		if *validDays < 1 || *validDays > 7 {
			die("--valid-days must be from 1 to 7")
		}
		priv := openKey(*key)
		order := clm.Emergency{OrderID: clm.NewEmergencyID(), Reason: *reason, UseBackupCA: *backupCA,
			IssuedAt: now, ExpiresAt: now.Add(time.Duration(*validDays) * 24 * time.Hour)}
		var grants []*clm.Grant
		for _, file := range grantFiles {
			gdata, err := os.ReadFile(file)
			if err != nil {
				die("%v", err)
			}
			gsigned, err := clm.ParseSigned(gdata)
			if err != nil {
				die("%s: %v", file, err)
			}
			g, err := clm.VerifyGrant(gsigned, priv.Public().(ed25519.PublicKey))
			if err != nil {
				die("%s is not a grant signed by this key: %v", file, err)
			}
			if g.Kind != clm.KindCertificate {
				die("%s is a key exchange grant. An emergency order replaces certificates", file)
			}
			if err := g.CheckTime(now); err != nil {
				die("%s: %v. Sign a new grant for binding %s first", file, err, g.BindingID)
			}
			if order.Tenant == "" {
				order.Tenant = g.Tenant
			} else if order.Tenant != g.Tenant {
				die("%s is for tenant %q, and the grants before it are for %q. One order is for one tenant", file, g.Tenant, order.Tenant)
			}
			if *backupCA && g.CA.BackupConnector == "" {
				die("%s names no backup certificate authority, so --backup-ca cannot be used for binding %s", file, g.BindingID)
			}
			grants = append(grants, g)
			order.Bindings = append(order.Bindings, clm.EmergencyBinding{BindingID: g.BindingID, GrantID: g.GrantID, GrantVersion: g.Version})
		}
		body, err := order.Body()
		if err != nil {
			die("%v", err)
		}
		checked, err := clm.ParseEmergency(body)
		if err != nil {
			die("the emergency order was refused: %v", err)
		}
		fmt.Fprintf(os.Stderr, "You are about to order the certificates of these bindings REPLACED NOW.\nA renewal in progress on any of them is cancelled.\n\n%s\n", clm.DescribeEmergency(checked, grants))
		confirm("Sign this emergency order?", *yes)
		writeOut(*out, clm.Sign(priv, body).JSON())

	case "verify":
		data, err := os.ReadFile(*in)
		if err != nil {
			die("%v", err)
		}
		signed, err := clm.ParseSigned(data)
		if err != nil {
			die("%v", err)
		}
		pub := openKey(*key).Public().(ed25519.PublicKey)
		body, err := signed.Verify(pub)
		if err != nil {
			die("NOT VALID: %v", err)
		}
		var head struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(body, &head)
		switch head.Type {
		case clm.GrantType:
			g, err := clm.ParseGrant(body)
			if err != nil {
				die("NOT VALID: %v", err)
			}
			fmt.Printf("Valid grant, signed by this key.\n\n%s", describeGrant(g))
			if err := g.CheckTime(now); err != nil {
				fmt.Printf("\nWarning: %v.\n", err)
			}
		case clm.EnrollmentType:
			e, err := clm.ParseEnrollment(body)
			if err != nil {
				die("NOT VALID: %v", err)
			}
			fmt.Printf("Valid enrollment, signed by this key: %s %s on %s, device key %s.\n", e.Tenant, e.Role, e.Host, e.DeviceKeySHA256)
		case clm.RevocationType:
			r, err := clm.ParseRevocation(body)
			if err != nil {
				die("NOT VALID: %v", err)
			}
			fmt.Printf("Valid revocation order, signed by this key.\n\n%s", clm.DescribeRevocation(r))
			if err := r.CheckTime(now); err != nil {
				fmt.Printf("\nWarning: %v.\n", err)
			}
		case clm.EmergencyType:
			e, err := clm.ParseEmergency(body)
			if err != nil {
				die("NOT VALID: %v", err)
			}
			fmt.Printf("Valid emergency order, signed by this key: %s, reason %s, valid until %s.\n", e.OrderID, e.Reason, e.ExpiresAt.Format(time.RFC3339))
			for _, b := range e.Bindings {
				fmt.Printf("  %s  grant %s v%d\n", b.BindingID, b.GrantID, b.GrantVersion)
			}
			if err := e.CheckTime(now); err != nil {
				fmt.Printf("\nWarning: %v.\n", err)
			}
		case clm.ApproverKeyType:
			a, _, err := clm.VerifyApproverKey(signed)
			if err != nil {
				die("NOT VALID: %v", err)
			}
			fmt.Printf("Valid approver key statement for %s (%s).\n", a.Tenant, a.Label)
		default:
			die("NOT VALID: unknown object type %q", head.Type)
		}

	case "verify-audit":
		data, err := os.ReadFile(*in)
		if err != nil {
			die("%v", err)
		}
		x, err := clm.VerifyAuditExport(data)
		if err != nil {
			die("NOT VALID: %v", err)
		}
		fmt.Printf("Valid: %d events for %s, every link checked.\nHead hash: %s\nCompare the head hash with a copy you keep outside QuarkShield to confirm nothing was removed from the end.\n",
			x.Count, x.Tenant, x.HeadHash)

	default:
		die("unknown command %q", os.Args[1])
	}
}
