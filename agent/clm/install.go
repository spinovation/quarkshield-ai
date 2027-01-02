package clm

// The helper's steps on the web server: install the certificate, verify it, clean up.
//
// Files live under the helper's directory, one directory per binding:
//
//	certs/<binding>/versions/0007/fullchain.pem  privkey.pem
//	certs/<binding>/versions/0008/fullchain.pem  privkey.pem
//	certs/<binding>/current -> versions/0008
//
// The web server's configuration points at current/. A new version is written and
// synced first, then the current link is replaced in one rename, so the certificate
// and its key always change together.
//
// A job names an action; it never supplies a command. The commands for an action are
// built in, or set by the customer in helper.json on this host.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

// KeepPrevious is how long the version before the current one is kept for a roll back.
const KeepPrevious = 7 * 24 * time.Hour

var versionRe = regexp.MustCompile(`^[0-9]{4,9}$`)

// Outcome is what a host step reports. Code and Message are set when it is not "done".
type Outcome struct {
	Result      string // done | rolled_back | needs_attention | retry
	Code        string
	Message     string
	Fingerprint string
	// Group is the key exchange group a key exchange job put in place or saw negotiated.
	Group string
}

func (o Outcome) Error() string { return o.Message }

func attention(code, format string, a ...any) Outcome {
	return Outcome{Result: "needs_attention", Code: code, Message: fmt.Sprintf(format, a...)}
}

func rolledBack(code, format string, a ...any) Outcome {
	return Outcome{Result: "rolled_back", Code: code, Message: fmt.Sprintf(format, a...)}
}

// ---- Commands for an action ------------------------------------------------------------

// ActionCommands are the commands of a reload action. Each is a program and its
// arguments. No shell is involved. Test and Reload are needed for every job. Version
// and Dump are used by key exchange jobs only: Version prints which TLS library the web
// server uses, and Dump prints the whole configuration, as "nginx -V" and "nginx -T" do.
type ActionCommands struct {
	Test    []string `json:"test"`
	Reload  []string `json:"reload"`
	Version []string `json:"version,omitempty"`
	Dump    []string `json:"dump,omitempty"`
}

// HelperConfig is helper.json: the customer's own commands for the built-in actions.
type HelperConfig struct {
	Actions map[string]*ActionCommands `json:"actions"`
}

// LoadHelperConfig reads helper.json. A missing file means the built-in commands.
func LoadHelperConfig(path string) (*HelperConfig, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return &HelperConfig{}, nil
	}
	if err != nil {
		return nil, err
	}
	// Whoever can write this file chooses what runs as the helper's account.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s can be changed by other users; set its mode to 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg HelperConfig
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	for name, c := range cfg.Actions {
		if name != "nginx.reload" && name != "apache.reload" {
			return nil, fmt.Errorf("%s: %q is not an action this build knows", path, name)
		}
		if c == nil {
			return nil, fmt.Errorf("%s: action %q is empty", path, name)
		}
		for what, argv := range map[string][]string{"test": c.Test, "reload": c.Reload, "version": c.Version, "dump": c.Dump} {
			if len(argv) == 0 && (what == "version" || what == "dump") {
				continue
			}
			if len(argv) == 0 || len(argv) > 16 || !filepath.IsAbs(argv[0]) {
				return nil, fmt.Errorf("%s: %s.%s must be a program given by its full path, with at most 15 arguments", path, name, what)
			}
			for _, a := range argv {
				if a == "" || len(a) > 512 || strings.ContainsRune(a, 0) {
					return nil, fmt.Errorf("%s: %s.%s has an argument that cannot be used", path, name, what)
				}
			}
		}
	}
	return &cfg, nil
}

// Only fixed system directories are searched. The helper never trusts PATH.
var systemDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"}

func findProgram(names ...string) string {
	for _, n := range names {
		for _, d := range systemDirs {
			p := filepath.Join(d, n)
			if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Mode().Perm()&0o111 != 0 {
				return p
			}
		}
	}
	return ""
}

// commandsFor returns the commands of an action: the customer's from helper.json, or
// the built-in ones. The action "none" has no commands.
func commandsFor(dir, action string) (*ActionCommands, error) {
	if action == "none" {
		return nil, nil
	}
	cfg, err := LoadHelperConfig(filepath.Join(dir, "helper.json"))
	if err != nil {
		return nil, err
	}
	if c, ok := cfg.Actions[action]; ok {
		return c, nil
	}
	if runtime.GOOS == "windows" {
		return nil, fmt.Errorf("the action %s is not available on Windows in this build", action)
	}
	systemctl := ""
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		systemctl = findProgram("systemctl")
	}
	switch action {
	case "nginx.reload":
		nginx := findProgram("nginx")
		if nginx == "" {
			return nil, errors.New("nginx was not found in the system directories; name its commands in helper.json")
		}
		if systemctl != "" {
			return &ActionCommands{Test: []string{nginx, "-t"}, Reload: []string{systemctl, "reload", "nginx"}, Version: []string{nginx, "-V"}, Dump: []string{nginx, "-T"}}, nil
		}
		return &ActionCommands{Test: []string{nginx, "-t"}, Reload: []string{nginx, "-s", "reload"}, Version: []string{nginx, "-V"}, Dump: []string{nginx, "-T"}}, nil
	case "apache.reload":
		ctl, service := findProgram("apache2ctl"), "apache2"
		if ctl == "" {
			ctl, service = findProgram("apachectl"), "httpd"
		}
		if ctl == "" {
			return nil, errors.New("apachectl was not found in the system directories; name its commands in helper.json")
		}
		if systemctl != "" {
			return &ActionCommands{Test: []string{ctl, "configtest"}, Reload: []string{systemctl, "reload", service}}, nil
		}
		return &ActionCommands{Test: []string{ctl, "configtest"}, Reload: []string{ctl, "graceful"}}, nil
	}
	return nil, fmt.Errorf("the action %s is not one this build knows", action)
}

// runCommand runs one program with a time limit and a plain environment, and returns
// the end of its output for the job record when it fails.
func runCommand(ctx context.Context, argv []string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Dir = "/"
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	text := strings.Join(strings.Fields(string(out)), " ")
	if len(text) > 160 {
		text = "..." + text[len(text)-160:]
	}
	if ctx.Err() != nil {
		return fmt.Errorf("%s did not finish in 60 seconds", filepath.Base(argv[0]))
	}
	return fmt.Errorf("%s %s: %v: %s", filepath.Base(argv[0]), strings.Join(argv[1:], " "), err, text)
}

// ---- Versions on disk ------------------------------------------------------------------

// BindingDir is where the certificates of one binding live on the helper.
func BindingDir(dir, bindingID string) string { return filepath.Join(dir, "certs", bindingID) }

// switchRecord remembers the last switch of a binding, so a later step can undo it.
type switchRecord struct {
	JobID      string    `json:"job_id"`
	From       string    `json:"from"` // the version before, or "" when there was none
	To         string    `json:"to"`
	SwitchedAt time.Time `json:"switched_at"`
}

func syncDir(path string) {
	if d, err := os.Open(path); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// writeSynced writes a new file and makes sure it is on disk before returning.
func writeSynced(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

// replaceFile writes a file under a temporary name and renames it into place.
func replaceFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".new"
	_ = os.Remove(tmp)
	if err := writeSynced(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

func listVersions(bdir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(bdir, "versions"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && versionRe.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) < len(out[j])
		}
		return out[i] < out[j]
	})
	return out, nil
}

// currentVersion reads the current link. It returns "" when there is none.
func currentVersion(bdir string) (string, error) {
	target, err := os.Readlink(filepath.Join(bdir, "current"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("%s is not a link this tool made: %v", filepath.Join(bdir, "current"), err)
	}
	v := filepath.Base(target)
	if filepath.ToSlash(target) != "versions/"+v || !versionRe.MatchString(v) {
		return "", fmt.Errorf("%s points at %q, which this tool did not set", filepath.Join(bdir, "current"), target)
	}
	return v, nil
}

// pointCurrent makes the current link point at a version, in one rename. An empty
// version removes the link.
func pointCurrent(bdir, version string) error {
	link := filepath.Join(bdir, "current")
	if version == "" {
		err := os.Remove(link)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		syncDir(bdir)
		return err
	}
	tmp := filepath.Join(bdir, "current.new")
	_ = os.Remove(tmp)
	if err := os.Symlink(filepath.Join("versions", version), tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, link); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syncDir(bdir)
	return nil
}

func readSwitch(bdir string) (*switchRecord, error) {
	data, err := os.ReadFile(filepath.Join(bdir, "switch.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s switchRecord
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("switch.json is damaged: %v", err)
	}
	if !versionRe.MatchString(s.To) || (s.From != "" && !versionRe.MatchString(s.From)) {
		return nil, errors.New("switch.json is damaged")
	}
	return &s, nil
}

// versionLeaf reads the certificate of a version.
func versionLeaf(bdir, version string) (*x509.Certificate, error) {
	data, err := os.ReadFile(filepath.Join(bdir, "versions", version, "fullchain.pem"))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("version %s holds no certificate", version)
	}
	return x509.ParseCertificate(block.Bytes)
}

func fingerprintOf(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// versionOfJob finds the version a job already wrote, if any.
func versionOfJob(bdir, jobID string) string {
	versions, _ := listVersions(bdir)
	for _, v := range versions {
		if data, err := os.ReadFile(filepath.Join(bdir, "versions", v, "job")); err == nil && strings.TrimSpace(string(data)) == jobID {
			return v
		}
	}
	return ""
}

// writeVersion writes a certificate chain and its key as the next version.
func writeVersion(bdir, jobID, chainPEM string, keyPEM []byte) (string, error) {
	if err := os.MkdirAll(filepath.Join(bdir, "versions"), 0o700); err != nil {
		return "", err
	}
	versions, err := listVersions(bdir)
	if err != nil {
		return "", err
	}
	next := 1
	if len(versions) > 0 {
		_, _ = fmt.Sscanf(versions[len(versions)-1], "%d", &next)
		next++
	}
	version := fmt.Sprintf("%04d", next)
	// Written under another name first: a version directory is complete or absent.
	tmp := filepath.Join(bdir, "versions", ".new-"+version)
	if err := os.RemoveAll(tmp); err != nil {
		return "", err
	}
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return "", err
	}
	fail := func(err error) (string, error) { _ = os.RemoveAll(tmp); return "", err }
	if err := writeSynced(filepath.Join(tmp, "privkey.pem"), keyPEM, 0o600); err != nil {
		return fail(err)
	}
	if err := writeSynced(filepath.Join(tmp, "fullchain.pem"), []byte(chainPEM), 0o644); err != nil {
		return fail(err)
	}
	if err := writeSynced(filepath.Join(tmp, "job"), []byte(jobID+"\n"), 0o600); err != nil {
		return fail(err)
	}
	syncDir(tmp)
	if err := os.Rename(tmp, filepath.Join(bdir, "versions", version)); err != nil {
		return fail(err)
	}
	syncDir(filepath.Join(bdir, "versions"))
	return version, nil
}

// Adopt takes the certificate and key a service uses today in as the first version,
// so the service can be pointed at current/ before the first renewal, and so the first
// renewal has something to roll back to.
func Adopt(dir, bindingID string, chainPEM, keyPEM []byte, now time.Time) (string, error) {
	bdir := BindingDir(dir, bindingID)
	if versions, err := listVersions(bdir); err != nil {
		return "", err
	} else if len(versions) > 0 {
		return "", fmt.Errorf("%s already holds certificates", bdir)
	}
	key, err := ParseKeyPEM(keyPEM)
	if err != nil {
		return "", fmt.Errorf("the key file cannot be used: %v", err)
	}
	var chain strings.Builder
	var leaf *x509.Certificate
	for rest := chainPEM; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return "", errors.New("the certificate file holds something other than certificates")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", fmt.Errorf("the certificate file cannot be read: %v", err)
		}
		if leaf == nil {
			leaf = c
		}
		chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}))
	}
	if leaf == nil {
		return "", errors.New("the certificate file holds no certificate")
	}
	if !publicKeysEqual(leaf.PublicKey, key.Public()) {
		return "", errors.New("the key does not belong to the first certificate in the file")
	}
	if now.After(leaf.NotAfter) {
		return "", fmt.Errorf("the certificate expired on %s", leaf.NotAfter.UTC().Format("2006-01-02"))
	}
	stored, err := MarshalKeyPEM(key)
	if err != nil {
		return "", err
	}
	version, err := writeVersion(bdir, "adopted", chain.String(), stored)
	if err != nil {
		return "", err
	}
	if err := pointCurrent(bdir, version); err != nil {
		return "", err
	}
	return filepath.Join(bdir, "current"), nil
}

// ---- Looking at the live service -------------------------------------------------------

// ProbeFunc returns the SHA-256 fingerprint of the certificate a listener presents.
type ProbeFunc func(ctx context.Context, address, sni string) (string, error)

// ProbeListener connects to the listener and returns the fingerprint of its certificate.
// Trust is not checked here: the caller compares the fingerprint with a certificate it
// has already checked against the grant.
func ProbeListener(ctx context.Context, address, sni string) (string, error) {
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second},
		Config: &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", errors.New("the listener presented no certificate")
	}
	return fingerprintOf(certs[0]), nil
}

// InstallOptions are the parts of the host steps a test replaces.
type InstallOptions struct {
	Probe    ProbeFunc
	Wait     time.Duration // how long to wait for the listener to present a certificate; default 10 seconds
	Interval time.Duration
	Now      func() time.Time
	// OldKeyCompromised is set for an emergency job whose order gives the reason
	// key_compromise. The certificate being replaced is then never put back.
	OldKeyCompromised bool
}

func (o InstallOptions) withDefaults() InstallOptions {
	if o.Probe == nil {
		o.Probe = ProbeListener
	}
	if o.Wait == 0 {
		o.Wait = 10 * time.Second
	}
	if o.Interval == 0 {
		o.Interval = 500 * time.Millisecond
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return o
}

// waitServed waits until the listener presents the wanted certificate twice in a row.
// Old worker processes may answer for a moment after a reload, so one other answer is
// not a failure.
func waitServed(ctx context.Context, g *Grant, want string, opt InstallOptions) error {
	deadline := time.Now().Add(opt.Wait)
	matches, last := 0, "no answer"
	for {
		got, err := opt.Probe(ctx, g.Target.VerifyAddress, g.Target.VerifySNI)
		switch {
		case err != nil:
			matches, last = 0, "the listener did not answer: "+err.Error()
		case got == want:
			if matches++; matches >= 2 {
				return nil
			}
		default:
			matches, last = 0, "the listener presents another certificate, fingerprint "+got
		}
		if time.Now().After(deadline) {
			return errors.New(last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(opt.Interval):
		}
	}
}

// testAndReload runs the service's own configuration test, then reloads it.
func testAndReload(ctx context.Context, cmds *ActionCommands) (stage string, err error) {
	if cmds == nil {
		return "", nil
	}
	if err := runCommand(ctx, cmds.Test); err != nil {
		return "test", err
	}
	if err := runCommand(ctx, cmds.Reload); err != nil {
		return "reload", err
	}
	return "", nil
}

// ---- The steps -------------------------------------------------------------------------

// Deploy installs the issued certificate: it checks the chain against the grant and the
// key this host holds, writes both as a new version, switches the current link, runs
// the service's configuration test and reloads the service.
//
// If the configuration test or the reload fails, the link is put back.
func Deploy(ctx context.Context, dir string, j *Job, g *Grant, chainPEM string, opt InstallOptions) Outcome {
	opt = opt.withDefaults()
	bdir := BindingDir(dir, j.BindingID)
	keyPEM, err := os.ReadFile(filepath.Join(PendingDir(dir, j), "key.pem"))
	if err != nil {
		return rolledBack("key_missing", "this host does not hold the key of this job, so nothing was changed: %v", err)
	}
	key, err := ParseKeyPEM(keyPEM)
	if err != nil {
		return rolledBack("key_missing", "the key kept for this job cannot be read, so nothing was changed: %v", err)
	}
	issued, err := CheckIssued(chainPEM, g, key.Public(), opt.Now())
	if err != nil {
		// The key of a certificate that will never be used is not kept.
		_ = os.RemoveAll(PendingDir(dir, j))
		return rolledBack("certificate_not_as_granted", "the certificate was not installed: %v", err)
	}
	// A fault in this host's own settings can be put right, so the issued certificate is kept and the step is tried again.
	cmds, err := commandsFor(dir, g.Target.Action)
	if err != nil {
		return Outcome{Result: "retry", Code: "action_not_available", Message: "the certificate was not installed: " + err.Error()}
	}
	current, err := currentVersion(bdir)
	if err != nil {
		return attention("files_not_as_expected", "the certificate was not installed: %v", err)
	}

	// A second run of this step (the report was lost) finds its own version and goes on.
	version := versionOfJob(bdir, j.JobID)
	if version == "" {
		if version, err = writeVersion(bdir, j.JobID, issued.ChainPEM, keyPEM); err != nil {
			return Outcome{Result: "retry", Code: "certificate_storage", Message: "the new certificate could not be written, and nothing was changed: " + err.Error()}
		}
	} else if leaf, err := versionLeaf(bdir, version); err != nil || fingerprintOf(leaf) != issued.FingerprintSHA256 {
		return attention("files_not_as_expected", "version %s on this host was written for this job but holds another certificate", version)
	}
	from := current
	if current == version {
		// Already switched by an earlier run. The record says what was there before.
		rec, err := readSwitch(bdir)
		if err != nil || rec == nil || rec.JobID != j.JobID || rec.To != version {
			return attention("files_not_as_expected", "the new certificate is in place, but the record of what it replaced is missing")
		}
		from = rec.From
	}
	if opt.OldKeyCompromised && from != "" {
		// Written down before anything is switched, so that no later step and no later
		// job puts this certificate back.
		old, err := versionLeaf(bdir, from)
		if err == nil {
			err = saveMarked(dir, "compromised", j.BindingID, []string{fingerprintOf(old)})
		}
		if err != nil {
			return Outcome{Result: "retry", Code: "certificate_storage", Message: "the certificate in use could not be recorded as compromised, and nothing was changed: " + err.Error()}
		}
	}
	if current != version {
		rec, _ := json.Marshal(switchRecord{JobID: j.JobID, From: current, To: version, SwitchedAt: opt.Now().UTC()})
		if err := replaceFile(filepath.Join(bdir, "switch.json"), rec, 0o600); err != nil {
			return Outcome{Result: "retry", Code: "certificate_storage", Message: "the switch could not be recorded, and nothing was changed: " + err.Error()}
		}
		if err := pointCurrent(bdir, version); err != nil {
			return Outcome{Result: "retry", Code: "certificate_storage", Message: "the current link could not be changed: " + err.Error()}
		}
	}

	stage, err := testAndReload(ctx, cmds)
	if err == nil {
		return Outcome{Result: "done", Fingerprint: issued.FingerprintSHA256}
	}
	if from != "" {
		if old, lerr := versionLeaf(bdir, from); lerr == nil && isCompromised(dir, j.BindingID, fingerprintOf(old)) {
			// The key of the old certificate may be known to someone else. It is not put
			// back: the new files stay in place for a person to put in service.
			if stage == "test" {
				return attention("old_key_compromised", "the service's configuration test failed with the new certificate (%v). The service was not reloaded and still runs with the old certificate. The old one was not put back in the files, because its key may be known to someone else", err)
			}
			return attention("old_key_compromised", "the service did not reload with the new certificate (%v). The new certificate's files are in place. The old one was not put back, because its key may be known to someone else", err)
		}
	}
	// Put the link back. After a failed test nothing was reloaded, so the service still
	// runs with what it had. After a failed reload the service is asked to reload again.
	if perr := pointCurrent(bdir, from); perr != nil {
		return attention(stage+"_failed", "%v. The old certificate could not be put back: %v", err, perr)
	}
	removeVersion(dir, bdir, j, version)
	if stage == "test" {
		if note := revokedNote(dir, j.BindingID, bdir, from); note != "" {
			return attention("old_certificate_revoked", "the service's configuration test failed with the new certificate (%v), and the old one was kept. %s", err, note)
		}
		return rolledBack("config_test_failed", "the service's configuration test failed with the new certificate, and the old one was kept: %v", err)
	}
	if _, rerr := testAndReload(ctx, cmds); rerr != nil {
		return attention("reload_failed", "the reload failed (%v), and it failed again with the old certificate back in place: %v", err, rerr)
	}
	if out := confirmOld(ctx, bdir, from, g, opt); out != nil {
		return *out
	}
	if note := revokedNote(dir, j.BindingID, bdir, from); note != "" {
		return attention("old_certificate_revoked", "the service did not reload with the new certificate (%v), and the old one is back in place. %s", err, note)
	}
	return rolledBack("reload_failed", "the service did not reload with the new certificate, and the old one is back in place: %v", err)
}

// revokedNote says so when the version a roll back left in service holds a certificate
// the approver ordered revoked. A job that ends that way needs a person.
func revokedNote(dir, bindingID, bdir, version string) string {
	if version == "" {
		return ""
	}
	leaf, err := versionLeaf(bdir, version)
	if err != nil || !isRevoked(dir, bindingID, fingerprintOf(leaf)) {
		return ""
	}
	return "The approver ordered that old certificate revoked, so the service needs a new certificate now."
}

// removeVersion removes a version that will not be used, and the key kept for its job.
func removeVersion(dir, bdir string, j *Job, version string) {
	_ = os.RemoveAll(filepath.Join(bdir, "versions", version))
	_ = os.RemoveAll(PendingDir(dir, j))
	_ = os.Remove(filepath.Join(dir, "pending", j.BindingID)) // only when empty
	_ = os.Remove(filepath.Join(bdir, "switch.json"))
	syncDir(filepath.Join(bdir, "versions"))
}

// confirmOld checks that the service presents the old certificate again after a roll
// back. A reload that worked is not proof. It returns nil when the old one is served,
// or when there is nothing to compare with.
func confirmOld(ctx context.Context, bdir, from string, g *Grant, opt InstallOptions) *Outcome {
	if from == "" || g.Target.Action == "none" {
		return nil
	}
	leaf, err := versionLeaf(bdir, from)
	if err != nil {
		out := attention("rollback_not_confirmed", "the old certificate was put back, but it cannot be read to confirm it is served: %v", err)
		return &out
	}
	if err := waitServed(ctx, g, fingerprintOf(leaf), opt); err != nil {
		out := attention("rollback_not_confirmed", "the old certificate was put back, but the service does not present it: %v", err)
		return &out
	}
	return nil
}

// Verify checks that the service presents the certificate this job installed. If it
// does not, the previous certificate is put back, provided it has not expired, the
// approver has not ordered it revoked, and no emergency order said its key is compromised.
func Verify(ctx context.Context, dir string, j *Job, g *Grant, opt InstallOptions) Outcome {
	opt = opt.withDefaults()
	bdir := BindingDir(dir, j.BindingID)
	rec, err := readSwitch(bdir)
	if err != nil || rec == nil || rec.JobID != j.JobID {
		return attention("files_not_as_expected", "this host has no record of installing a certificate for this job")
	}
	current, err := currentVersion(bdir)
	if err != nil || current != rec.To {
		return attention("files_not_as_expected", "the current link no longer points at the version this job installed")
	}
	leaf, err := versionLeaf(bdir, rec.To)
	if err != nil {
		return attention("files_not_as_expected", "the installed certificate cannot be read: %v", err)
	}
	want := fingerprintOf(leaf)
	if g.Target.Action == "none" {
		// The customer reloads the service. Only the files can be confirmed.
		return Outcome{Result: "done", Fingerprint: want}
	}
	served := waitServed(ctx, g, want, opt)
	if served == nil {
		return Outcome{Result: "done", Fingerprint: want}
	}

	// Roll back.
	if rec.From == "" {
		return attention("verify_failed", "the service does not present the new certificate (%v), and there is no earlier one on this host to go back to", served)
	}
	old, err := versionLeaf(bdir, rec.From)
	if err != nil {
		return attention("verify_failed", "the service does not present the new certificate (%v), and the earlier one cannot be read: %v", served, err)
	}
	if !opt.Now().Before(old.NotAfter) {
		return attention("verify_failed", "the service does not present the new certificate (%v). The earlier one expired on %s, so it was not put back", served, old.NotAfter.UTC().Format("2006-01-02"))
	}
	if isRevoked(dir, j.BindingID, fingerprintOf(old)) {
		return attention("old_certificate_revoked", "the service does not present the new certificate (%v). The approver ordered the earlier one revoked, so it was not put back", served)
	}
	if isCompromised(dir, j.BindingID, fingerprintOf(old)) {
		return attention("old_key_compromised", "the service does not present the new certificate (%v). The key of the earlier one may be known to someone else, so it was not put back", served)
	}
	cmds, err := commandsFor(dir, g.Target.Action)
	if err != nil {
		return attention("verify_failed", "the service does not present the new certificate (%v), and it cannot be reloaded: %v", served, err)
	}
	if err := pointCurrent(bdir, rec.From); err != nil {
		return attention("verify_failed", "the service does not present the new certificate (%v), and the earlier one could not be put back: %v", served, err)
	}
	if _, err := testAndReload(ctx, cmds); err != nil {
		return attention("rollback_failed", "the earlier certificate was put back, but the service did not reload: %v", err)
	}
	if out := confirmOld(ctx, bdir, rec.From, g, opt); out != nil {
		return *out
	}
	removeVersion(dir, bdir, j, rec.To)
	return rolledBack("verify_failed", "the service did not present the new certificate, and the earlier one is back in place and served: %v", served)
}

// Cleanup removes what the job no longer needs: the copy of the key kept while the
// order ran, and versions older than the one before the current.
func Cleanup(dir string, j *Job, opt InstallOptions) Outcome {
	opt = opt.withDefaults()
	bdir := BindingDir(dir, j.BindingID)
	rec, err := readSwitch(bdir)
	if err != nil || rec == nil || rec.JobID != j.JobID {
		return attention("files_not_as_expected", "this host has no record of installing a certificate for this job")
	}
	leaf, err := versionLeaf(bdir, rec.To)
	if err != nil {
		return attention("files_not_as_expected", "the installed certificate cannot be read: %v", err)
	}
	if err := os.RemoveAll(PendingDir(dir, j)); err != nil {
		return attention("cleanup_failed", "the copy of the key kept during the order could not be removed: %v", err)
	}
	_ = os.Remove(filepath.Join(dir, "pending", j.BindingID)) // only when empty
	if err := PruneVersions(dir, j.BindingID, opt.Now()); err != nil {
		return attention("cleanup_failed", "old versions could not be removed: %v", err)
	}
	return Outcome{Result: "done", Fingerprint: fingerprintOf(leaf)}
}

// PruneVersions removes every version except the current one and the one it replaced,
// and removes that one too once it has been out of use for KeepPrevious.
func PruneVersions(dir, bindingID string, now time.Time) error {
	bdir := BindingDir(dir, bindingID)
	current, err := currentVersion(bdir)
	if err != nil || current == "" {
		return err
	}
	keep := map[string]bool{current: true}
	if rec, _ := readSwitch(bdir); rec != nil && rec.To == current && rec.From != "" && now.Sub(rec.SwitchedAt) < KeepPrevious {
		// A version whose key may be known to someone else is never used again, so its
		// key is not kept either.
		if old, err := versionLeaf(bdir, rec.From); err != nil || !isCompromised(dir, bindingID, fingerprintOf(old)) {
			keep[rec.From] = true
		}
	}
	versions, err := listVersions(bdir)
	if err != nil {
		return err
	}
	var first error
	for _, v := range versions {
		if !keep[v] {
			if err := os.RemoveAll(filepath.Join(bdir, "versions", v)); err != nil && first == nil {
				first = err
			}
		}
	}
	syncDir(filepath.Join(bdir, "versions"))
	return first
}
