package clm

// The helper's steps for a key exchange grant: set the TLS key exchange groups of one
// listener, check the result with real handshakes, and put the old setting back if a
// check fails.
//
// Hybrid key exchange is what protects recorded traffic against a later quantum
// computer. It is a setting of the web server, not of the certificate, so it has its
// own grant and its own jobs. The certificate in use is not touched.
//
// The helper never edits the customer's configuration. It owns one small file per
// binding, which the customer includes once in the server block of the listener:
//
//	<dir>/kex/<binding>/nginx.conf
//
// Nginx takes the key exchange groups from the default server of an address and port,
// and they then hold for every name served there. The include belongs in that block.
//
// Before a change the helper asks the web server for its whole configuration and
// refuses when the same setting is made anywhere else, or when its own file is not
// included. A job names an action; it never supplies a directive, a group or a path.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// TLS group numbers, given as numbers so that this file builds with a Go release that
// does not name them yet. A handshake that offers a group the Go release cannot do
// fails, and the job is rolled back.
const (
	groupX25519MLKEM768     tls.CurveID = 0x11ec
	groupSecP384r1MLKEM1024 tls.CurveID = 0x11ed
)

// kexProfile is what a profile means on the wire and in the web server's configuration.
type kexProfile struct {
	Hybrid     tls.CurveID
	HybridName string   // as OpenSSL 3.5 names it
	Classical  []string // offered after the hybrid group when classical clients are allowed
}

var kexProfileTable = map[string]kexProfile{
	"kex-hybrid-default": {groupX25519MLKEM768, "X25519MLKEM768", []string{"X25519", "prime256v1"}},
	"kex-cnsa2":          {groupSecP384r1MLKEM1024, "SecP384r1MLKEM1024", []string{"secp384r1"}},
}

// classicalGroups is what a client without hybrid key exchange offers.
var classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}

// KexGroupName names a negotiated group for a person.
func KexGroupName(id tls.CurveID) string {
	switch id {
	case groupX25519MLKEM768:
		return "X25519MLKEM768"
	case groupSecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case 0x11eb:
		return "SecP256r1MLKEM768"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	case 0:
		return "no key exchange group (not TLS 1.3, or a resumed session)"
	}
	return fmt.Sprintf("group 0x%04x", uint16(id))
}

// GroupList is the list of groups the grant asks for, in order, as the web server
// takes it: the hybrid group first, then the classical ones if they are allowed.
func (k GrantKex) GroupList() (string, error) {
	p, ok := kexProfileTable[k.Profile]
	if !ok {
		return "", fmt.Errorf("the key exchange profile %q is not one this build knows", k.Profile)
	}
	groups := []string{p.HybridName}
	if k.ClassicalClients == "allowed" {
		groups = append(groups, p.Classical...)
	}
	return strings.Join(groups, ":"), nil
}

// KexDir is where the helper keeps the key exchange file of one binding.
func KexDir(dir, bindingID string) string { return filepath.Join(dir, "kex", bindingID) }

// KexFile is the file the customer includes in the server block of the listener.
func KexFile(dir, bindingID string) string {
	return filepath.Join(KexDir(dir, bindingID), "nginx.conf")
}

func kexHeader(bindingID string) string {
	return "# Written by quarkshield-clm for binding " + bindingID + ".\n" +
		"# Do not edit: the helper replaces this file when the approver's grant changes.\n"
}

// kexContent is the whole file for a grant.
func kexContent(g *Grant) (string, error) {
	groups, err := g.Kex.GroupList()
	if err != nil {
		return "", err
	}
	return kexHeader(g.BindingID) + "ssl_ecdh_curve " + groups + ";\n", nil
}

// KexSetup creates the binding's file with no setting in it, so that the customer can
// include it before the first change. It returns the file and the line to add. An
// existing file is left as it is.
func KexSetup(dir, bindingID string) (file, include string, err error) {
	if !idRe.MatchString(bindingID) {
		return "", "", errors.New("the binding ID is not one this build can use as a directory name")
	}
	kdir := KexDir(dir, bindingID)
	// The web server reads this file, so it is not private. It holds no secret.
	if err := os.MkdirAll(kdir, 0o755); err != nil {
		return "", "", err
	}
	file = KexFile(dir, bindingID)
	if _, err := os.Stat(file); errors.Is(err, os.ErrNotExist) {
		if err := replaceFile(file, []byte(kexHeader(bindingID)), 0o644); err != nil {
			return "", "", err
		}
	} else if err != nil {
		return "", "", err
	}
	return file, "include " + file + ";", nil
}

// kexChange is the record of a change in progress: what the file held before, so that
// it can be put back.
type kexChange struct {
	JobID    string `json:"job_id"`
	Previous string `json:"previous"`
	At       string `json:"at"`
}

func kexChangePath(dir, bindingID string) string {
	return filepath.Join(KexDir(dir, bindingID), "change.json")
}

func readKexChange(dir, bindingID string) (*kexChange, error) {
	data, err := os.ReadFile(kexChangePath(dir, bindingID))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c kexChange
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s cannot be read: %v", kexChangePath(dir, bindingID), err)
	}
	return &c, nil
}

// ---- Asking the web server about itself ------------------------------------------------

// runOutput runs one program like runCommand and returns what it printed.
func runOutput(ctx context.Context, argv []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Dir = "/"
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	const most = 16 << 20
	if buf.Len() > most {
		return "", fmt.Errorf("%s printed more than 16 MB", filepath.Base(argv[0]))
	}
	if err == nil {
		return buf.String(), nil
	}
	if ctx.Err() != nil {
		return "", fmt.Errorf("%s did not finish in 60 seconds", filepath.Base(argv[0]))
	}
	text := strings.Join(strings.Fields(buf.String()), " ")
	// Nginx says what is wrong on its "[emerg]" line; what follows is detail.
	if i := strings.Index(text, "[emerg]"); i >= 0 {
		text = text[i:]
		if len(text) > 300 {
			text = text[:300] + "..."
		}
	} else if len(text) > 160 {
		text = "..." + text[len(text)-160:]
	}
	return "", fmt.Errorf("%s %s: %v: %s", filepath.Base(argv[0]), strings.Join(argv[1:], " "), err, text)
}

var opensslVersionRe = regexp.MustCompile(`(?m)^(running with|built with) OpenSSL ([0-9]+)\.([0-9]+)\.([0-9]+)`)

// opensslTooOld reads what "nginx -V" prints. It returns the version when the web
// server uses an OpenSSL older than 3.5, which has no ML-KEM. Another TLS library, or
// output it cannot read, is not judged here: the configuration test decides.
func opensslTooOld(versionOutput string) (version string, tooOld bool) {
	var m []string
	for _, c := range opensslVersionRe.FindAllStringSubmatch(versionOutput, -1) {
		// "running with" is the library in use when it differs from the one built against.
		if m == nil || c[1] == "running with" {
			m = c
		}
	}
	if m == nil {
		return "", false
	}
	major, _ := strconv.Atoi(m[2])
	minor, _ := strconv.Atoi(m[3])
	return m[2] + "." + m[3] + "." + m[4], major < 3 || major == 3 && minor < 5
}

var (
	dumpFileRe = regexp.MustCompile(`^# configuration file (.+):$`)
	// Either directive sets the key exchange groups of a server block.
	kexDirectiveRe = regexp.MustCompile(`(?i)(^|[;{}])\s*(ssl_ecdh_curve|ssl_conf_command\s+(groups|curves))\s`)
)

// kexInspection is what the web server's own configuration dump says.
type kexInspection struct {
	Included  bool     // the helper's file is part of the configuration
	Elsewhere []string // other places that set the key exchange groups, as "file line N"
}

// inspectNginxDump reads the output of "nginx -T", which prints every file of the
// configuration under a line naming it.
func inspectNginxDump(dump, ourFile string) kexInspection {
	var in kexInspection
	file, line := "", 0
	ours := false
	for _, raw := range strings.Split(dump, "\n") {
		if m := dumpFileRe.FindStringSubmatch(strings.TrimRight(raw, "\r")); m != nil {
			file, line = m[1], 0
			ours = sameFile(file, ourFile)
			in.Included = in.Included || ours
			continue
		}
		if file == "" {
			continue
		}
		line++
		text := raw
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = text[:i]
		}
		if !ours && kexDirectiveRe.MatchString(text+" ") && len(in.Elsewhere) < 5 {
			in.Elsewhere = append(in.Elsewhere, fmt.Sprintf("%s line %d", file, line))
		}
	}
	return in
}

func sameFile(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}

// ---- Handshakes ------------------------------------------------------------------------

// KexProbe is the result of one handshake that offered a given list of groups.
type KexProbe struct {
	Connected bool
	Group     tls.CurveID // set when Connected
	// Refused is true when the listener answered and then declined the handshake. It is
	// false when nothing answered at the address.
	Refused bool
	Err     error
}

// KexProbeFunc makes one handshake offering only the given groups.
type KexProbeFunc func(ctx context.Context, address, sni string, groups []tls.CurveID) KexProbe

// ProbeKex connects to the listener offering only the given key exchange groups and
// says which one was negotiated. Trust is not checked: only the key exchange is.
func ProbeKex(ctx context.Context, address, sni string, groups []tls.CurveID) KexProbe {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return KexProbe{Err: err}
	}
	defer raw.Close()
	conn := tls.Client(raw, &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12,
		CurvePreferences: groups, ClientSessionCache: nil})
	if err := conn.HandshakeContext(ctx); err != nil {
		return KexProbe{Refused: ctx.Err() == nil, Err: err}
	}
	return KexProbe{Connected: true, Group: conn.ConnectionState().CurveID}
}

// KexOptions are the parts of the key exchange steps a test replaces.
type KexOptions struct {
	Probe    KexProbeFunc
	Wait     time.Duration // how long to wait for the listener to show the new setting; default 10 seconds
	Interval time.Duration
	Now      func() time.Time
}

func (o KexOptions) withDefaults() KexOptions {
	if o.Probe == nil {
		o.Probe = ProbeKex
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

// checkKex makes the two handshakes of the design once: one offering only the hybrid
// group, which must be negotiated, and one offering only classical groups, which must
// connect when the grant allows classical clients and be declined when it refuses them.
func checkKex(ctx context.Context, g *Grant, opt KexOptions) error {
	p := kexProfileTable[g.Kex.Profile]
	h := opt.Probe(ctx, g.Target.VerifyAddress, g.Target.VerifySNI, []tls.CurveID{p.Hybrid})
	switch {
	case !h.Connected && !h.Refused:
		return fmt.Errorf("the listener did not answer: %v", h.Err)
	case !h.Connected:
		return fmt.Errorf("the listener declined a handshake that offered only %s: %v", p.HybridName, h.Err)
	case h.Group != p.Hybrid:
		return fmt.Errorf("the listener negotiated %s when offered only %s", KexGroupName(h.Group), p.HybridName)
	}
	c := opt.Probe(ctx, g.Target.VerifyAddress, g.Target.VerifySNI, classicalGroups)
	if g.Kex.ClassicalClients == "allowed" {
		if !c.Connected {
			return fmt.Errorf("a client that offers only classical groups can no longer connect, but the grant allows such clients: %v", c.Err)
		}
		return nil
	}
	if c.Connected {
		return fmt.Errorf("a client that offers only classical groups still connects (with %s), but the grant refuses such clients", KexGroupName(c.Group))
	}
	if !c.Refused {
		return fmt.Errorf("the listener did not answer the second handshake: %v", c.Err)
	}
	return nil
}

// waitKex waits until the listener passes both handshakes twice in a row. Old worker
// processes may answer for a moment after a reload, so one other answer is not a failure.
func waitKex(ctx context.Context, g *Grant, opt KexOptions) error {
	deadline := time.Now().Add(opt.Wait)
	passes := 0
	var last error
	for {
		if last = checkKex(ctx, g, opt); last == nil {
			if passes++; passes >= 2 {
				return nil
			}
		} else {
			passes = 0
		}
		if time.Now().After(deadline) {
			if last == nil {
				last = errors.New("the listener did not give the same answer twice")
			}
			return last
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(opt.Interval):
		}
	}
}

// ---- The steps -------------------------------------------------------------------------

func kexPrecheck(dir string, j *Job, g *Grant) (*ActionCommands, *Outcome) {
	no := func(o Outcome) (*ActionCommands, *Outcome) { return nil, &o }
	if g.Kind != KindKeyExchange || j.Kind != KindKeyExchange {
		return no(rolledBack("not_a_key_exchange_job", "this job is not a key exchange job under a key exchange grant; nothing was changed"))
	}
	if _, ok := kexProfileTable[g.Kex.Profile]; !ok {
		return no(rolledBack("kex_profile_unknown", "the key exchange profile %q is not one this build knows; nothing was changed", g.Kex.Profile))
	}
	if g.Target.Action != "nginx.reload" {
		return no(rolledBack("kex_server_not_supported", "this build sets key exchange groups on Nginx only, and the grant names %s; nothing was changed", g.Target.Action))
	}
	cmds, err := commandsFor(dir, g.Target.Action)
	if err != nil {
		return no(rolledBack("action_not_available", "%v; nothing was changed", err))
	}
	return cmds, nil
}

// restoreKex puts the previous content back and reloads. It returns what to report.
func restoreKex(ctx context.Context, dir string, g *Grant, cmds *ActionCommands, previous, code, why string) Outcome {
	file := KexFile(dir, g.BindingID)
	if err := replaceFile(file, []byte(previous), 0o644); err != nil {
		return attention(code, "%s. The previous setting could not be written back to %s: %v", why, file, err)
	}
	if stage, err := testAndReload(ctx, cmds); err != nil {
		return attention(code, "%s. The previous setting was written back to %s, but the %s of the web server then failed: %v", why, file, stage, err)
	}
	_ = os.Remove(kexChangePath(dir, g.BindingID))
	return rolledBack(code, "%s. The previous setting is back in place and the web server was reloaded", why)
}

// ApplyKex is the DEPLOY step of a key exchange job: it checks that the change can be
// made safely, writes the groups of the grant to the binding's file, runs the web
// server's own configuration test and reloads it. If the test or the reload fails, the
// previous content is put back.
func ApplyKex(ctx context.Context, dir string, j *Job, g *Grant, opt KexOptions) Outcome {
	opt = opt.withDefaults()
	cmds, stop := kexPrecheck(dir, j, g)
	if stop != nil {
		return *stop
	}
	p := kexProfileTable[g.Kex.Profile]
	file := KexFile(dir, g.BindingID)
	current, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return rolledBack("kex_file_missing", "%s does not exist. Run \"quarkshield-clm kex-setup\" for this binding and include the file in the server block; nothing was changed", file)
	}
	if err != nil {
		return rolledBack("kex_file_unreadable", "%v; nothing was changed", err)
	}
	want, err := kexContent(g)
	if err != nil {
		return rolledBack("kex_profile_unknown", "%v; nothing was changed", err)
	}

	// An earlier try of this job may have written the file already. The content from
	// before that try is the one to go back to.
	previous := string(current)
	change, err := readKexChange(dir, g.BindingID)
	if err != nil {
		return rolledBack("kex_record_unreadable", "%v; nothing was changed", err)
	}
	if change != nil && change.JobID == j.JobID {
		previous = change.Previous
	}

	// 1. The web server must be able to do ML-KEM at all.
	if len(cmds.Version) > 0 {
		out, err := runOutput(ctx, cmds.Version)
		if err != nil {
			return rolledBack("version_check_failed", "%v; nothing was changed", err)
		}
		if v, old := opensslTooOld(out); old {
			return rolledBack("openssl_too_old", "the web server uses OpenSSL %s, and hybrid key exchange needs 3.5 or later. Upgrade the web server's OpenSSL first; CLM does not upgrade system libraries. Nothing was changed", v)
		}
	}
	// 2. The setting must be made in this file and nowhere else.
	if len(cmds.Dump) == 0 {
		return rolledBack("kex_cannot_inspect", "helper.json names its own commands for %s but no \"dump\" command that prints the whole configuration (for Nginx: the nginx program with -T); nothing was changed", g.Target.Action)
	}
	dump, err := runOutput(ctx, cmds.Dump)
	if err != nil {
		return rolledBack("config_test_failed", "the web server's configuration does not pass its own test before any change: %v. Nothing was changed", err)
	}
	in := inspectNginxDump(dump, file)
	if !in.Included {
		return rolledBack("kex_file_not_included", "the web server's configuration does not include %s. Add the line \"include %s;\" inside the server block of %s, then start the change again. Nothing was changed", file, file, g.Target.VerifySNI)
	}
	if len(in.Elsewhere) > 0 {
		return rolledBack("kex_set_elsewhere", "the key exchange groups are also set in %s. Remove that setting, so that only %s sets them, then start the change again. Nothing was changed", strings.Join(in.Elsewhere, ", "), file)
	}

	// 3. Write, test, reload. From here on a failure puts the previous content back.
	if string(current) != want {
		record, _ := json.Marshal(kexChange{JobID: j.JobID, Previous: previous, At: opt.Now().UTC().Format(time.RFC3339)})
		if err := replaceFile(kexChangePath(dir, g.BindingID), append(record, '\n'), 0o600); err != nil {
			return rolledBack("kex_record_unwritable", "%v; nothing was changed", err)
		}
		if err := replaceFile(file, []byte(want), 0o644); err != nil {
			_ = os.Remove(kexChangePath(dir, g.BindingID))
			return rolledBack("kex_file_unwritable", "%v; nothing was changed", err)
		}
	}
	if stage, err := testAndReload(ctx, cmds); err != nil {
		code := map[string]string{"test": "config_test_failed", "reload": "reload_failed"}[stage]
		why := fmt.Sprintf("the %s of the web server failed with the new key exchange groups: %v", stage, err)
		if stage == "test" {
			// Nothing was reloaded, so writing the old content back is the whole roll back.
			if err := replaceFile(file, []byte(previous), 0o644); err != nil {
				return attention(code, "%s. The previous setting could not be written back to %s: %v", why, file, err)
			}
			_ = os.Remove(kexChangePath(dir, g.BindingID))
			return rolledBack(code, "%s. The previous setting is back in place; the web server was not reloaded", why)
		}
		return restoreKex(ctx, dir, g, cmds, previous, code, why)
	}
	return Outcome{Result: "done", Group: p.HybridName}
}

// VerifyKex is the VERIFY step: two handshakes against the listener. If the listener
// does not negotiate the hybrid group, or treats classical clients differently from
// what the grant says, the previous setting is put back.
func VerifyKex(ctx context.Context, dir string, j *Job, g *Grant, opt KexOptions) Outcome {
	opt = opt.withDefaults()
	cmds, stop := kexPrecheck(dir, j, g)
	if stop != nil {
		return attention(stop.Code, "%s", stop.Message)
	}
	p := kexProfileTable[g.Kex.Profile]
	err := waitKex(ctx, g, opt)
	if err == nil {
		return Outcome{Result: "done", Group: p.HybridName}
	}
	change, rerr := readKexChange(dir, g.BindingID)
	if rerr != nil {
		return attention("kex_not_as_granted", "%v, and the record of the previous setting cannot be read: %v", err, rerr)
	}
	if change == nil || change.JobID != j.JobID {
		// This job changed nothing (the file already held the granted groups), so there
		// is nothing of its own to put back.
		return attention("kex_not_as_granted", "%v. This job did not change the file, so there is no earlier setting to go back to. Check that %s is included in the default server block of the address and port that answers for %s", err, KexFile(dir, g.BindingID), g.Target.VerifySNI)
	}
	// Seen on Nginx 1.31: the groups are taken from the default server of an address and
	// port only. An include in another server block passes the configuration test and
	// changes nothing.
	why := err.Error() + ". Nginx takes the key exchange groups only from the default server of an address and port: check that the include line is in that server block"
	return restoreKex(ctx, dir, g, cmds, change.Previous, "kex_not_as_granted", why)
}

// CleanupKex forgets the previous setting once the change is verified.
func CleanupKex(dir string, j *Job, g *Grant) Outcome {
	change, err := readKexChange(dir, g.BindingID)
	if err != nil {
		return attention("kex_record_unreadable", "%v", err)
	}
	if change != nil && change.JobID == j.JobID {
		if err := os.Remove(kexChangePath(dir, g.BindingID)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return attention("kex_record_unremovable", "%v", err)
		}
	}
	return Outcome{Result: "done", Group: kexProfileTable[g.Kex.Profile].HybridName}
}

// KexStatus makes the two handshakes once and describes what the listener does now.
// It changes nothing.
func KexStatus(ctx context.Context, g *Grant, opt KexOptions) (hybrid, classical string, err error) {
	opt = opt.withDefaults()
	p, ok := kexProfileTable[g.Kex.Profile]
	if !ok {
		return "", "", fmt.Errorf("the key exchange profile %q is not one this build knows", g.Kex.Profile)
	}
	describe := func(pr KexProbe) string {
		switch {
		case pr.Connected:
			return "connects with " + KexGroupName(pr.Group)
		case pr.Refused:
			return "is declined by the listener"
		}
		return "gets no answer: " + pr.Err.Error()
	}
	h := opt.Probe(ctx, g.Target.VerifyAddress, g.Target.VerifySNI, []tls.CurveID{p.Hybrid})
	c := opt.Probe(ctx, g.Target.VerifyAddress, g.Target.VerifySNI, classicalGroups)
	return describe(h), describe(c), checkKex(ctx, g, opt)
}
