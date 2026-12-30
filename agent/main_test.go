package main

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// TestMain lets the tests run this binary as the agent. The probe child is this same
// binary, so it answers the child flag the way main does; and the test binary re-runs
// itself as the real command line when QS_TEST_CLI is set.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == probeChildFlag {
		os.Exit(probeChildMain(os.Stdin, os.Stdout))
	}
	if os.Getenv("QS_TEST_CLI") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runCLI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	cmd := exec.Command(exe, args...)
	cmd.Dir = home
	cmd.Env = append(os.Environ(), "QS_TEST_CLI=1", "HOME="+home, "USERPROFILE="+home, "LOCALAPPDATA="+home, "QS_TOKEN=")
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err = cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return o.String(), e.String(), cmd.ProcessState.ExitCode()
}

func TestCLI_missingPathIsAnError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope")
	for _, flagName := range []string{"--path", "-p"} {
		stdout, stderr, code := runCLI(t, flagName, missing, "--sbom=false")
		if code == 0 || !strings.Contains(stderr, missing) || strings.Contains(stdout+stderr, "Scan Complete") {
			t.Errorf("%s: code %d, stdout %q, stderr %q", flagName, code, stdout, stderr)
		}
	}
}

func TestCheckScanPath(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.pem")
	write(t, file, "x")
	empty := filepath.Join(dir, "empty")
	if err := os.Mkdir(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, ok := range []string{dir, file, empty} {
		if err := checkScanPath(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if err := checkScanPath(filepath.Join(dir, "nope")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return // permission bits do not apply
	}
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0); err != nil {
		t.Fatal(err)
	}
	if err := checkScanPath(locked); !errors.Is(err, os.ErrPermission) {
		t.Errorf("unreadable: %v", err)
	}
}

func TestCLI_version(t *testing.T) {
	// --agent-version is read by the updater, so it is the bare version. --version is
	// for people: the product name, the version and the FIPS 140-3 mode.
	if stdout, _, code := runCLI(t, "--agent-version"); code != 0 || stdout != AgentReleaseVersion+"\n" {
		t.Errorf("--agent-version: code %d, stdout %q", code, stdout)
	}
	want := "QuarkShield Post-Quantum Guard " + AgentReleaseVersion + "\n" + fipsModeLine() + "\n"
	if stdout, _, code := runCLI(t, "--version"); code != 0 || stdout != want {
		t.Errorf("--version: code %d, stdout %q", code, stdout)
	}
}

func TestCLI_stdoutIsOnlyTheReport(t *testing.T) {
	for _, extra := range [][]string{nil, {"--cbom"}} {
		stdout, stderr, code := runCLI(t, append([]string{"--path", t.TempDir(), "--sbom=false"}, extra...)...)
		if code != 0 || !json.Valid([]byte(stdout)) {
			t.Errorf("%v: code %d, stdout is not one JSON document: %.200q", extra, code, stdout)
		}
		if !strings.Contains(stderr, "(v"+AgentReleaseVersion+")") || !strings.Contains(stderr, "Scan Complete") {
			t.Errorf("%v: banner missing from stderr: %q", extra, stderr)
		}
	}
}

func TestCLI_outputFile(t *testing.T) {
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "r.json"), filepath.Join(dir, "nope", "r.json")
	stdout, _, code := runCLI(t, "--path", dir, "--sbom=false", "--output", good)
	if _, err := os.Stat(good); err != nil || code != 0 || !strings.Contains(stdout, "Report saved") {
		t.Errorf("good: code %d, %v, stdout %q", code, err, stdout)
	}
	port := startTLS(t, nil, makeCert(t, "localhost", ecKey(t, elliptic.P256()), nil, nil))
	for _, args := range [][]string{{"--path", dir, "--sbom=false"}, {"--probe", "127.0.0.1:" + port}} {
		stdout, stderr, code := runCLI(t, append(args, "--output", bad)...)
		if code == 0 || strings.Contains(stdout, "saved to") || !strings.Contains(stderr, "Failed to write report") {
			t.Errorf("%v: code %d, stdout %q, stderr %q", args, code, stdout, stderr)
		}
	}
}

func TestGuiExit(t *testing.T) {
	if msg, code := guiExit(http.ErrServerClosed); code != 0 || strings.Contains(msg, "Failed") {
		t.Errorf("closed: %d %q", code, msg)
	}
	if msg, code := guiExit(errors.New("bind")); code != 1 || !strings.Contains(msg, "Failed") {
		t.Errorf("failure: %d %q", code, msg)
	}
}

func TestMergeTrustStore(t *testing.T) {
	ca := makeCert(t, "Root", ecKey(t, elliptic.P256()), nil, asCA)
	extra := makeCert(t, "Past the store limit", ecKey(t, elliptic.P256()), nil, asCA)
	leaf := makeCert(t, "app.internal", ecKey(t, elliptic.P256()), nil, nil)
	stored := func(c testCert, path string) AuditResult {
		sum := sha256.Sum256(c.cert.Raw)
		return AuditResult{Name: "store", Path: path + storeFPMark + hex.EncodeToString(sum[:])}
	}
	const bundle = "/etc/ssl/certs/ca-certificates.crt"
	var walked []AuditResult
	certs := map[int]walkCert{}
	add := func(path string, c *x509.Certificate) {
		if c != nil {
			certs[len(walked)] = newWalkCert(c)
		}
		walked = append(walked, AuditResult{Name: "file", Path: path})
	}
	add("/etc/ssl/certs/Root.pem", ca.cert)
	add("/etc/ssl/certs/Extra.pem", extra.cert)
	add("/etc/ssl/certs/app.pem", leaf.cert)
	add(bundle, ca.cert)
	add(bundle, extra.cert)
	add("/opt/app/app.pem", leaf.cert)
	add("/opt/app/root.pem", ca.cert)
	add("/opt/app/app.key", nil)

	var got []string
	for _, r := range mergeTrustStore(walked, certs, []AuditResult{stored(ca, bundle), stored(leaf, "/etc/ssl/certs/app.pem")}) {
		path, _, _ := strings.Cut(r.Path, storeFPMark)
		got = append(got, r.Name+" "+path)
	}
	want := []string{
		"file /etc/ssl/certs/Extra.pem", // not in the store audit: listed once, from the walk
		"file /etc/ssl/certs/app.pem",   // the operator's own certificate keeps its file entry
		"file /opt/app/app.pem",         // copies elsewhere are separate findings
		"file /opt/app/root.pem",
		"file /opt/app/app.key",
		"store " + bundle,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestPemCertificates_alignsWithAudit(t *testing.T) {
	c := makeCert(t, "a", ecKey(t, elliptic.P256()), nil, nil)
	path := filepath.Join(t.TempDir(), "combined.pem")
	writePEM(t, path, keyBlock(t, c), certBlock(c))
	data, _ := os.ReadFile(path)
	certs := pemCertificates(string(data))
	rows := AuditPEMBundle(string(data), "combined.pem", path)
	if len(certs) != 2 || len(rows) != 2 || certs[0] != nil || certs[1] == nil || rows[1].Type != "certificate" {
		t.Errorf("certs %v, rows %+v", certs, rows)
	}
}

// installedTree lays out what install-linux.sh and the GUI create, plus neighbours
// that must survive.
func installedTree(t *testing.T) (root, home string) {
	t.Helper()
	root = t.TempDir()
	home = filepath.Join(root, "home/u")
	for _, f := range []string{
		"etc/systemd/system/quarkshield.service", "etc/systemd/system/other.service",
		"etc/quarkshield/env", "etc/passwd",
		"opt/quarkshield/quarkshield-scanner", "opt/other/file",
		"usr/local/bin/other", "var/lib/quarkshield/.quarkshield/enrollment.json", "var/lib/other/state",
		"home/u/.local/share/applications/quarkshield.desktop", "home/u/.local/share/applications/other.desktop",
		"home/u/Desktop/quarkshield.desktop", "home/u/Desktop/notes", "home/u/.quarkshield/license.json",
	} {
		write(t, filepath.Join(root, f), "x")
	}
	if err := os.Symlink(filepath.Join(root, "opt/quarkshield/quarkshield-scanner"), filepath.Join(root, "usr/local/bin/quarkshield-scanner")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	return root, home
}

var (
	systemItems = []string{"etc/systemd/system/quarkshield.service", "etc/quarkshield", "usr/local/bin/quarkshield-scanner", "opt/quarkshield", "var/lib/quarkshield"}
	userItems   = []string{"home/u/.local/share/applications/quarkshield.desktop", "home/u/Desktop/quarkshield.desktop"}
	survivors   = []string{"etc/systemd/system/other.service", "etc/passwd", "opt/other/file", "usr/local/bin/other", "var/lib/other/state",
		"home/u/.local/share/applications/other.desktop", "home/u/Desktop/notes", "home/u/.quarkshield/license.json"}
)

func checkTree(t *testing.T, root string, items []string, want bool) {
	t.Helper()
	for _, p := range items {
		if exists(filepath.Join(root, p)) != want {
			t.Errorf("%s: exists = %v, want %v", p, !want, want)
		}
	}
}

func TestLinuxUninstall_root(t *testing.T) {
	root, home := installedTree(t)
	var calls []string
	u := &linuxUninstall{root: root, homes: []string{home}, isRoot: true, command: func(n string, a ...string) error {
		unitPresent := exists(filepath.Join(root, systemItems[0]))
		calls = append(calls, fmt.Sprintf("%s %s unit=%v", n, a[0], unitPresent))
		return nil
	}}
	u.run()
	checkTree(t, root, systemItems, false)
	checkTree(t, root, userItems, false)
	checkTree(t, root, survivors, true)
	if want := []string{"systemctl stop unit=true", "systemctl disable unit=true", "systemctl daemon-reload unit=false"}; !reflect.DeepEqual(calls, want) {
		t.Errorf("calls %q", calls)
	}
	var out bytes.Buffer
	if code := u.report(&out); code != 0 || len(u.removed) != 7 || !strings.Contains(out.String(), "✓ Uninstalled") ||
		len(u.kept) != 1 || !strings.HasPrefix(u.kept[0], filepath.Join(home, ".quarkshield")) {
		t.Errorf("code %d, removed %q, output %s", code, u.removed, out.String())
	}

	// A second run has nothing to do and must say so.
	again := &linuxUninstall{root: root, homes: []string{home}, isRoot: true, command: func(string, ...string) error {
		t.Error("no service: systemctl must not run")
		return nil
	}}
	again.run()
	out.Reset()
	if code := again.report(&out); code != 0 || !strings.Contains(out.String(), "Nothing to remove") || strings.Contains(out.String(), "Uninstalled") {
		t.Errorf("second run: code %d, %s", code, out.String())
	}
}

func TestLinuxUninstall_notRoot(t *testing.T) {
	root, home := installedTree(t)
	u := &linuxUninstall{root: root, homes: []string{home}, command: func(string, ...string) error {
		t.Error("systemctl must not run without root")
		return nil
	}}
	u.run()
	checkTree(t, root, systemItems, true)
	checkTree(t, root, userItems, false)
	checkTree(t, root, survivors, true)
	var out bytes.Buffer
	if code := u.report(&out); code != 1 || len(u.failed) != len(systemItems) || !strings.Contains(out.String(), "sudo") || strings.Contains(out.String(), "✓") {
		t.Errorf("code %d, failed %q, output %s", code, u.failed, out.String())
	}
}

func TestLinuxUninstall_keepsWhatTheInstallerDidNotCreate(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/opt/quarkshield/notes", "x")
	write(t, root+"/home/u/build/quarkshield-scanner", "x")
	write(t, root+"/usr/local/bin/x", "x")
	link := root + "/usr/local/bin/quarkshield-scanner"
	if err := os.Symlink(root+"/home/u/build/quarkshield-scanner", link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	u := &linuxUninstall{root: root, isRoot: true, command: func(string, ...string) error { return nil }}
	u.run()
	if len(u.removed) != 0 || len(u.kept) != 2 || !exists(link) || !exists(root+"/opt/quarkshield/notes") {
		t.Errorf("removed %q, kept %q", u.removed, u.kept)
	}
}

func TestLinuxUninstall_reportsServiceFailure(t *testing.T) {
	root, home := installedTree(t)
	u := &linuxUninstall{root: root, homes: []string{home}, isRoot: true, command: func(_ string, a ...string) error {
		if a[0] == "stop" {
			return errors.New("timed out")
		}
		return nil
	}}
	u.run()
	var out bytes.Buffer
	if code := u.report(&out); code != 1 || !strings.Contains(out.String(), "systemctl stop") || strings.Contains(out.String(), "✓") {
		t.Errorf("code %d, output %s", code, out.String())
	}
}

func scanDir(t *testing.T, path string) (names, paths []string) {
	t.Helper()
	findings, _, err := RunScan(false, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		if strings.HasPrefix(f.Path, path+string(filepath.Separator)) {
			names, paths = append(names, f.Name), append(paths, f.Path)
		}
	}
	return names, paths
}

func TestRunScan_symlinkedRoot(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "build") // a name that is skipped inside a tree
	key := keyBlock(t, makeCert(t, "a", ecKey(t, elliptic.P256()), nil, nil))
	writePEM(t, filepath.Join(real, "sub", "a.pem"), key)
	writePEM(t, filepath.Join(real, "build", "skipped.pem"), key)
	writePEM(t, filepath.Join(dir, "outside", "b.pem"), key)
	link := filepath.Join(dir, "link")
	for to, from := range map[string]string{
		real: link, link: filepath.Join(dir, "link2"),
		filepath.Join(dir, "outside"): filepath.Join(real, "inner"), real + "/.": filepath.Join(real, "loop"),
	} {
		if err := os.Symlink(to, from); err != nil {
			t.Skip("symlinks unavailable:", err)
		}
	}
	for _, root := range []string{real, link, filepath.Join(dir, "link2")} {
		if _, got := scanDir(t, root); !reflect.DeepEqual(got, []string{filepath.Join(root, "sub", "a.pem")}) {
			t.Errorf("%s: %q", root, got)
		}
	}
	file := filepath.Join(real, "sub", "a.pem")
	if got := scanRoot(file); got != file {
		t.Errorf("file root changed to %s", got)
	}
}

func TestRunScan_sshFilesAndDERKeys(t *testing.T) {
	dir := t.TempDir()
	ed := sshLine(sshEd)
	write(t, filepath.Join(dir, "authorized_keys"), "# team\n\n"+ed+" alice\n")
	write(t, filepath.Join(dir, "known_hosts"), "ssh-gw.example "+ed+"\n") // starts like a key type
	write(t, filepath.Join(dir, "id.pub"), ed+" bob\n")
	der, err := x509.MarshalPKCS8PrivateKey(ecKey(t, elliptic.P256()))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "k.der"), string(der))
	got, _ := scanDir(t, dir)
	want := []string{"authorized_keys:Line 3 (alice)", "bob", "k.der", "known_hosts:Line 1 (remote host key)"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
