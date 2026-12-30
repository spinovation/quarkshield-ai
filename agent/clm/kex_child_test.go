package clm

import (
	"bufio"
	"context"
	"crypto/fips140"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The test program is its own probe child, as quarkshield-clm is.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == KexProbeChildFlag {
		os.Exit(KexProbeChildMain(os.Stdin, os.Stdout))
	}
	if len(os.Args) == 2 && os.Args[1] == outsideListenerFlag {
		outsideListenerMain()
	}
	os.Exit(m.Run())
}

// A listener in a process of its own outside FIPS mode, as a customer's web server is:
// it takes X25519MLKEM768 and plain X25519. The pretend server of the other tests runs
// in the test process, where FIPS mode would make it decline X25519 itself.
const outsideListenerFlag = "--test-listener-outside-fips"

func outsideListenerMain() {
	t := &testing.T{}
	s := newPretendNginx(t, "")
	s.pin([]tls.CurveID{groupX25519MLKEM768, tls.X25519})
	fmt.Println(s.ln.Addr().String())
	_, _ = io.Copy(io.Discard, os.Stdin) // until the test closes the pipe
	os.Exit(0)
}

func startOutsideListener(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, outsideListenerFlag)
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=off")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); _ = cmd.Wait() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("the listener did not start: %v", err)
	}
	return strings.TrimSpace(line)
}

// The defect this file answers: a listener still takes clients that offer only X25519,
// and the grant refuses classical clients. The check must see it in every mode, FIPS
// mode included, where this process cannot offer X25519 itself.
func TestKexCheckSeesAListenerThatStillTakesX25519(t *testing.T) {
	ctx := context.Background()
	addr := startOutsideListener(t)
	g := &Grant{Kex: GrantKex{Profile: "kex-hybrid-default", ClassicalClients: "refused"}}
	g.Target.VerifyAddress, g.Target.VerifySNI = addr, "shop.example.com"

	err := checkKex(ctx, g, KexOptions{}.withDefaults())
	if err == nil || !strings.Contains(err.Error(), "still connects (with X25519)") {
		t.Fatalf("check: %v", err)
	}
	hybrid, classical, problem := KexStatus(ctx, g, KexOptions{})
	if hybrid != "connects with X25519MLKEM768" || classical != "connects with X25519" || problem == nil {
		t.Fatalf("status: %q, %q, %v", hybrid, classical, problem)
	}
	t.Logf("FIPS mode in this process: %v", fips140.Enabled())
}

func useKexProbeChild(t *testing.T) {
	t.Helper()
	was := kexProbeInChild
	kexProbeInChild = func() bool { return true }
	t.Cleanup(func() { kexProbeInChild = was })
}

// The handshakes give the same answers through the child process as in this one,
// including the one FIPS mode cannot make: a client that offers only X25519.
func TestKexProbeInAChildProcess(t *testing.T) {
	useKexProbeChild(t)
	ctx := context.Background()
	addr := startOutsideListener(t)

	if p := ProbeKex(ctx, addr, "shop.example.com", []tls.CurveID{groupX25519MLKEM768}); !p.Connected || p.Group != groupX25519MLKEM768 {
		t.Fatalf("hybrid: %+v", p)
	}
	if p := ProbeKex(ctx, addr, "shop.example.com", []tls.CurveID{tls.X25519}); !p.Connected || p.Group != tls.X25519 {
		t.Fatalf("X25519 only: %+v", p)
	}
	if p := ProbeKex(ctx, addr, "shop.example.com", classicalGroups); !p.Connected || p.Group != tls.X25519 {
		t.Fatalf("classical: %+v", p)
	}
	if p := ProbeKex(ctx, addr, "shop.example.com", []tls.CurveID{tls.CurveP384}); p.Connected || !p.Refused || p.Err == nil {
		t.Fatalf("P-384 only: %+v", p)
	}
	// Nothing listens: no answer, not a refusal.
	if p := ProbeKex(ctx, "127.0.0.1:1", "www.example.com", classicalGroups); p.Connected || p.Refused || p.Err == nil {
		t.Fatalf("closed port: %+v", p)
	}
}

// A handshake that could not be run is "no answer", so a check cannot pass on it.
func TestKexProbeChildThatCannotRun(t *testing.T) {
	useKexProbeChild(t)
	ctx := context.Background()
	srv := newPretendNginx(t, "")
	srv.pin([]tls.CurveID{groupX25519MLKEM768})
	wantNotRun := func(what string, p KexProbe) {
		t.Helper()
		if p.Connected || p.Refused || p.Err == nil || !strings.Contains(p.Err.Error(), "could not be run outside FIPS mode") {
			t.Fatalf("%s: %+v", what, p)
		}
	}

	was := kexProbeChildExecutable
	t.Cleanup(func() { kexProbeChildExecutable = was })
	kexProbeChildExecutable = func() (string, error) { return "", errors.New("no path") }
	wantNotRun("no program", ProbeKex(ctx, srv.ln.Addr().String(), "www.example.com", classicalGroups))
	kexProbeChildExecutable = func() (string, error) { return "/nonexistent/quarkshield-clm", nil }
	wantNotRun("missing program", ProbeKex(ctx, srv.ln.Addr().String(), "www.example.com", classicalGroups))
	// A program that prints something else.
	kexProbeChildExecutable = func() (string, error) { return "/bin/echo", nil }
	wantNotRun("another program", ProbeKex(ctx, srv.ln.Addr().String(), "www.example.com", classicalGroups))
	kexProbeChildExecutable = was

	// A child never starts a child.
	t.Setenv(kexProbeChildMarker, "1")
	wantNotRun("inside a child", ProbeKex(ctx, srv.ln.Addr().String(), "www.example.com", classicalGroups))
}

func TestKexProbeChildEnvironment(t *testing.T) {
	env := map[string]string{"PATH": "/bin", "HOME": "/root", "QS_TOKEN": "secret", "AWS_SECRET_ACCESS_KEY": "secret",
		"HTTPS_PROXY": "http://proxy", "GODEBUG": "fips140=only,http2debug=1"}
	got := kexProbeChildEnviron(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	want := []string{"PATH=/bin", "HOME=/root", "GODEBUG=http2debug=1,fips140=off", kexProbeChildMarker + "=1"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("environment:\n%s", strings.Join(got, "\n"))
	}
	for in, out := range map[string]string{"": "fips140=off", "fips140=on": "fips140=off", " a=1 , fips140=only ,b=2": "a=1,b=2,fips140=off"} {
		if g := kexProbeChildGodebug(in); g != out {
			t.Fatalf("GODEBUG %q: got %q, want %q", in, g, out)
		}
	}
}
