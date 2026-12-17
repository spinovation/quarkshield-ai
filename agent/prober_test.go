package main

import (
	"crypto/tls"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestDescribeGroup(t *testing.T) {
	cases := []struct {
		id   tls.CurveID
		name string
		safe bool
		size int
	}{
		{0x11eb, "SecP256r1MLKEM768", true, 768},
		{0x11ec, "X25519MLKEM768", true, 768},
		{0x11ed, "SecP384r1MLKEM1024", true, 1024},
		{tls.X25519, "X25519 (Classical", false, 256},
		{tls.CurveP384, "secp384r1", false, 384},
		{0x9999, "Curve 0x9999", false, 256},
	}
	for _, c := range cases {
		name, safe, size := describeGroup(c.id)
		if !strings.HasPrefix(name, c.name) || safe != c.safe || size != c.size {
			t.Errorf("0x%04x: got %q safe=%v size=%d", uint16(c.id), name, safe, size)
		}
	}
}

// Handshakes with a real OpenSSL 3.5+ server restricted to one group at a time.
func TestProbeEndpoint_negotiatesEachGroup(t *testing.T) {
	out, err := exec.Command("openssl", "list", "-tls-groups").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "SecP384r1MLKEM1024") {
		t.Skip("needs OpenSSL 3.5+ on PATH")
	}
	dir := t.TempDir()
	if out, err := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
		"-nodes", "-subj", "/CN=localhost", "-days", "1", "-keyout", dir+"/k.pem", "-out", dir+"/c.pem").CombinedOutput(); err != nil {
		t.Fatalf("test certificate: %v %s", err, out)
	}
	for group, vulnerable := range map[string]bool{
		"X25519MLKEM768": false, "SecP256r1MLKEM768": false, "SecP384r1MLKEM1024": false,
		"X25519": true, "secp384r1": true,
	} {
		t.Run(group, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := l.Addr().String()
			l.Close()
			srv := exec.Command("openssl", "s_server", "-accept", addr, "-tls1_3", "-groups", group,
				"-cert", dir+"/c.pem", "-key", dir+"/k.pem", "-www", "-quiet")
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = srv.Process.Kill(); _ = srv.Wait() }()
			var findings []AuditResult
			for i := 0; i < 50; i++ {
				if findings, err = ProbeEndpoint(addr); err == nil {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if err != nil {
				t.Fatal(err)
			}
			if f := findings[0]; !strings.HasPrefix(strings.ToLower(f.Algorithm), strings.ToLower(group)) || f.IsVulnerable != vulnerable {
				t.Errorf("got %q vulnerable=%v", f.Algorithm, f.IsVulnerable)
			}
		})
	}
}
