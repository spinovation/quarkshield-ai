package clm

import (
	"encoding/base64"
	"net"
	"os/exec"
	"strings"
	"testing"

	"quarkshield-scanner/clm/clmtest"
)

// The pretend name server is only a fair test of the runner if it behaves like a real
// one. This runs BIND's own nsupdate against it, where that tool is installed: nsupdate
// must accept the pretend server's signed answers, and the pretend server must accept
// nsupdate's signatures.
func TestRealNsupdateAgainstPretendServer(t *testing.T) {
	if _, err := exec.LookPath("nsupdate"); err != nil {
		t.Skip("nsupdate is not installed")
	}
	for _, alg := range []string{"hmac-sha256", "hmac-sha512"} {
		ca := clmtest.NewFakeCA()
		ca.Update.Algorithm = alg
		addr := ca.StartUpdateServer()
		host, port, _ := net.SplitHostPort(addr)
		run := func(secret []byte, line string) string {
			cmd := exec.Command("nsupdate", "-v", "-y", alg+":"+ca.Update.KeyName+":"+base64.StdEncoding.EncodeToString(secret))
			cmd.Stdin = strings.NewReader("server " + host + " " + port + "\nzone example.com\n" + line + "\nsend\n")
			out, err := cmd.CombinedOutput()
			t.Logf("%s nsupdate %q: err=%v out=%s", alg, line, err, out)
			return string(out)
		}
		run(ca.Update.Secret, `update add _acme-challenge.portal.example.com 60 TXT "from-real-nsupdate"`)
		if got := strings.Join(ca.TXT("_acme-challenge.portal.example.com"), ","); got != "from-real-nsupdate" {
			t.Fatalf("after add: %q", got)
		}
		run(ca.Update.Secret, `update delete _acme-challenge.portal.example.com TXT "from-real-nsupdate"`)
		if got := ca.TXT("_acme-challenge.portal.example.com"); len(got) != 0 {
			t.Fatalf("after delete: %v", got)
		}
		if out := run([]byte("a-wrong-secret-0123456789"), `update add _acme-challenge.x.example.com 60 TXT "v"`); !strings.Contains(out, "NOTAUTH") && !strings.Contains(out, "BADSIG") {
			t.Fatalf("wrong secret: %s", out)
		}
		ca.Close()
	}
}
