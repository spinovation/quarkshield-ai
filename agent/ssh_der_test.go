package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"reflect"
	"strings"
	"testing"
)

func sshLine(blob []byte) string {
	kind, _, _ := sshString(blob)
	return string(kind) + " " + base64.StdEncoding.EncodeToString(blob)
}

var (
	sshEd    = sshStr([]byte("ssh-ed25519"), make([]byte, 32))
	sshSkEd  = sshStr([]byte("sk-ssh-ed25519@openssh.com"), make([]byte, 32), []byte("ssh:"))
	sshSkEC  = sshStr([]byte("sk-ecdsa-sha2-nistp256@openssh.com"), []byte("nistp256"), make([]byte, 65), []byte("ssh:"))
	sshEC384 = sshStr([]byte("ecdsa-sha2-nistp384"), []byte("nistp384"), make([]byte, 97))
)

func TestAuditSSHPublicKeys_authorizedKeys(t *testing.T) {
	content := strings.Join([]string{
		"# team keys, ssh-rsa AAAA", "",
		sshLine(sshRSA(1024)) + " alice@laptop",
		`command="echo \"s3cret ssh-rsa AAAA\"",no-pty ` + sshLine(sshEd) + " bob smith\r",
		"\tno-pty\t" + sshLine(sshEC384),
		sshLine(sshSkEd) + " token",
		`restrict,from="10.0.0.0/8" ` + sshLine(sshSkEC),
		"not a key line", "   # indented comment",
	}, "\n")
	got := AuditSSHPublicKeys(content, "authorized_keys", "/h/.ssh/authorized_keys")
	want := []struct {
		name string
		want
	}{
		{"authorized_keys:Line 3 (alice@laptop)", want{"ssh_key", "RSA", 1024, "critical", true}},
		{"authorized_keys:Line 4 (bob smith)", want{"ssh_key", "Ed25519", 256, "high", true}},
		{"authorized_keys:Line 5", want{"ssh_key", "ECDSA", 384, "high", true}},
		{"authorized_keys:Line 6 (token)", want{"ssh_key", "Ed25519", 256, "high", true}},
		{"authorized_keys:Line 7", want{"ssh_key", "ECDSA", 256, "high", true}},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		checkFinding(t, got[i], w.want)
		if got[i].Name != w.name || got[i].Path != "/h/.ssh/authorized_keys" {
			t.Errorf("name %q path %q, want name %q", got[i].Name, got[i].Path, w.name)
		}
	}
	if out, _ := json.Marshal(got); strings.Contains(string(out), "s3cret") {
		t.Error("key options leaked into the findings")
	}
	if got := AuditSSHPublicKeys("# none\n", "authorized_keys", ""); len(got) != 0 {
		t.Errorf("empty list: %+v", got)
	}
}

func TestAuditSSHPublicKeys_singleKeyFileKeepsItsName(t *testing.T) {
	for content, name := range map[string]string{
		sshLine(sshEd) + " me@host\n": "me@host",
		sshLine(sshSkEd) + "\n":       "id_x.pub",
	} {
		got := AuditSSHPublicKeys(content, "id_x.pub", "")
		if len(got) != 1 || got[0].Name != name || got[0].Algorithm != "Ed25519" {
			t.Errorf("%q: %+v", name, got)
		}
	}
}

func TestIsSSHKeyType(t *testing.T) {
	for s, want := range map[string]bool{
		"ssh-rsa AAAA": true, "ecdsa-sha2-nistp256": true, "sk-ssh-ed25519@openssh.com": true,
		"sk-proj-abcdef": false, "sk-ant-api03": false, "": false, // API keys also start with sk-
	} {
		if isSSHKeyType(s) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}

func TestAuditKnownHosts(t *testing.T) {
	const hash = "|1|c2FsdHNhbHRzYWx0c2FsdHM=|aGFzaGhhc2hoYXNoaGFzaGg="
	content := strings.Join([]string{
		"# comment here x", hash + " " + sshLine(sshEd),
		"ssh-gw.example.com,192.0.2.7 " + sshLine(sshRSA(1024)) + " note",
		"@cert-authority *.example.com " + sshLine(sshEC384),
		"old.example.com 1024 35 1234567", "",
	}, "\n")
	got := AuditKnownHosts(content, "known_hosts", "/h/.ssh/known_hosts")
	want := []want{
		{"remote_host_key", "Ed25519", 256, "low", true},
		{"remote_host_key", "RSA", 1024, "low", true},
		{"remote_host_key", "ECDSA", 384, "low", true},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	var names []string
	for i, w := range want {
		checkFinding(t, got[i], w)
		names = append(names, got[i].Name)
		if !strings.Contains(got[i].Status, "informational") || !strings.Contains(got[i].Description, "remote server") || got[i].RemediationSteps != nil {
			t.Errorf("not presented as a remote key: %+v", got[i])
		}
	}
	if w := []string{"known_hosts:Line 2 (remote host key)", "known_hosts:Line 3 (remote host key)", "known_hosts:Line 4 (remote host key)"}; !reflect.DeepEqual(names, w) {
		t.Errorf("names %q", names)
	}
	out, _ := json.Marshal(got)
	for _, secret := range []string{"c2FsdHNhbHRzYWx0c2FsdHM", "aGFzaGhhc2hoYXNo", "example.com", "192.0.2.7"} {
		if strings.Contains(string(out), secret) {
			t.Errorf("host name %q leaked into the findings", secret)
		}
	}
}

func TestDERPrivateKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv := ecKey(t, elliptic.P384())
	pkcs8 := func(k any) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	sec1, err := x509.MarshalECPrivateKey(ecPriv.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	encrypted := mustDER(t, struct {
		Alg  pkix.AlgorithmIdentifier
		Data []byte
	}{pkix.AlgorithmIdentifier{Algorithm: oidOf(t, "1.2.840.113549.1.5.13")}, make([]byte, 64)})
	for name, c := range map[string]struct {
		der []byte
		w   want
	}{
		"pkcs8 rsa": {pkcs8(rsaKey), want{"private_key", "RSA", 2048, "high", true}},
		"pkcs8 ec":  {pkcs8(ecPriv), want{"private_key", "ECDSA", 384, "high", true}},
		"pkcs1":     {x509.MarshalPKCS1PrivateKey(rsaKey), want{"private_key", "RSA", 2048, "high", true}},
		"sec1":      {sec1, want{"private_key", "ECDSA", 384, "high", true}},
		"encrypted": {encrypted, want{"private_key", unknownEncryptedAlgo, 0, "high", true}},
		"ml-dsa":    {pkcs8DER(t, pkix.AlgorithmIdentifier{Algorithm: oidOf(t, "2.16.840.1.101.3.4.3.18")}, make([]byte, 34)), want{"private_key", "ML-DSA-65", 0, "secure", false}},
	} {
		block := derPrivateKey(c.der)
		if block == nil {
			t.Errorf("%s: not recognised", name)
			continue
		}
		checkFinding(t, auditOne(t, string(pem.EncodeToMemory(block))), c.w)
		if derPrivateKey(append(c.der[:len(c.der):len(c.der)], 0)) != nil {
			t.Errorf("%s: accepted with trailing data", name)
		}
	}

	spki, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	digestInfo := mustDER(t, struct {
		Alg    pkix.AlgorithmIdentifier
		Digest []byte
	}{pkix.AlgorithmIdentifier{Algorithm: oidOf(t, "2.16.840.1.101.3.4.2.1")}, make([]byte, 32)})
	for name, der := range map[string][]byte{
		"public key": spki, "pkcs1 public key": x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey),
		"digest": digestInfo, "certificate": makeCert(t, "x", ecPriv, nil, nil).cert.Raw,
		"two integers": mustDER(t, struct{ A, B *big.Int }{big.NewInt(1), big.NewInt(2)}),
		"text":         []byte("hello"), "empty": nil,
	} {
		if b := derPrivateKey(der); b != nil {
			t.Errorf("%s taken for a %s", name, b.Type)
		}
	}
}
