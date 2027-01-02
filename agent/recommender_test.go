package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestRemediation_matchesAssetType(t *testing.T) {
	cases := []struct {
		label     string
		assetType string
		algorithm string
		keySize   int
		name      string
		desc      string
		path      string
		want      []string // each must appear in the recommendation, steps or snippet
		notWant   []string
	}{
		{"public cert named .pem", "certificate", "RSA", 2048, "ssl-cert-snakeoil.pem", "", "/etc/ssl/certs/ssl-cert-snakeoil.pem",
			[]string{"openssl x509 -in"}, []string{"private key off disk"}},
		{"certificate subject containing key", "certificate", "RSA", 4096, "Keystone Root", "", "/etc/ssl/certs/k.pem",
			[]string{"openssl x509 -in"}, []string{"private key off disk"}},
		{"certificate name containing des-", "certificate", "RSA", 2048, "nodes-ca.pem", "", "/x/nodes-ca.pem",
			[]string{"openssl x509 -in"}, []string{"AES-128"}},
		{"certificate subject containing ssh", "certificate", "RSA", 2048, "ssh-gateway.example.com", "", "/x/g.crt",
			[]string{"openssl x509 -in"}, []string{"ssh-keygen"}},
		{"Ed25519 certificate", "certificate", "Ed25519", 256, "ed.crt", "", "/x/ed.crt",
			[]string{"openssl x509 -in"}, []string{"RSA/ECDSA"}},
		{"PEM public key", "certificate", "RSA", 2048, "server.pem", "Quantum-vulnerable RSA (estimated 2048-bit) public key file.", "/x/server.pem",
			[]string{"openssl pkey -pubin -in"}, []string{"openssl x509", "This certificate", "private key off disk"}},
		{"certificate request", "certificate", "RSA", 2048, "server.csr", "Quantum-vulnerable RSA (estimated 2048-bit) certificate request file.", "/x/server.csr",
			[]string{"openssl req -in"}, []string{"openssl x509", "private key off disk"}},
		{"private key", "private_key", "RSA", 2048, "server.key", "", "/x/server.key",
			[]string{"private key off disk"}, []string{"openssl x509"}},
		{"private key in a .pem", "private_key", "ECDSA", 256, "Chain.pem", "", "/x/Chain.pem",
			[]string{"private key off disk"}, []string{"openssl x509"}},
		{"private key named root_ca", "private_key", "RSA", 4096, "root_ca.key", "", "/x/root_ca.key",
			[]string{"private key off disk"}, []string{"This database root CA"}},
		{"weak RSA private key", "private_key", "RSA", 1024, "old.key", "", "/x/old.key",
			[]string{"below the NIST-mandated 2048-bit minimum", "openssl pkey -in"}, []string{"openssl x509"}},
		{"weak RSA certificate", "certificate", "RSA", 1024, "old.pem", "", "/x/old.pem",
			[]string{"below the NIST-mandated 2048-bit minimum", "openssl x509 -in"}, nil},
		{"SSH id_ed25519.pub", "ssh_key", "Ed25519", 256, "id_ed25519.pub", "", "/h/.ssh/id_ed25519.pub",
			[]string{`ssh-keygen -l -f "/h/.ssh/id_ed25519.pub"`, "Ed25519"}, []string{"openssl", "RSA/ECDSA", "certificate"}},
		{"SSH id_dsa.pub", "ssh_key", "DSA", 1024, "id_dsa.pub", "", "/h/.ssh/id_dsa.pub",
			[]string{"ssh-keygen -l -f"}, []string{"openssl"}},
		{"SSH authorized_keys", "ssh_key", "ECDSA", 256, "authorized_keys", "", "/h/.ssh/authorized_keys",
			[]string{"ssh-keygen -l -f"}, []string{"openssl"}},
		{"SSH weak RSA", "ssh_key", "RSA", 1024, "deploy.pub", "", "/h/deploy.pub",
			[]string{"ssh-keygen -l -f", "below the NIST-mandated 2048-bit minimum"}, []string{"openssl", "certificate"}},
		{"SSH private key", "private_key", "Ed25519", 256, "id_ed25519", "", "/h/.ssh/id_ed25519",
			[]string{"ssh-keygen -l -f", "private key off disk"}, []string{"openssl", "RSA/ECDSA"}},
		{"OpenSSH-format private key", "private_key", "RSA", 2048, "deploy", "Quantum-vulnerable RSA (estimated 2048-bit) openssh private key file.", "/h/deploy",
			[]string{"ssh-keygen -l -f"}, []string{"openssl"}},
		{"ML-DSA certificate", "certificate", "ML-DSA", 2048, "pq.der", "", "/x/pq.der",
			[]string{"post-quantum", "openssl x509 -in"}, []string{"classical algorithm", "RSA/ECDSA", "ML-DSA-2048"}},
		{"ML-DSA private key", "private_key", "ML-DSA", 0, "pq.key", "", "/x/pq.key",
			[]string{"post-quantum", "openssl pkey -in"}, []string{"classical", "replacement"}},
		{"SLH-DSA certificate", "certificate", "SLH-DSA-SHA2-128s", 0, "slh.pem", "", "/x/slh.pem",
			[]string{"post-quantum"}, []string{"classical algorithm"}},
		{"ML-KEM certificate", "certificate", "ML-KEM-768", 0, "kem.pem", "", "/x/kem.pem",
			[]string{"post-quantum"}, []string{"classical algorithm"}},
		{"sntrup SSH key", "ssh_key", "sntrup761-x25519 (Hybrid)", 858, "h.pub", "", "/h/h.pub",
			[]string{"post-quantum", "ssh-keygen -l -f"}, []string{"classical algorithm"}},
		{"Schannel config", "config", "TLS 1.1", 0, "Windows Schannel: TLS 1.1 Enabled", "TLS 1.1", "",
			[]string{"SCHANNEL"}, nil},
		{"symmetric config", "config", "AES-128", 128, "AES128-SHA", "", "",
			[]string{"AES-256"}, nil},
	}
	for _, c := range cases {
		t.Run(c.label, func(t *testing.T) {
			p := GenerateRemediationWithUsage(c.assetType, c.algorithm, c.keySize, c.name, c.desc, c.path, false, false)
			assertPlan(t, p.Recommendation+"\n"+strings.Join(p.Steps, "\n")+"\n"+p.CodeSnippet, c.want, c.notWant)
		})
	}
}

// The same checks through the auditors, which choose the asset type and description.
func TestRemediation_fromAuditors(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "host"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	pkix1, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(typ string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})) }

	r := AuditPEMCertificate(encode("CERTIFICATE", der), "ssl-cert-snakeoil.pem", "/etc/ssl/certs/ssl-cert-snakeoil.pem")
	assertPlan(t, r.Recommendation+r.CodeSnippet, []string{"openssl x509 -in"}, []string{"private key off disk"})

	r = AuditPEMCertificate(encode("PUBLIC KEY", pkix1), "server.pem", "/x/server.pem")
	assertPlan(t, r.Recommendation+r.CodeSnippet, []string{"openssl pkey -pubin"}, []string{"openssl x509", "private key off disk"})

	r = AuditPEMCertificate(encode("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey)), "server.pem", "/x/server.pem")
	assertPlan(t, r.Recommendation+r.CodeSnippet, []string{"private key off disk"}, []string{"openssl x509"})

	// An Ed25519 public key in OpenSSH wire format.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	line := "ssh-ed25519 " + sshWireBase64("ssh-ed25519", pub) + " me@host"
	r = AuditSSHKey(line, "id_ed25519.pub", "/h/.ssh/id_ed25519.pub")
	assertPlan(t, r.Recommendation+r.CodeSnippet, []string{"ssh-keygen -l -f", "Ed25519"}, []string{"openssl", "RSA/ECDSA", "certificate"})
}

// A passphrase-protected key must not be called plaintext or told to get a passphrase.
func TestRemediation_encryptedPrivateKeys(t *testing.T) {
	const weak = "Quantum-vulnerable RSA-1024 openssh private key (encrypted)."
	cases := []struct {
		label, algorithm string
		keySize          int
		name, desc       string
		encrypted, ssh   bool
	}{
		{"OpenSSH encrypted", "Ed25519", 256, "id_ed25519", "Quantum-vulnerable Ed25519 openssh private key (encrypted).", true, true},
		{"OpenSSH encrypted weak RSA", "RSA", 1024, "deploy", weak, true, true},
		{"OpenSSH plain", "Ed25519", 256, "id_ed25519", "Quantum-vulnerable Ed25519 openssh private key.", false, true},
		{"PEM Proc-Type encrypted", "RSA", 0, "server.key", "Quantum-vulnerable RSA private key (encrypted — size not determinable).", true, false},
		{"PKCS#8 encrypted", unknownEncryptedAlgo, 0, "server.key", "Encrypted private key — algorithm and size not determinable without the passphrase.", true, false},
		{"PEM plain", "RSA", 2048, "server.key", "Quantum-vulnerable RSA-2048 private key.", false, false},
		{"PEM plain, encrypted in the file name", "RSA", 2048, "encrypted private key (encrypted).pem", "Quantum-vulnerable RSA-2048 private key.", false, false},
	}
	for _, c := range cases {
		t.Run(c.label, func(t *testing.T) {
			p := GenerateRemediation("private_key", c.algorithm, c.keySize, c.name, c.desc, "/x/"+c.name)
			text := p.Recommendation + "\n" + strings.Join(p.Steps, "\n") + "\n" + p.CodeSnippet
			protect := []string{"plaintext", "Remove unencrypted"}
			if c.ssh {
				protect = []string{"protect it with a passphrase", "Add a passphrase"}
			}
			if c.encrypted {
				assertPlan(t, text, []string{"already protected by a passphrase", privateKeyStorage()},
					[]string{"plaintext", "unencrypted", "Add a passphrase", "protect it with a passphrase"})
			} else {
				assertPlan(t, text, protect, []string{"already protected by a passphrase"})
			}
		})
	}
}

func assertPlan(t *testing.T, text string, want, notWant []string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(text, s) {
			t.Errorf("missing %q in:\n%s", s, text)
		}
	}
	for _, s := range notWant {
		if strings.Contains(text, s) {
			t.Errorf("unwanted %q in:\n%s", s, text)
		}
	}
}

func sshWireBase64(keyType string, key []byte) string {
	var wire []byte
	for _, field := range [][]byte{[]byte(keyType), key} {
		wire = append(wire, 0, 0, 0, byte(len(field)))
		wire = append(wire, field...)
	}
	return base64.StdEncoding.EncodeToString(wire)
}
