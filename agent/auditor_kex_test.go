package main

import (
	"strings"
	"testing"
)

func TestAuditConfigFile_nginxKeyExchange(t *testing.T) {
	base := "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers TLS_AES_256_GCM_SHA384;\n"
	cases := map[string]struct {
		extra string
		flag  bool
	}{
		"hybrid":          {"ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;", false},
		"classical only":  {"ssl_ecdh_curve X25519:secp384r1;", true},
		"openssl default": {"ssl_ecdh_curve auto;", false},
		"not set":         {"", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res := AuditConfigFile("nginx.conf", base+c.extra+"\n")
			flagged := false
			for _, v := range res.Violations {
				flagged = flagged || strings.Contains(v.Issue, "HNDL")
			}
			if flagged != c.flag {
				t.Errorf("flagged=%v want %v: %+v", flagged, c.flag, res.Violations)
			}
		})
	}
}
