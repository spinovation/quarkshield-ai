package clm

// HTTP-01 validation and external account binding for an ACME connector: the settings in
// runner.json and the three ways the runner can put an HTTP-01 answer in place.
//
// For HTTP-01 the CA fetches http://<name>/.well-known/acme-challenge/<token> on port 80
// and expects the token followed by a dot and the thumbprint of the account key. The
// runner is often not the web server, so there are three modes:
//
//   webroot    the runner writes the answer as a file under a directory the web server
//              serves (the runner is on the web server, or the directory is shared)
//   listen     the runner answers itself on an address (default port 80); the name points
//              at the runner, or the web server or load balancer passes
//              /.well-known/acme-challenge/ on to it
//   stateless  the web server is set once to answer every token with
//              "<token>.<thumbprint>", and the runner does nothing per order
//
// A wildcard name cannot be proven over HTTP; it needs DNS.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// HTTPChallengeConfig is the http part of a connector that uses challenge http-01.
type HTTPChallengeConfig struct {
	Mode string `json:"mode"` // webroot, listen or stateless
	// Webroot is the directory the web server serves for the names, as an absolute path.
	Webroot string `json:"webroot,omitempty"`
	// Listen is the address the runner answers on, as host:port or :port. Default :80.
	Listen string `json:"listen,omitempty"`
}

// EABConfig is the eab part of a connector: the key ID and key file the CA gave the
// customer for external account binding.
type EABConfig struct {
	KeyID string `json:"key_id"`
	// HMACKeyFile holds the key in base64, as the CA shows it. Mode 0600.
	HMACKeyFile string `json:"hmac_key_file"`
	Algorithm   string `json:"algorithm,omitempty"` // HS256 (default), HS384 or HS512
}

const acmeChallengePath = "/.well-known/acme-challenge/"

var (
	listenRe   = regexp.MustCompile(`^(\[[0-9a-fA-F:]{2,39}\]|[0-9A-Za-z.-]{0,253}):[0-9]{1,5}$`)
	eabKeyIDRe = regexp.MustCompile(`^[\x21-\x7e]{1,512}$`)
)

// checkChallenge checks challenge, http and eab on an ACME connector.
func (c *ConnectorConfig) checkChallenge() error {
	if e := c.EAB; e != nil {
		if !eabKeyIDRe.MatchString(e.KeyID) {
			return errors.New("eab.key_id must be the key ID the certificate authority gave, without spaces")
		}
		if e.HMACKeyFile == "" {
			return errors.New("eab.hmac_key_file is required")
		}
		if _, ok := eabHashes[e.Algorithm]; e.Algorithm != "" && !ok {
			return errors.New("eab.algorithm must be HS256, HS384 or HS512")
		}
	}
	switch c.Challenge {
	case "", "dns-01":
		if c.HTTP != nil {
			return errors.New("http is used only with challenge set to http-01")
		}
		return nil
	case "http-01":
	default:
		return errors.New("challenge must be dns-01 or http-01")
	}
	if c.DNS != (DNSConfig{}) || c.DNSCheck != "" || c.DNSWaitSeconds != 0 || c.NoFollowCNAME {
		return errors.New("with challenge http-01, dns, dns_check, dns_wait_seconds and no_follow_cname are not used")
	}
	h := c.HTTP
	if h == nil {
		return errors.New("challenge http-01 needs an http part with a mode")
	}
	switch h.Mode {
	case "webroot":
		if !filepath.IsAbs(h.Webroot) || h.Listen != "" {
			return errors.New("http mode webroot needs http.webroot as an absolute path, and no http.listen")
		}
	case "listen":
		if h.Webroot != "" || (h.Listen != "" && !listenRe.MatchString(h.Listen)) {
			return errors.New("http mode listen takes http.listen as host:port or :port, and no http.webroot")
		}
	case "stateless":
		if h.Webroot != "" || h.Listen != "" {
			return errors.New("http mode stateless takes no http.webroot and no http.listen")
		}
	default:
		return errors.New("http.mode must be webroot, listen or stateless")
	}
	return nil
}

// HTTPSolverFor builds the HTTP-01 solver the connector asks for.
func (c *ConnectorConfig) HTTPSolverFor() (HTTPSolver, error) {
	if c.HTTP == nil {
		return nil, errors.New("the connector has no http part")
	}
	switch c.HTTP.Mode {
	case "webroot":
		return &WebrootSolver{Root: c.HTTP.Webroot}, nil
	case "listen":
		addr := c.HTTP.Listen
		if addr == "" {
			addr = ":80"
		}
		return &ListenSolver{Addr: addr}, nil
	case "stateless":
		return statelessSolver{}, nil
	}
	return nil, errors.New("http.mode must be webroot, listen or stateless")
}

// eabKey reads the connector's binding key. CAs show it in base64 for addresses, some
// with padding and some in the plain base64 alphabet; all of those are read.
func (c *ConnectorConfig) eabKey() (*EABKey, error) {
	if c.EAB == nil {
		return nil, nil
	}
	text, err := readSecretFile(c.EAB.HMACKeyFile)
	if err != nil {
		return nil, err
	}
	text = strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(text), "=")
	key, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(key) < 16 {
		return nil, fmt.Errorf("%s does not hold a base64 key of 16 bytes or more", c.EAB.HMACKeyFile)
	}
	return &EABKey{KeyID: c.EAB.KeyID, MACKey: key, Algorithm: c.EAB.Algorithm}, nil
}

// AccountThumbprint returns the thumbprint of the runner's account key for a connector,
// creating the key when there is none. A web server set up for the stateless mode
// answers every challenge with "<token>.<this thumbprint>".
func AccountThumbprint(dir, connector string) (string, error) {
	if !idRe.MatchString(connector) {
		return "", errors.New("the connector name must be lowercase letters, digits, dots, dashes or underscores")
	}
	key, err := loadAccountKey(dir, connector)
	if err != nil {
		return "", err
	}
	return JWKThumbprint(&key.PublicKey), nil
}

// WebrootSolver writes the answer as a file under a directory a web server serves.
type WebrootSolver struct{ Root string }

func (w *WebrootSolver) path(token string) (string, error) {
	if !tokenRe(token) {
		return "", errors.New("the challenge token has characters that are not allowed")
	}
	return filepath.Join(w.Root, ".well-known", "acme-challenge", token), nil
}

func (w *WebrootSolver) Present(_ context.Context, _, token, keyAuth string) error {
	path, err := w.path(token)
	if err != nil {
		return err
	}
	if info, err := os.Stat(w.Root); err != nil || !info.IsDir() {
		return stepFail("http_webroot", "the web root %s is not a directory this runner can reach", w.Root)
	}
	// The web server reads these as another user, so a directory made here is opened up
	// whatever the runner's umask is. A directory that was already there is left alone.
	for _, dir := range []string{filepath.Dir(filepath.Dir(path)), filepath.Dir(path)} {
		if err := os.Mkdir(dir, 0o755); err == nil {
			_ = os.Chmod(dir, 0o755)
		} else if !errors.Is(err, os.ErrExist) {
			return stepFail("http_webroot", "%v", err)
		}
	}
	_ = os.Remove(path) // left by a run that was stopped
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return stepFail("http_webroot", "%v", err)
	}
	_, werr := f.WriteString(keyAuth)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return stepFail("http_webroot", "%v", werr)
	}
	_ = os.Chmod(path, 0o644)
	return nil
}

func (w *WebrootSolver) CleanUp(_ context.Context, _, token string) error {
	path, err := w.path(token)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ListenSolver answers challenges itself. It listens only while an answer is in place,
// answers only the exact challenge address, and says 404 to everything else.
type ListenSolver struct {
	Addr string

	mu      sync.Mutex
	server  *http.Server
	answers map[string]string
}

func (l *ListenSolver) serve(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.URL.Path, acmeChallengePath)
	l.mu.Lock()
	answer, found := l.answers[token]
	l.mu.Unlock()
	if !ok || !found || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write([]byte(answer))
}

func (l *ListenSolver) Present(_ context.Context, _, token, keyAuth string) error {
	if !tokenRe(token) {
		return errors.New("the challenge token has characters that are not allowed")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.server == nil {
		ln, err := net.Listen("tcp", l.Addr)
		if err != nil {
			return stepFail("http_listen", "the runner could not listen on %s (a port below 1024 needs root or the right to bind it, and the port must be free): %v", l.Addr, err)
		}
		l.server = &http.Server{Handler: http.HandlerFunc(l.serve), ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
		l.answers = map[string]string{}
		go func(s *http.Server) { _ = s.Serve(ln) }(l.server)
	}
	l.answers[token] = keyAuth
	return nil
}

func (l *ListenSolver) CleanUp(_ context.Context, _, token string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.answers, token)
	if l.server != nil && len(l.answers) == 0 {
		err := l.server.Close()
		l.server = nil
		return err
	}
	return nil
}

// statelessSolver is for a web server that answers every challenge by itself.
type statelessSolver struct{}

func (statelessSolver) Present(context.Context, string, string, string) error { return nil }
func (statelessSolver) CleanUp(context.Context, string, string) error         { return nil }
