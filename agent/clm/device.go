package clm

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"time"
)

// A CLM device (helper or runner) has its own Ed25519 key. It signs every request to
// QuarkShield with HTTP Message Signatures (RFC 9421), so the server knows which
// device is calling without relying on a fleet token, a licence key or how a TLS proxy
// treats client certificates.
//
// Only one form of signature is accepted. Every request carries:
//
//	Content-Digest:  sha-256=:<base64 SHA-256 of the body>:
//	Signature-Input: sig1=("@method" "@path" "@query" "content-digest");created=<unix time>;
//	                 keyid="<key thumbprint>";nonce="<random>";alg="ed25519";tag="quarkshield-clm"
//	Signature:       sig1=:<base64 signature>:
//
// The server refuses a request whose time is more than five minutes off, and refuses a
// nonce it has already seen from that device.

// RequestMaxSkew is how far a request's time may be from the verifier's clock.
const RequestMaxSkew = 5 * time.Minute

const signatureComponents = `("@method" "@path" "@query" "content-digest")`

var (
	sigInputRe  = regexp.MustCompile(`^sig1=(\("@method" "@path" "@query" "content-digest"\);created=([0-9]{10});keyid="([0-9a-f]{64})";nonce="([A-Za-z0-9_-]{16,64})";alg="ed25519";tag="quarkshield-clm")$`)
	sigValueRe  = regexp.MustCompile(`^sig1=:([A-Za-z0-9+/]{86}==):$`)
	digestRe    = regexp.MustCompile(`^sha-256=:([A-Za-z0-9+/]{43}=):$`)
	reqMethodRe = regexp.MustCompile(`^(GET|POST|PUT|DELETE)$`)
	reqPathRe   = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{0,512}$`)
	reqQueryRe  = regexp.MustCompile(`^[A-Za-z0-9._~=&%-]{0,512}$`)
)

// SignedHeaders are the three headers a device adds to a request.
type SignedHeaders struct {
	ContentDigest  string `json:"content_digest"`
	SignatureInput string `json:"signature_input"`
	Signature      string `json:"signature"`
}

func contentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + b64.EncodeToString(sum[:]) + ":"
}

func signatureBase(method, path, query, digest, params string) []byte {
	return []byte(`"@method": ` + method + "\n" +
		`"@path": ` + path + "\n" +
		`"@query": ?` + query + "\n" +
		`"content-digest": ` + digest + "\n" +
		`"@signature-params": ` + params)
}

func checkTarget(method, path, query string) error {
	if !reqMethodRe.MatchString(method) || !reqPathRe.MatchString(path) || !reqQueryRe.MatchString(query) {
		return errors.New("the request method, path or query is not in the accepted form")
	}
	return nil
}

// NewNonce returns a fresh random nonce.
func NewNonce() string {
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// SignRequest returns the headers for one request. query is the part after "?",
// without the "?", or empty.
func SignRequest(priv ed25519.PrivateKey, method, path, query string, body []byte, now time.Time, nonce string) (SignedHeaders, error) {
	if err := checkTarget(method, path, query); err != nil {
		return SignedHeaders{}, err
	}
	digest := contentDigest(body)
	params := fmt.Sprintf(`%s;created=%d;keyid="%s";nonce="%s";alg="ed25519";tag="quarkshield-clm"`,
		signatureComponents, now.Unix(), KeyID(priv.Public().(ed25519.PublicKey)), nonce)
	h := SignedHeaders{
		ContentDigest:  digest,
		SignatureInput: "sig1=" + params,
		Signature:      "sig1=:" + b64.EncodeToString(ed25519.Sign(priv, signatureBase(method, path, query, digest, params))) + ":",
	}
	if !sigInputRe.MatchString(h.SignatureInput) {
		return SignedHeaders{}, errors.New("the nonce is not in the accepted form")
	}
	return h, nil
}

// RequestKeyID reads the key thumbprint a request claims, so the verifier can look the
// device up. It proves nothing until VerifyRequest succeeds.
func RequestKeyID(h SignedHeaders) (string, error) {
	m := sigInputRe.FindStringSubmatch(h.SignatureInput)
	if m == nil {
		if h.SignatureInput == "" {
			return "", errors.New("the request is not signed")
		}
		return "", errors.New("the signature input is not in the accepted form")
	}
	return m[3], nil
}

// VerifyRequest checks a signed request against a device public key and returns its
// nonce. The caller must also refuse a nonce it has seen before from this device.
func VerifyRequest(pub ed25519.PublicKey, method, path, query string, body []byte, h SignedHeaders, now time.Time) (string, error) {
	m := sigInputRe.FindStringSubmatch(h.SignatureInput)
	if m == nil {
		if h.SignatureInput == "" {
			return "", errors.New("the request is not signed")
		}
		return "", errors.New("the signature input is not in the accepted form")
	}
	params, keyID, nonce := m[1], m[3], m[4]
	if err := checkTarget(method, path, query); err != nil {
		return "", err
	}
	if keyID != KeyID(pub) {
		return "", errors.New("the request is signed by a different key")
	}
	created, _ := strconv.ParseInt(m[2], 10, 64)
	if skew := now.Sub(time.Unix(created, 0)); skew > RequestMaxSkew || skew < -RequestMaxSkew {
		return "", errors.New("the request time is too far from the server clock")
	}
	if !digestRe.MatchString(h.ContentDigest) || h.ContentDigest != contentDigest(body) {
		return "", errors.New("the content digest does not match the body")
	}
	sm := sigValueRe.FindStringSubmatch(h.Signature)
	if sm == nil {
		return "", errors.New("the signature is not in the accepted form")
	}
	sig, err := b64.DecodeString(sm[1])
	if err != nil || !ed25519.Verify(pub, signatureBase(method, path, query, h.ContentDigest, params), sig) {
		return "", errors.New("the request signature does not match")
	}
	return nonce, nil
}

// --- device key file --------------------------------------------------------------

// The device key is used by an unattended service, so it cannot be protected by a
// passphrase. It is a root-only file (mode 0600). Hardware-backed keys (TPM, PKCS #11)
// are part of the design and are not built yet.

const deviceKeyFileType = "quarkshield.clm.device_key_file"

type deviceKeyFile struct {
	Type      string `json:"type"`
	Version   int    `json:"version"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Seed      string `json:"seed"`
}

// CreateDeviceKeyFile generates a device key and writes it to path, which must not exist.
func CreateDeviceKeyFile(path string) (ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	out, _ := json.MarshalIndent(deviceKeyFile{Type: deviceKeyFileType, Version: 1, KeyID: KeyID(pub),
		PublicKey: b64.EncodeToString(pub), Seed: b64.EncodeToString(priv.Seed())}, "", "  ")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(append(out, '\n')); err != nil {
		f.Close()
		return nil, err
	}
	return pub, f.Close()
}

// OpenDeviceKeyFile reads a device key. It refuses a file other users can read.
func OpenDeviceKeyFile(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	// Windows has no mode bits; the service's directory permissions protect the file there.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by other users; set its mode to 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var kf deviceKeyFile
	if err := json.Unmarshal(data, &kf); err != nil || kf.Type != deviceKeyFileType || kf.Version != 1 {
		return nil, errors.New("not a QuarkShield CLM device key file")
	}
	seed, err := b64.DecodeString(kf.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("the device key file is damaged")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if KeyID(priv.Public().(ed25519.PublicKey)) != kf.KeyID {
		return nil, errors.New("the device key file is damaged")
	}
	return priv, nil
}
