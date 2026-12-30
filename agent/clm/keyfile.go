package clm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// The approver's private key is kept in a file encrypted with a passphrase
// (PBKDF2-HMAC-SHA-256, then AES-256-GCM). The file never leaves the approver's
// machine and is never sent to QuarkShield.

const (
	keyFileType       = "quarkshield.clm.approver_key_file"
	keyFileIterations = 600000
	// MinPassphraseLen is the shortest passphrase accepted for a new key file.
	MinPassphraseLen = 12
)

type keyFile struct {
	Type       string `json:"type"`
	Version    int    `json:"version"`
	KeyID      string `json:"key_id"`
	PublicKey  string `json:"public_key"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Cipher     string `json:"cipher"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// gcmNonceSize is the size of the random nonce the cipher makes for each file.
const gcmNonceSize = 12

// sealer returns AES-256-GCM in the form that draws its own random nonce and puts it
// in front of the ciphertext: the only form the Go Cryptographic Module allows when
// it runs in its strict FIPS 140 mode. The file keeps the nonce in a field of its own,
// as it always has, so CreateKeyFile splits the two and OpenKeyFile joins them again.
func sealer(passphrase string, salt []byte, iterations int) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, iterations, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// CreateKeyFile generates an approver key and writes it to path, which must not exist.
func CreateKeyFile(path, passphrase string) (ed25519.PublicKey, error) {
	if len(passphrase) < MinPassphraseLen {
		return nil, fmt.Errorf("the passphrase must be at least %d characters", MinPassphraseLen)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	aead, err := sealer(passphrase, salt, keyFileIterations)
	if err != nil {
		return nil, err
	}
	sealed := aead.Seal(nil, nil, priv.Seed(), []byte(KeyID(pub)))
	nonce, ct := sealed[:gcmNonceSize], sealed[gcmNonceSize:]
	kf := keyFile{
		Type: keyFileType, Version: 1, KeyID: KeyID(pub), PublicKey: b64.EncodeToString(pub),
		KDF: "pbkdf2-hmac-sha256", Iterations: keyFileIterations, Salt: b64.EncodeToString(salt),
		Cipher: "aes-256-gcm", Nonce: b64.EncodeToString(nonce),
		// The key id is bound in, so the public half of the file cannot be swapped.
		Ciphertext: b64.EncodeToString(ct),
	}
	out, _ := json.MarshalIndent(kf, "", "  ")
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

// OpenKeyFile decrypts an approver key file.
func OpenKeyFile(path, passphrase string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var kf keyFile
	if err := json.Unmarshal(data, &kf); err != nil || kf.Type != keyFileType || kf.Version != 1 ||
		kf.KDF != "pbkdf2-hmac-sha256" || kf.Cipher != "aes-256-gcm" || kf.Iterations < 100000 || kf.Iterations > 10000000 {
		return nil, errors.New("not a QuarkShield approver key file")
	}
	salt, err1 := b64.DecodeString(kf.Salt)
	nonce, err2 := b64.DecodeString(kf.Nonce)
	ct, err3 := b64.DecodeString(kf.Ciphertext)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, errors.New("the approver key file is damaged")
	}
	aead, err := sealer(passphrase, salt, kf.Iterations)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcmNonceSize {
		return nil, errors.New("the approver key file is damaged")
	}
	seed, err := aead.Open(nil, nil, append(nonce, ct...), []byte(kf.KeyID))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("wrong passphrase, or the approver key file is damaged")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if KeyID(priv.Public().(ed25519.PublicKey)) != kf.KeyID {
		return nil, errors.New("the approver key file is damaged")
	}
	return priv, nil
}
