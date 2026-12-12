// Package crypto implements single-master-key AES-256-GCM encryption for
// PostgreSQL secret storage, TLS payload verification, and VirtualKey HMAC
// generation/signing.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const keyIDAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789_"

// TLSCertPayload is the internal serialized format for TLS_CERTIFICATE secrets.
type TLSCertPayload struct {
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

// MasterKeyRing holds the active encryption key and optional older keys for
// smooth rotation decryption.
type MasterKeyRing struct {
	activeKeyID string
	keys        map[string][]byte
}

// NewMasterKeyRing validates and constructs a MasterKeyRing.
func NewMasterKeyRing(activeKeyID string, keys map[string][]byte) (*MasterKeyRing, error) {
	if activeKeyID == "" {
		return nil, errors.New("crypto: active_key_id is required")
	}
	if len(keys) == 0 {
		return nil, errors.New("crypto: at least one master key is required")
	}
	cloned := make(map[string][]byte, len(keys))
	for id, k := range keys {
		if len(k) != 32 {
			return nil, fmt.Errorf("crypto: master key %q must be 32 bytes (AES-256), got %d", id, len(k))
		}
		cp := make([]byte, 32)
		copy(cp, k)
		cloned[id] = cp
	}
	if _, ok := cloned[activeKeyID]; !ok {
		return nil, fmt.Errorf("crypto: active_key_id %q not found in master_keys", activeKeyID)
	}
	return &MasterKeyRing{activeKeyID: activeKeyID, keys: cloned}, nil
}

// NewEphemeralKeyRing generates a random in-memory key ring for local dev/tests.
func NewEphemeralKeyRing() (*MasterKeyRing, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return NewMasterKeyRing("v1", map[string][]byte{"v1": k})
}

// ParseKeyMaterial decodes a 32-byte key from hex (64 chars), base64, or raw 32 bytes.
func ParseKeyMaterial(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == 64 {
		if b, err := hex.DecodeString(trimmed); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(trimmed); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if len([]byte(trimmed)) == 32 {
		return []byte(trimmed), nil
	}
	return nil, errors.New("crypto: master key must be 32 raw bytes, 64 hex chars, or base64-encoded 32 bytes")
}

// LoadKeyFromFile reads a master key from disk.
func LoadKeyFromFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) == 32 {
		return b, nil
	}
	return ParseKeyMaterial(string(b))
}

// ActiveKeyID returns the key_id used for new encryptions.
func (r *MasterKeyRing) ActiveKeyID() string {
	return r.activeKeyID
}

func buildAAD(secretName string, version int, kind string) []byte {
	return []byte(fmt.Sprintf("secret:%s:%d:%s", secretName, version, kind))
}

// Encrypt encrypts plaintext using AES-256-GCM with a random 12-byte nonce and
// binds secretName/version/kind into the GCM AAD.
func (r *MasterKeyRing) Encrypt(secretName string, version int, kind string, plaintext []byte) (keyID string, nonce, ciphertext []byte, sha256Hex string, err error) {
	if len(plaintext) == 0 {
		return "", nil, nil, "", errors.New("crypto: secret plaintext cannot be empty")
	}
	key := r.keys[r.activeKeyID]
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", nil, nil, "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", nil, nil, "", err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", nil, nil, "", err
	}
	aad := buildAAD(secretName, version, kind)
	ciphertext = gcm.Seal(nil, nonce, plaintext, aad)
	sum := sha256.Sum256(plaintext)
	return r.activeKeyID, nonce, ciphertext, hex.EncodeToString(sum[:]), nil
}

// Decrypt decrypts and authenticates a stored secret version.
func (r *MasterKeyRing) Decrypt(secretName string, version int, kind, keyID string, nonce, ciphertext []byte) ([]byte, error) {
	key, ok := r.keys[keyID]
	if !ok {
		return nil, fmt.Errorf("crypto: unknown master key_id %q", keyID)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("crypto: invalid nonce length %d", len(nonce))
	}
	aad := buildAAD(secretName, version, kind)
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("crypto: decrypt %q v%d: %w", secretName, version, err)
	}
	return plain, nil
}

// GenerateVirtualKeyToken generates a new `vk_<16chars>.<32B-base64url>` token.
func GenerateVirtualKeyToken() (keyID, rawToken string, err error) {
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return "", "", err
	}
	var sb strings.Builder
	sb.WriteString("vk_")
	for _, b := range idBytes {
		sb.WriteByte(keyIDAlphabet[int(b)%len(keyIDAlphabet)])
	}
	keyID = sb.String()

	var secBytes [32]byte
	if _, err := rand.Read(secBytes[:]); err != nil {
		return "", "", err
	}
	secretPart := base64.RawURLEncoding.EncodeToString(secBytes[:])
	return keyID, keyID + "." + secretPart, nil
}

// GenerateVirtualKeySecret rotates the secret part for an existing keyID.
func GenerateVirtualKeySecret(keyID string) (string, error) {
	var secBytes [32]byte
	if _, err := rand.Read(secBytes[:]); err != nil {
		return "", err
	}
	return keyID + "." + base64.RawURLEncoding.EncodeToString(secBytes[:]), nil
}

// ComputeVirtualKeyDigest computes the 32-byte HMAC-SHA256 verifier digest.
func ComputeVirtualKeyDigest(hmacKey []byte, rawToken string) []byte {
	mac := hmac.New(sha256.New, hmacKey)
	_, _ = mac.Write([]byte(rawToken))
	return mac.Sum(nil)
}

// EncodeTLSCertPayload validates a cert/key pair and encodes it for storage.
func EncodeTLSCertPayload(certPEM, keyPEM []byte) (encoded []byte, subject string, notBefore, notAfter time.Time, err error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, "", time.Time{}, time.Time{}, fmt.Errorf("invalid TLS keypair: %w", err)
	}
	if len(cert.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			subject = leaf.Subject.String()
			notBefore = leaf.NotBefore.UTC()
			notAfter = leaf.NotAfter.UTC()
		}
	}
	b, err := json.Marshal(TLSCertPayload{
		CertPEM: string(certPEM),
		KeyPEM:  string(keyPEM),
	})
	if err != nil {
		return nil, "", time.Time{}, time.Time{}, err
	}
	return b, subject, notBefore, notAfter, nil
}

// DecodeTLSCertPayload decodes a stored TLS_CERTIFICATE payload.
func DecodeTLSCertPayload(raw []byte) (certPEM, keyPEM []byte, err error) {
	var p TLSCertPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, nil, fmt.Errorf("decode tls cert payload: %w", err)
	}
	return []byte(p.CertPEM), []byte(p.KeyPEM), nil
}

// ValidateValidationContextPayload verifies a PEM CA bundle and extracts the
// earliest expiration timestamp across certificates.
func ValidateValidationContextPayload(caPEM []byte) (subject string, notBefore, notAfter time.Time, err error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return "", time.Time{}, time.Time{}, errors.New("invalid PEM in trusted_ca")
	}
	rest := caPEM
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		if subject == "" {
			subject = c.Subject.String()
		}
		if notBefore.IsZero() || c.NotBefore.Before(notBefore) {
			notBefore = c.NotBefore.UTC()
		}
		if notAfter.IsZero() || c.NotAfter.Before(notAfter) {
			notAfter = c.NotAfter.UTC()
		}
	}
	return subject, notBefore, notAfter, nil
}
