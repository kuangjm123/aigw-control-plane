package crypto

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const envelopeMagic uint32 = 0x454E5631 // "ENV1"

// KMSProvider wraps and unwraps 32-byte Data Encryption Keys (DEKs) using an
// external or local Key Encryption Key (KEK) for envelope encryption.
type KMSProvider interface {
	ActiveKeyID() string
	WrapDEK(ctx context.Context, dek []byte) (keyID string, wrapped []byte, err error)
	UnwrapDEK(ctx context.Context, keyID string, wrapped []byte) ([]byte, error)
}

// LocalKMSProvider adapts MasterKeyRing as a KEK provider for envelope encryption.
type LocalKMSProvider struct {
	Ring *MasterKeyRing
}

func (l *LocalKMSProvider) ActiveKeyID() string { return l.Ring.ActiveKeyID() }

func (l *LocalKMSProvider) WrapDEK(_ context.Context, dek []byte) (string, []byte, error) {
	keyID, nonce, ct, _, err := l.Ring.Encrypt("__dek__", 1, "DEK", dek)
	if err != nil {
		return "", nil, err
	}
	out := make([]byte, len(nonce)+len(ct))
	copy(out, nonce)
	copy(out[len(nonce):], ct)
	return keyID, out, nil
}

func (l *LocalKMSProvider) UnwrapDEK(_ context.Context, keyID string, wrapped []byte) ([]byte, error) {
	if len(wrapped) < 13 {
		return nil, errors.New("crypto: invalid wrapped DEK length")
	}
	return l.Ring.Decrypt("__dek__", 1, "DEK", keyID, wrapped[:12], wrapped[12:])
}

// VaultTransitKMSProvider integrates with HashiCorp Vault's Transit secrets
// engine for KEK wrapping/unwrapping without exposing KEK material to the CP.
type VaultTransitKMSProvider struct {
	Address    string // e.g. https://vault.internal:8200
	Token      string
	MountPath  string // default: "transit"
	KeyName    string // e.g. "aigw-master"
	HTTPClient *http.Client
}

func (v *VaultTransitKMSProvider) ActiveKeyID() string {
	return "vault:" + v.mount() + ":" + v.KeyName
}

func (v *VaultTransitKMSProvider) client() *http.Client {
	if v.HTTPClient != nil {
		return v.HTTPClient
	}
	return &http.Client{Timeout: 5 * time.Second}
}

func (v *VaultTransitKMSProvider) mount() string {
	if v.MountPath == "" {
		return "transit"
	}
	return strings.Trim(v.MountPath, "/")
}

func (v *VaultTransitKMSProvider) WrapDEK(ctx context.Context, dek []byte) (string, []byte, error) {
	body, _ := json.Marshal(map[string]string{
		"plaintext": base64.StdEncoding.EncodeToString(dek),
	})
	url := strings.TrimRight(v.Address, "/") + "/v1/" + v.mount() + "/encrypt/" + v.KeyName
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", v.Token)
	resp, err := v.client().Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", nil, fmt.Errorf("vault transit encrypt status=%d: %s", resp.StatusCode, string(raw))
	}
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", nil, err
	}
	if out.Data.Ciphertext == "" {
		return "", nil, errors.New("vault transit returned empty ciphertext")
	}
	return v.ActiveKeyID(), []byte(out.Data.Ciphertext), nil
}

func (v *VaultTransitKMSProvider) UnwrapDEK(ctx context.Context, _ string, wrapped []byte) ([]byte, error) {
	body, _ := json.Marshal(map[string]string{
		"ciphertext": string(wrapped),
	})
	url := strings.TrimRight(v.Address, "/") + "/v1/" + v.mount() + "/decrypt/" + v.KeyName
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", v.Token)
	resp, err := v.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("vault transit decrypt status=%d: %s", resp.StatusCode, string(raw))
	}
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Data.Plaintext)
}

// EnvelopeCipher performs KEK/DEK envelope encryption: each secret version gets
// a fresh random 32-byte AES-256-GCM DEK wrapped by KMSProvider.
type EnvelopeCipher struct {
	KMS KMSProvider
}

// Encrypt generates a fresh DEK, encrypts plaintext with AES-256-GCM + AAD,
// wraps the DEK via KMS, and returns an ENV1-framed ciphertext blob.
func (e *EnvelopeCipher) Encrypt(ctx context.Context, secretName string, version int, kind string, plaintext []byte) (keyID string, nonce, framedCT []byte, sha256Hex string, err error) {
	if len(plaintext) == 0 {
		return "", nil, nil, "", errors.New("crypto: secret plaintext cannot be empty")
	}
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return "", nil, nil, "", err
	}
	block, err := aes.NewCipher(dek)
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
	ct := gcm.Seal(nil, nonce, plaintext, buildAAD(secretName, version, kind))

	keyID, wrappedDEK, err := e.KMS.WrapDEK(ctx, dek)
	if err != nil {
		return "", nil, nil, "", fmt.Errorf("crypto: wrap DEK: %w", err)
	}
	for i := range dek {
		dek[i] = 0
	}

	// Frame: 4B magic ("ENV1") | 2B len(wrappedDEK) | wrappedDEK | ct
	framedCT = make([]byte, 6+len(wrappedDEK)+len(ct))
	binary.BigEndian.PutUint32(framedCT[0:4], envelopeMagic)
	binary.BigEndian.PutUint16(framedCT[4:6], uint16(len(wrappedDEK)))
	copy(framedCT[6:6+len(wrappedDEK)], wrappedDEK)
	copy(framedCT[6+len(wrappedDEK):], ct)

	sum := sha256.Sum256(plaintext)
	return keyID, nonce, framedCT, hex.EncodeToString(sum[:]), nil
}

// Decrypt unwraps the DEK from an ENV1-framed ciphertext and decrypts plaintext.
func (e *EnvelopeCipher) Decrypt(ctx context.Context, secretName string, version int, kind, keyID string, nonce, framedCT []byte) ([]byte, error) {
	if len(framedCT) < 6 || binary.BigEndian.Uint32(framedCT[0:4]) != envelopeMagic {
		return nil, errors.New("crypto: ciphertext is not ENV1 envelope-framed")
	}
	wLen := int(binary.BigEndian.Uint16(framedCT[4:6]))
	if len(framedCT) < 6+wLen {
		return nil, errors.New("crypto: truncated ENV1 envelope")
	}
	wrappedDEK := framedCT[6 : 6+wLen]
	ct := framedCT[6+wLen:]
	dek, err := e.KMS.UnwrapDEK(ctx, keyID, wrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("crypto: unwrap DEK: %w", err)
	}
	defer func() {
		for i := range dek {
			dek[i] = 0
		}
	}()
	block, err := aes.NewCipher(dek)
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
	return gcm.Open(nil, nonce, ct, buildAAD(secretName, version, kind))
}
