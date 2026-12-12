package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestMasterKeyRingEncryptDecrypt(t *testing.T) {
	k1 := bytes.Repeat([]byte{0x11}, 32)
	k2 := bytes.Repeat([]byte{0x22}, 32)
	ring, err := NewMasterKeyRing("v2", map[string][]byte{"v1": k1, "v2": k2})
	if err != nil {
		t.Fatalf("NewMasterKeyRing: %v", err)
	}

	plain := []byte("sk-live-super-secret-openai-key")
	keyID, nonce, ct, sum, err := ring.Encrypt("sds/openai-1", 1, "GENERIC", plain)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if keyID != "v2" || len(nonce) != 12 || len(ct) == 0 || len(sum) != 64 {
		t.Fatalf("unexpected encrypt output: keyID=%q nonce=%d ct=%d sum=%d", keyID, len(nonce), len(ct), len(sum))
	}

	got, err := ring.Decrypt("sds/openai-1", 1, "GENERIC", keyID, nonce, ct)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("Decrypt mismatch: got %q, want %q", got, plain)
	}

	// AAD mismatch must fail authentication.
	if _, err := ring.Decrypt("sds/other", 1, "GENERIC", keyID, nonce, ct); err == nil {
		t.Fatal("expected error when AAD secretName differs")
	}
	if _, err := ring.Decrypt("sds/openai-1", 2, "GENERIC", keyID, nonce, ct); err == nil {
		t.Fatal("expected error when AAD version differs")
	}

	// Old key v1 can still decrypt data encrypted under v1.
	oldRing, _ := NewMasterKeyRing("v1", map[string][]byte{"v1": k1})
	okID, oNonce, oCT, _, err := oldRing.Encrypt("sds/legacy", 1, "GENERIC", plain)
	if err != nil {
		t.Fatalf("old Encrypt: %v", err)
	}
	gotLegacy, err := ring.Decrypt("sds/legacy", 1, "GENERIC", okID, oNonce, oCT)
	if err != nil || !bytes.Equal(gotLegacy, plain) {
		t.Fatalf("decrypt legacy key failed: %v", err)
	}
}

func TestEncodeTLSCertPayload(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "aigw.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	encoded, subj, nb, na, err := EncodeTLSCertPayload(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("EncodeTLSCertPayload: %v", err)
	}
	if subj == "" || nb.IsZero() || na.IsZero() {
		t.Fatalf("expected non-empty cert metadata: subj=%q nb=%v na=%v", subj, nb, na)
	}
	gotCert, gotKey, err := DecodeTLSCertPayload(encoded)
	if err != nil || !bytes.Equal(gotCert, certPEM) || !bytes.Equal(gotKey, keyPEM) {
		t.Fatalf("DecodeTLSCertPayload mismatch: err=%v", err)
	}
}
