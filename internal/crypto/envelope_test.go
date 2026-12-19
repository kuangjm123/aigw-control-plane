package crypto

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEnvelopeCipherLocalAndVaultTransit(t *testing.T) {
	ring, err := NewEphemeralKeyRing()
	if err != nil {
		t.Fatal(err)
	}
	env := &EnvelopeCipher{KMS: &LocalKMSProvider{Ring: ring}}
	ctx := context.Background()

	keyID, nonce, ct, sha, err := env.Encrypt(ctx, "sds/openai", 1, "GENERIC", []byte("sk-live-secret"))
	if err != nil {
		t.Fatalf("local envelope encrypt: %v", err)
	}
	if keyID != "v1" || sha == "" {
		t.Fatalf("unexpected keyID=%q sha=%q", keyID, sha)
	}
	plain, err := env.Decrypt(ctx, "sds/openai", 1, "GENERIC", keyID, nonce, ct)
	if err != nil {
		t.Fatalf("local envelope decrypt: %v", err)
	}
	if !bytes.Equal(plain, []byte("sk-live-secret")) {
		t.Fatalf("got %q, want sk-live-secret", string(plain))
	}

	// Verify AAD tamper detection.
	if _, err := env.Decrypt(ctx, "sds/other", 1, "GENERIC", keyID, nonce, ct); err == nil {
		t.Fatal("expected AAD mismatch error on tampered secretName")
	}

	// Verify Vault Transit HTTP client against mock Vault server.
	vaultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "hvs.test-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.HasSuffix(r.URL.Path, "/encrypt/aigw-kek") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]string{"ciphertext": "vault:v1:" + req["plaintext"]},
			})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/decrypt/aigw-kek") {
			pt := strings.TrimPrefix(req["ciphertext"], "vault:v1:")
			if _, err := base64.StdEncoding.DecodeString(pt); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]string{"plaintext": pt},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer vaultSrv.Close()

	vaultEnv := &EnvelopeCipher{
		KMS: &VaultTransitKMSProvider{
			Address: vaultSrv.URL,
			Token:   "hvs.test-token",
			KeyName: "aigw-kek",
		},
	}
	vKeyID, vNonce, vCT, _, err := vaultEnv.Encrypt(ctx, "sds/anthropic", 2, "GENERIC", []byte("sk-ant-secret"))
	if err != nil {
		t.Fatalf("vault envelope encrypt: %v", err)
	}
	vPlain, err := vaultEnv.Decrypt(ctx, "sds/anthropic", 2, "GENERIC", vKeyID, vNonce, vCT)
	if err != nil {
		t.Fatalf("vault envelope decrypt: %v", err)
	}
	if string(vPlain) != "sk-ant-secret" {
		t.Fatalf("vault decrypted = %q, want sk-ant-secret", string(vPlain))
	}
}
