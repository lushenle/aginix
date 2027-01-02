package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	providerSecretVersionPrefix = "v1:"
	providerSecretNonceSize     = 12
)

// ProviderSecretAAD constructs the canonical domain-isolated AAD shared between Go and Rust.
func ProviderSecretAAD(kind, providerID string) []byte {
	return []byte("provider_secret_v1|" + kind + "|" + providerID)
}

// SealProviderSecret encrypts a provider secret using AES-256-GCM with a random 12-byte nonce
// and domain-isolated AAD (`provider_secret_v1|<kind>|<provider_id>`).
func SealProviderSecret(key []byte, kind, providerID, plaintext string) (string, error) {
	nonce := make([]byte, providerSecretNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	return sealProviderSecretWithNonce(key, kind, providerID, plaintext, nonce)
}

func sealProviderSecretWithNonce(key []byte, kind, providerID, plaintext string, nonce []byte) (string, error) {
	if len(key) != 32 {
		return "", errors.New("provider_secrets_aes_key must be 32 bytes")
	}
	if len(nonce) != providerSecretNonceSize {
		return "", errors.New("nonce must be 12 bytes")
	}
	if strings.TrimSpace(plaintext) == "" {
		return "", errors.New("provider secret plaintext must not be empty")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("init gcm: %w", err)
	}
	aad := ProviderSecretAAD(kind, providerID)
	ct := gcm.Seal(nil, nonce, []byte(plaintext), aad)
	combined := make([]byte, 0, len(nonce)+len(ct))
	combined = append(combined, nonce...)
	combined = append(combined, ct...)
	return providerSecretVersionPrefix + base64.StdEncoding.EncodeToString(combined), nil
}

// OpenProviderSecret decrypts a `v1:<base64(nonce||ciphertext||tag)>` provider secret and verifies AAD.
func OpenProviderSecret(key []byte, kind, providerID, sealed string) (string, error) {
	if len(key) != 32 {
		return "", errors.New("provider_secrets_aes_key must be 32 bytes")
	}
	if !strings.HasPrefix(sealed, providerSecretVersionPrefix) {
		return "", errors.New("unsupported provider secret version prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, providerSecretVersionPrefix))
	if err != nil {
		return "", fmt.Errorf("decode provider secret base64: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("init gcm: %w", err)
	}
	if len(raw) < providerSecretNonceSize+gcm.Overhead() {
		return "", errors.New("truncated provider secret ciphertext")
	}
	nonce := raw[:providerSecretNonceSize]
	ct := raw[providerSecretNonceSize:]
	pt, err := gcm.Open(nil, nonce, ct, ProviderSecretAAD(kind, providerID))
	if err != nil {
		return "", fmt.Errorf("decrypt provider secret: %w", err)
	}
	return string(pt), nil
}
