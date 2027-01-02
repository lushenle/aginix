package store

import (
	"bytes"
	"testing"
)

func TestProviderSecretAESGCMVector(t *testing.T) {
	// Fixed cross-language test vector shared with Rust control_plane::tests::provider_secret_aes_gcm_cross_language_vector.
	key := bytes.Repeat([]byte{0x42}, 32)
	nonce := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
	const (
		kind       = "model_provider"
		providerID = "deepseek-dyn"
		plaintext  = "sk-cross-lang-test-secret-01"
	)

	sealed, err := sealProviderSecretWithNonce(key, kind, providerID, plaintext, nonce)
	if err != nil {
		t.Fatalf("sealProviderSecretWithNonce: %v", err)
	}
	const wantVector = "v1:AQIDBAUGBwgJCgsMxpELLz8cOnChttCmLaQaqePL7rVi/EUX+v/sKKZCHamtATrE99r77ofHOKA="
	if sealed != wantVector {
		t.Fatalf("sealed = %q, want %q", sealed, wantVector)
	}

	opened, err := OpenProviderSecret(key, kind, providerID, sealed)
	if err != nil {
		t.Fatalf("OpenProviderSecret: %v", err)
	}
	if opened != plaintext {
		t.Fatalf("opened = %q, want %q", opened, plaintext)
	}

	// Wrong providerID (AAD mismatch) must fail decryption.
	if _, err := OpenProviderSecret(key, kind, "other-provider", sealed); err == nil {
		t.Fatal("expected AAD mismatch to fail decryption")
	}
	// Wrong kind (AAD mismatch) must fail decryption.
	if _, err := OpenProviderSecret(key, "oidc_provider", providerID, sealed); err == nil {
		t.Fatal("expected kind AAD mismatch to fail decryption")
	}
	// Random nonce SealProviderSecret roundtrips cleanly.
	randomSealed, err := SealProviderSecret(key, kind, providerID, plaintext)
	if err != nil {
		t.Fatalf("SealProviderSecret: %v", err)
	}
	if randomSealed == sealed {
		t.Fatal("expected random nonce to differ from fixed vector")
	}
	if got, err := OpenProviderSecret(key, kind, providerID, randomSealed); err != nil || got != plaintext {
		t.Fatalf("random roundtrip failed: got=%q err=%v", got, err)
	}
}
