package server

import (
	"strings"
	"testing"
)

func TestExtractAPIKeyRevokePayloadWithMixedTopLevelFields(t *testing.T) {
	rotateBody := []byte(`{
		"revoked_key": {"key_id": "key-2", "tenant_id": "tenant-ops", "status": "revoked", "expires_at": " 2027-06-15T12:00:00Z ", "revision": 2},
		"api_key": {"key_id": "key-3", "tenant_id": "tenant-ops", "status": "active", "revision": 1},
		"plaintext_key": "agx_eeff0011_rotatedsecret",
		"revision": 12,
		"global_revision": 12
	}`)
	got := string(extractAPIKeyRevokePayload(rotateBody, "revoked_key"))
	want := `{"expires_at":"2027-06-15T12:00:00Z"}`
	if got != want {
		t.Fatalf("extractAPIKeyRevokePayload(rotate) = %s, want %s", got, want)
	}

	for _, tc := range []struct {
		name  string
		body  string
		field string
	}{
		{"missing_expires_at", `{"revoked_key":{"key_id":"key-2"},"plaintext_key":"abc","revision":5}`, "revoked_key"},
		{"null_expires_at", `{"revoked_key":{"key_id":"key-2","expires_at":null},"revision":5}`, "revoked_key"},
		{"blank_expires_at", `{"revoked_key":{"expires_at":"   "},"revision":5}`, "revoked_key"},
		{"missing_field", `{"api_key":{"expires_at":"2027-01-01T00:00:00Z"},"revision":5}`, "revoked_key"},
		{"invalid_json", `{bad`, "revoked_key"},
	} {
		gotFallback := string(extractAPIKeyRevokePayload([]byte(tc.body), tc.field))
		if gotFallback != `{}` {
			t.Fatalf("%s: expected {}, got %s", tc.name, gotFallback)
		}
	}
}

func TestIsValidOIDCProviderIDAlignedWithRust(t *testing.T) {
	for _, valid := range []string{
		"okta",
		"Okta-Prod",
		"_corp_sso",
		"-edge_1",
		"A",
		strings.Repeat("a", 64),
	} {
		if !isValidOIDCProviderID(valid) {
			t.Fatalf("expected OIDC provider %q to be valid", valid)
		}
	}
	for _, invalid := range []string{
		"",
		"github",
		"GitHub",
		"GITHUB",
		"bad.id",
		"bad/id",
		"bad id",
		strings.Repeat("a", 65),
	} {
		if isValidOIDCProviderID(invalid) {
			t.Fatalf("expected OIDC provider %q to be invalid", invalid)
		}
	}
}
