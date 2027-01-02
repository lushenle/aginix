package store

import (
	"errors"
	"testing"
)

func TestValidateDynamicProvidersRejectsPrivateLoopbackAndMetadataSSRF(t *testing.T) {
	blockedHosts := []struct {
		host     string
		endpoint string
	}{
		{"127.0.0.1", "https://127.0.0.1/v1/chat/completions"},
		{"::1", "https://[::1]/v1/chat/completions"},
		{"169.254.169.254", "https://169.254.169.254/latest/meta-data/"},
		{"10.0.0.1", "https://10.0.0.1/v1/chat/completions"},
		{"192.168.1.10", "https://192.168.1.10/v1/chat/completions"},
		{"100.64.0.1", "https://100.64.0.1/v1/chat/completions"},
		{"localhost", "https://localhost/v1/chat/completions"},
		{"metadata.google.internal", "https://metadata.google.internal/computeMetadata/v1/"},
		{"search-gateway", "https://search-gateway:8443/v1/documents"},
		{"api.aginix.svc.cluster.local", "https://api.aginix.svc.cluster.local/v1"},
	}

	for _, tc := range blockedHosts {
		_, err := ValidateDynamicModelProvider(DynamicModelProviderRecord{
			ProviderID:   "dyn-ssrf",
			DisplayName:  "SSRF Probe",
			Endpoint:     tc.endpoint,
			AllowedHosts: []string{tc.host},
			DefaultModel: "gpt-4o-mini",
			TimeoutSecs:  15,
		})
		if !errors.Is(err, ErrInvalidControlPlaneInput) {
			t.Fatalf("expected ErrInvalidControlPlaneInput for host %q, got %v", tc.host, err)
		}
	}

	// Valid public HTTPS provider succeeds.
	valid, err := ValidateDynamicModelProvider(DynamicModelProviderRecord{
		ProviderID:   "deepseek-dyn",
		DisplayName:  "DeepSeek",
		Endpoint:     "https://api.deepseek.com/v1/chat/completions",
		AllowedHosts: []string{"api.deepseek.com"},
		DefaultModel: "deepseek-chat",
		TimeoutSecs:  20,
	})
	if err != nil {
		t.Fatalf("expected valid public provider to pass, got %v", err)
	}
	if valid.ProviderID != "deepseek-dyn" {
		t.Fatalf("unexpected provider_id %q", valid.ProviderID)
	}
}
