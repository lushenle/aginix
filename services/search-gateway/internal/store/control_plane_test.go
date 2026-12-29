package store_test

import (
	"errors"
	"strings"
	"testing"

	"aginix/search-gateway/internal/store"
)

func TestValidateAndNormalizeTenantPolicyRejectsControlCharsInModelRouting(t *testing.T) {
	strPtr := func(s string) *string { return &s }

	// Valid trimmed primary and fallback identifiers succeed; whitespace-only optional fields clear to nil.
	valid, err := store.ValidateAndNormalizeTenantPolicy(store.TenantPolicyRecord{
		TenantID:       "tenant-a",
		ChatProviderID: strPtr(" primary "),
		ChatModel:      strPtr(" gpt-4o "),
		ChatFallbackModels: []store.ModelRouteTarget{
			{ProviderID: " secondary ", Model: " gpt-4o-mini "},
		},
	})
	if err != nil {
		t.Fatalf("expected valid tenant policy to pass, got %v", err)
	}
	if valid.ChatProviderID == nil || *valid.ChatProviderID != "primary" ||
		valid.ChatModel == nil || *valid.ChatModel != "gpt-4o" {
		t.Fatalf("expected trimmed primary routing fields, got provider=%v model=%v", valid.ChatProviderID, valid.ChatModel)
	}
	if len(valid.ChatFallbackModels) != 1 ||
		valid.ChatFallbackModels[0].ProviderID != "secondary" ||
		valid.ChatFallbackModels[0].Model != "gpt-4o-mini" {
		t.Fatalf("expected trimmed fallback routing fields, got %+v", valid.ChatFallbackModels)
	}

	cleared, err := store.ValidateAndNormalizeTenantPolicy(store.TenantPolicyRecord{
		TenantID:       "tenant-a",
		ChatProviderID: strPtr("   "),
		ChatModel:      strPtr(""),
	})
	if err != nil {
		t.Fatalf("expected whitespace-only optional model fields to clear cleanly, got %v", err)
	}
	if cleared.ChatProviderID != nil || cleared.ChatModel != nil {
		t.Fatalf("expected cleared optional model fields to be nil, got provider=%v model=%v", cleared.ChatProviderID, cleared.ChatModel)
	}

	controlInputs := []struct {
		name string
		val  string
	}{
		{"NUL", "bad\x00value"},
		{"LF", "bad\nvalue"},
		{"CR", "bad\rvalue"},
		{"TAB", "bad\tvalue"},
		{"US", "bad\x1fvalue"},
		{"DEL", "bad\x7fvalue"},
	}
	for _, tc := range controlInputs {
		t.Run("chat_provider_id/"+tc.name, func(t *testing.T) {
			_, err := store.ValidateAndNormalizeTenantPolicy(store.TenantPolicyRecord{
				TenantID:       "tenant-a",
				ChatProviderID: strPtr(tc.val),
			})
			if !errors.Is(err, store.ErrInvalidControlPlaneInput) {
				t.Fatalf("expected ErrInvalidControlPlaneInput for chat_provider_id %q, got %v", tc.val, err)
			}
		})
		t.Run("chat_model/"+tc.name, func(t *testing.T) {
			_, err := store.ValidateAndNormalizeTenantPolicy(store.TenantPolicyRecord{
				TenantID:  "tenant-a",
				ChatModel: strPtr(tc.val),
			})
			if !errors.Is(err, store.ErrInvalidControlPlaneInput) {
				t.Fatalf("expected ErrInvalidControlPlaneInput for chat_model %q, got %v", tc.val, err)
			}
		})
		t.Run("fallback_provider_id/"+tc.name, func(t *testing.T) {
			_, err := store.ValidateAndNormalizeTenantPolicy(store.TenantPolicyRecord{
				TenantID: "tenant-a",
				ChatFallbackModels: []store.ModelRouteTarget{
					{ProviderID: tc.val, Model: "gpt-4o"},
				},
			})
			if !errors.Is(err, store.ErrInvalidControlPlaneInput) {
				t.Fatalf("expected ErrInvalidControlPlaneInput for fallback provider_id %q, got %v", tc.val, err)
			}
		})
		t.Run("fallback_model/"+tc.name, func(t *testing.T) {
			_, err := store.ValidateAndNormalizeTenantPolicy(store.TenantPolicyRecord{
				TenantID: "tenant-a",
				ChatFallbackModels: []store.ModelRouteTarget{
					{ProviderID: "openai", Model: tc.val},
				},
			})
			if !errors.Is(err, store.ErrInvalidControlPlaneInput) {
				t.Fatalf("expected ErrInvalidControlPlaneInput for fallback model %q, got %v", tc.val, err)
			}
		})
	}

	overlong := strings.Repeat("a", 129)
	if _, err := store.ValidateAndNormalizeTenantPolicy(store.TenantPolicyRecord{
		TenantID:       "tenant-a",
		ChatProviderID: strPtr(overlong),
	}); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
		t.Fatalf("expected ErrInvalidControlPlaneInput for >128 char chat_provider_id, got %v", err)
	}
	if _, err := store.ValidateAndNormalizeTenantPolicy(store.TenantPolicyRecord{
		TenantID:  "tenant-a",
		ChatModel: strPtr(overlong),
	}); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
		t.Fatalf("expected ErrInvalidControlPlaneInput for >128 char chat_model, got %v", err)
	}
}

func TestValidateModelPricingRejectsControlChars(t *testing.T) {
	badValues := []string{
		"openai\x00evil",
		"openai\nevil",
		"openai\revil",
		"openai\tevil",
		"openai\x1fevil",
		"openai\x7fevil",
	}
	for _, bad := range badValues {
		if _, err := store.ValidateModelPricing(store.ModelPricingRecord{
			ProviderID: bad,
			Model:      "gpt-4o",
		}); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
			t.Fatalf("expected ErrInvalidControlPlaneInput for pricing provider_id %q, got %v", bad, err)
		}
		if _, err := store.ValidateModelPricing(store.ModelPricingRecord{
			ProviderID: "openai",
			Model:      bad,
		}); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
			t.Fatalf("expected ErrInvalidControlPlaneInput for pricing model %q, got %v", bad, err)
		}
	}
}
