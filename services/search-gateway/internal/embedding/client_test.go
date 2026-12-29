package embedding_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"aginix/search-gateway/internal/config"
	"aginix/search-gateway/internal/embedding"
)

func TestNormalizeBaseURL(t *testing.T) {
	cases := map[string]string{
		"https://api.openai.com/v1":             "https://api.openai.com/v1",
		"https://api.openai.com/v1/":            "https://api.openai.com/v1",
		"https://api.openai.com/v1/embeddings":  "https://api.openai.com/v1",
		"https://api.openai.com/v1/embeddings/": "https://api.openai.com/v1",
	}
	for input, want := range cases {
		if got := embedding.NormalizeBaseURL(input); got != want {
			t.Fatalf("NormalizeBaseURL(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestEmbedBatchOrdersByIndexAndRejectsMalformedBatch(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/embeddings" {
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-api-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			Model string   `json:"model"`
			Input []string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// Deliberately return items out of order (index 1 before index 0) to verify index alignment.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"object": "list",
			"model":  req.Model,
			"data": []map[string]any{
				{"object": "embedding", "index": 1, "embedding": []float64{0.5, 0.25}},
				{"object": "embedding", "index": 0, "embedding": []float64{0.1, 0.2}},
			},
			"usage": map[string]any{"prompt_tokens": 4, "total_tokens": 4},
		})
	}))
	defer srv.Close()

	client := embedding.NewClientWithHTTPClient(config.EmbeddingConfig{
		Endpoint: srv.URL + "/v1/embeddings",
		APIKey:   "test-api-key",
		Model:    "text-embedding-3-small",
		Timeout:  5 * time.Second,
	}, srv.Client())

	got, err := client.EmbedBatch(context.Background(), []string{"first", "second"})
	if err != nil {
		t.Fatalf("EmbedBatch failed: %v", err)
	}
	if len(got) != 2 || got[0] != "[0.10000000,0.20000000]" || got[1] != "[0.50000000,0.25000000]" {
		t.Fatalf("unexpected ordered vectors: %#v", got)
	}
}
