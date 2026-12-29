package embedding

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openai/openai-go"
	"github.com/openai/openai-go/option"

	"aginix/search-gateway/internal/config"
)

// Provider generates pgvector-formatted embedding literals for text queries and documents.
type Provider interface {
	Enabled() bool
	Embed(ctx context.Context, text string) (string, error)
	EmbedBatch(ctx context.Context, texts []string) ([]string, error)
}

// Client wraps the official OpenAI Go SDK for OpenAI-compatible /v1/embeddings endpoints.
type Client struct {
	cfg config.EmbeddingConfig
	sdk openai.Client
}

// NewClient creates an OpenAI SDK embedding client with redirects disabled and TLS 1.2+ enforced.
func NewClient(cfg config.EmbeddingConfig) *Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConns:    32,
		IdleConnTimeout: 90 * time.Second,
	}
	httpClient := &http.Client{
		Timeout:   cfg.Timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return NewClientWithHTTPClient(cfg, httpClient)
}

// NewClientWithHTTPClient constructs an embedding client with a custom HTTP client (used by tests).
func NewClientWithHTTPClient(cfg config.EmbeddingConfig, httpClient *http.Client) *Client {
	opts := []option.RequestOption{
		option.WithAPIKey(cfg.APIKey),
		option.WithHTTPClient(httpClient),
		option.WithMaxRetries(2),
	}
	if baseURL := NormalizeBaseURL(cfg.Endpoint); baseURL != "" {
		opts = append(opts, option.WithBaseURL(baseURL))
	}
	return &Client{
		cfg: cfg,
		sdk: openai.NewClient(opts...),
	}
}

// NormalizeBaseURL accepts either an OpenAI base URL (e.g. `https://api.openai.com/v1`) or a full
// embeddings URL (`https://api.openai.com/v1/embeddings`) and returns the base URL expected by the SDK.
func NormalizeBaseURL(endpoint string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if trimmed == "" {
		return ""
	}
	return strings.TrimSuffix(trimmed, "/embeddings")
}

// Enabled reports whether embedding generation is configured.
func (c *Client) Enabled() bool {
	return c != nil && c.cfg.Enabled()
}

// Embed generates a single pgvector literal `[v1,v2,...]` for `text`.
func (c *Client) Embed(ctx context.Context, text string) (string, error) {
	if !c.Enabled() {
		return "", nil
	}
	vectors, err := c.EmbedBatch(ctx, []string{text})
	if err != nil {
		return "", err
	}
	if len(vectors) != 1 {
		return "", errors.New("embedding response contained no vectors")
	}
	return vectors[0], nil
}

// EmbedBatch generates pgvector literals for all input texts in a single OpenAI SDK request,
// matching each output strictly by its returned `index`.
func (c *Client) EmbedBatch(ctx context.Context, texts []string) ([]string, error) {
	if !c.Enabled() || len(texts) == 0 {
		return nil, nil
	}
	resp, err := c.sdk.Embeddings.New(ctx, openai.EmbeddingNewParams{
		Model: openai.EmbeddingModel(c.cfg.Model),
		Input: openai.EmbeddingNewParamsInputUnion{
			OfArrayOfStrings: texts,
		},
		EncodingFormat: openai.EmbeddingNewParamsEncodingFormatFloat,
	})
	if err != nil {
		return nil, err
	}
	if len(resp.Data) != len(texts) {
		return nil, fmt.Errorf("embedding response count mismatch: got %d, want %d", len(resp.Data), len(texts))
	}
	out := make([]string, len(texts))
	seen := make([]bool, len(texts))
	for _, item := range resp.Data {
		if item.Index < 0 || int(item.Index) >= len(texts) {
			return nil, fmt.Errorf("embedding response index out of range: %d", item.Index)
		}
		idx := int(item.Index)
		if seen[idx] {
			return nil, fmt.Errorf("embedding response contains duplicate index: %d", idx)
		}
		formatted, err := FormatVector(item.Embedding)
		if err != nil {
			return nil, err
		}
		out[idx] = formatted
		seen[idx] = true
	}
	return out, nil
}

// FormatVector validates and encodes a numeric slice into a pgvector literal `[v1,v2,...]`.
func FormatVector(values []float64) (string, error) {
	if len(values) == 0 {
		return "", errors.New("embedding vector must not be empty")
	}
	var b strings.Builder
	b.Grow(len(values)*12 + 2)
	b.WriteByte('[')
	for i, v := range values {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return "", errors.New("embedding vector contains non-finite value")
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(v, 'f', 8, 64))
	}
	b.WriteByte(']')
	return b.String(), nil
}
