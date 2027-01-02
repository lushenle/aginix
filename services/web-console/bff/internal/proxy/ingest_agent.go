package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"aginix/web-console/internal/config"
)

const maxIngestAgentResponseBytes = 4 * 1024 * 1024

// IngestAgentClient abstracts internal HTTP calls from BFF to the standalone Python ingest-agent service.
type IngestAgentClient interface {
	DoJSON(ctx context.Context, method, path, rawQuery string, body []byte, requestID, traceID string) (RawResponse, error)
	UploadBatch(ctx context.Context, body []byte, contentType, requestID, traceID string) (RawResponse, error)
}

// HTTPIngestAgentClient implements IngestAgentClient with host allowlisting and Bearer auth.
type HTTPIngestAgentClient struct {
	baseURL      string
	allowedHosts map[string]struct{}
	apiKey       string
	client       *http.Client
}

// NewHTTPIngestAgentClient constructs a bounded HTTP client for ingest-agent.
func NewHTTPIngestAgentClient(cfg config.IngestAgentUpstreamConfig) (*HTTPIngestAgentClient, error) {
	return NewHTTPIngestAgentClientWithTransport(cfg, nil)
}

// NewHTTPIngestAgentClientWithTransport constructs an ingest-agent client with a custom transport (for tests).
func NewHTTPIngestAgentClientWithTransport(cfg config.IngestAgentUpstreamConfig, rt http.RoundTripper) (*HTTPIngestAgentClient, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid ingest_agent base_url")
	}
	allowed := make(map[string]struct{}, len(cfg.AllowedHosts))
	for _, h := range cfg.AllowedHosts {
		allowed[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	if len(allowed) > 0 {
		if _, ok := allowed[strings.ToLower(u.Hostname())]; !ok {
			return nil, fmt.Errorf("ingest_agent host %q not in allowed_hosts", u.Hostname())
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 60 * 1e9
	}
	return &HTTPIngestAgentClient{
		baseURL:      strings.TrimRight(cfg.BaseURL, "/"),
		allowedHosts: allowed,
		apiKey:       cfg.APIKey,
		client: &http.Client{
			Timeout:   timeout,
			Transport: rt,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *HTTPIngestAgentClient) do(
	ctx context.Context,
	method, path, rawQuery string,
	body []byte,
	contentType, requestID, traceID string,
) (RawResponse, error) {
	target := c.baseURL + path
	if rawQuery != "" {
		target += "?" + rawQuery
	}
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if requestID != "" {
		req.Header.Set("X-Request-Id", requestID)
	}
	if traceID != "" {
		req.Header.Set("X-Trace-Id", traceID)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return RawResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxIngestAgentResponseBytes+1))
	if err != nil {
		return RawResponse{}, err
	}
	if int64(len(raw)) > maxIngestAgentResponseBytes {
		return RawResponse{}, fmt.Errorf("ingest_agent response exceeded limit")
	}
	return RawResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        raw,
	}, nil
}

func (c *HTTPIngestAgentClient) DoJSON(ctx context.Context, method, path, rawQuery string, body []byte, requestID, traceID string) (RawResponse, error) {
	ct := ""
	if len(body) > 0 {
		ct = "application/json"
	}
	return c.do(ctx, method, path, rawQuery, body, ct, requestID, traceID)
}

func (c *HTTPIngestAgentClient) UploadBatch(ctx context.Context, body []byte, contentType, requestID, traceID string) (RawResponse, error) {
	return c.do(ctx, http.MethodPost, "/v1/upload-batch", "", body, contentType, requestID, traceID)
}
