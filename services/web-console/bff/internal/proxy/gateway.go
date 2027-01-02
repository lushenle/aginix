package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"aginix/web-console/internal/config"
	"aginix/web-console/internal/telemetry"
)

const maxGatewayResponseBytes = 4 * 1024 * 1024

// IsValidAPIKeyID enforces a strict, path-safe API key identifier format:
// 1..=128 ASCII [A-Za-z0-9._-], rejecting ".", "..", leading/trailing dots,
// slashes, percent signs, whitespace, and control characters.
func IsValidAPIKeyID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	if id == "." || id == ".." || id[0] == '.' || id[len(id)-1] == '.' {
		return false
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		isAlpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
		isDigit := ch >= '0' && ch <= '9'
		if !isAlpha && !isDigit && ch != '.' && ch != '_' && ch != '-' {
			return false
		}
	}
	return true
}

// AuditEventPayload matches search-gateway's POST /internal/v1/audit contract.
type AuditEventPayload struct {
	EventID            string  `json:"event_id"`
	Kind               string  `json:"kind"`
	Outcome            string  `json:"outcome"`
	RequestID          string  `json:"request_id"`
	TraceID            string  `json:"trace_id"`
	TenantFingerprint  *string `json:"tenant_fingerprint,omitempty"`
	SubjectFingerprint *string `json:"subject_fingerprint,omitempty"`
	PolicyVersion      *string `json:"policy_version,omitempty"`
	Operation          string  `json:"operation"`
	Reason             string  `json:"reason"`
	RelatedEventID     *string `json:"related_event_id,omitempty"`
}

// GatewayClient abstracts server-to-server HTTPS calls from BFF to search-gateway.
type GatewayClient interface {
	Healthz(ctx context.Context) bool
	Readyz(ctx context.Context) bool
	Metrics(ctx context.Context) (string, error)
	AuditEnabled() bool
	MaxKBBodyBytes() int64
	MaxKBUploadBytes() int64
	ListDocuments(ctx context.Context, rawQuery, requestID, traceID string) (RawResponse, error)
	GetDocument(ctx context.Context, docID, tenantID string, allowedScopes []string, requestID, traceID string) (RawResponse, error)
	ListDocumentChunks(ctx context.Context, docID, tenantID string, allowedScopes []string, limit, offset int, requestID, traceID string) (RawResponse, error)
	DocumentStats(ctx context.Context, tenantID string, allowedScopes []string, requestID, traceID string) (RawResponse, error)
	UpsertDocuments(ctx context.Context, body []byte, requestID, traceID string) (RawResponse, error)
	UploadDocument(ctx context.Context, body []byte, contentType string, allowedScopes []string, requestID, traceID string) (RawResponse, error)
	DeleteDocument(ctx context.Context, docID, tenantID string, allowedScopes []string, requestID, traceID string) (RawResponse, error)
	ListAuditEvents(ctx context.Context, rawQuery, requestID, traceID string) (RawResponse, error)
	InsertAuditEvent(ctx context.Context, event AuditEventPayload, requestID, traceID string) (int, error)
}

// ControlPlaneGatewayClient is an optional extension implemented by HTTPGatewayClient for
// dynamic tenant/policy/prompt/embedding control-plane operations.
type ControlPlaneGatewayClient interface {
	ControlPlaneEnabled() bool
	DoControlPlane(
		ctx context.Context,
		method, path, rawQuery string,
		body []byte,
		actorHeaders map[string]string,
		requestID, traceID string,
	) (RawResponse, error)
	ListAPIKeys(ctx context.Context, tenantID string, actorHeaders map[string]string, requestID, traceID string) (RawResponse, error)
	CreateAPIKey(ctx context.Context, body []byte, actorHeaders map[string]string, requestID, traceID string) (RawResponse, error)
	RotateAPIKey(ctx context.Context, keyID, rawQuery string, body []byte, actorHeaders map[string]string, requestID, traceID string) (RawResponse, error)
	RevokeAPIKey(ctx context.Context, keyID, rawQuery string, body []byte, actorHeaders map[string]string, requestID, traceID string) (RawResponse, error)
	UsageSummary(ctx context.Context, tenantID, from, to, requestID, traceID string) (RawResponse, error)
	ListModelPricing(ctx context.Context, actorHeaders map[string]string, requestID, traceID string) (RawResponse, error)
	UpsertModelPricing(ctx context.Context, body []byte, actorHeaders map[string]string, requestID, traceID string) (RawResponse, error)
}

// TraceGatewayClient is an optional extension implemented by HTTPGatewayClient for
// built-in redacted distributed trace ingestion and querying.
type TraceGatewayClient interface {
	TracesEnabled() bool
	IngestTraceBatch(ctx context.Context, body []byte) error
	ListTraces(ctx context.Context, rawQuery, requestID, traceID string) (RawResponse, error)
	GetTrace(ctx context.Context, traceID, lockedTenantFP, requestID, reqTraceID string) (RawResponse, error)
}

// KnowledgeSpaceGatewayClient is an optional extension implemented by HTTPGatewayClient for
// business-domain knowledge spaces, hierarchical folders, and document location moves.
type KnowledgeSpaceGatewayClient interface {
	DoKnowledgeSpace(
		ctx context.Context,
		method, path, rawQuery string,
		body []byte,
		requestID, traceID string,
	) (RawResponse, error)
}

// HTTPGatewayClient implements GatewayClient over strict TLS 1.2+ HTTPS with host allowlisting.
type HTTPGatewayClient struct {
	baseURL            string
	allowedHosts       []string
	searchAPIKey       string
	auditAPIKey        string
	controlPlaneAPIKey string
	maxKBBodyBytes     int64
	maxKBUploadBytes   int64
	client             *http.Client
}

// NewHTTPGatewayClient builds a validated HTTPS client for search-gateway.
func NewHTTPGatewayClient(cfg config.SearchGatewayUpstreamConfig) (*HTTPGatewayClient, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CACertPath != "" {
		pemBytes, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("read gateway CA cert: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("gateway CA bundle contains no valid PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	transport.TLSClientConfig = tlsCfg

	client := &http.Client{
		Transport: transport,
		Timeout:   cfg.Timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &HTTPGatewayClient{
		baseURL:            strings.TrimRight(cfg.BaseURL, "/"),
		allowedHosts:       append([]string(nil), cfg.AllowedHosts...),
		searchAPIKey:       cfg.SearchAPIKey,
		auditAPIKey:        cfg.AuditAPIKey,
		controlPlaneAPIKey: cfg.ControlPlaneAPIKey,
		maxKBBodyBytes:     cfg.MaxKBBodyBytes,
		maxKBUploadBytes:   cfg.MaxKBUploadBytes,
		client:             client,
	}, nil
}

// NewHTTPGatewayClientWithTransport builds a gateway client with a custom RoundTripper (for TLS tests).
func NewHTTPGatewayClientWithTransport(
	cfg config.SearchGatewayUpstreamConfig,
	rt http.RoundTripper,
) *HTTPGatewayClient {
	return &HTTPGatewayClient{
		baseURL:            strings.TrimRight(cfg.BaseURL, "/"),
		allowedHosts:       append([]string(nil), cfg.AllowedHosts...),
		searchAPIKey:       cfg.SearchAPIKey,
		auditAPIKey:        cfg.AuditAPIKey,
		controlPlaneAPIKey: cfg.ControlPlaneAPIKey,
		maxKBBodyBytes:     cfg.MaxKBBodyBytes,
		maxKBUploadBytes:   cfg.MaxKBUploadBytes,
		client: &http.Client{
			Transport: rt,
			Timeout:   cfg.Timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *HTTPGatewayClient) AuditEnabled() bool {
	return c != nil && c.auditAPIKey != ""
}

func (c *HTTPGatewayClient) MaxKBBodyBytes() int64 {
	if c == nil || c.maxKBBodyBytes <= 0 {
		return 4 * 1024 * 1024
	}
	return c.maxKBBodyBytes
}

func (c *HTTPGatewayClient) MaxKBUploadBytes() int64 {
	if c == nil || c.maxKBUploadBytes <= 0 {
		return 12 * 1024 * 1024
	}
	return c.maxKBUploadBytes
}

func (c *HTTPGatewayClient) newRequest(
	ctx context.Context,
	method, reqPath, rawQuery string,
	body io.Reader,
	bearerKey, requestID, traceID string,
) (*http.Request, error) {
	target := c.baseURL + reqPath
	if rawQuery != "" {
		target += "?" + rawQuery
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	if parsed.Scheme != "https" {
		return nil, errors.New("search-gateway upstream requires https://")
	}
	allowed := false
	for _, host := range c.allowedHosts {
		if strings.EqualFold(parsed.Hostname(), host) {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, errors.New("search-gateway host is not in allowlist")
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	if bearerKey != "" {
		req.Header.Set("Authorization", "Bearer "+bearerKey)
	}
	if requestID != "" {
		req.Header.Set("X-Request-Id", requestID)
	}
	if traceID != "" {
		req.Header.Set("X-Trace-Id", traceID)
	}
	telemetry.InjectHeaders(ctx, req.Header)
	return req, nil
}

func (c *HTTPGatewayClient) doRaw(req *http.Request) (RawResponse, error) {
	resp, err := c.client.Do(req)
	if err != nil {
		return RawResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxGatewayResponseBytes)
	if err != nil {
		return RawResponse{}, err
	}
	return RawResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        raw,
	}, nil
}

func (c *HTTPGatewayClient) Healthz(ctx context.Context) bool {
	req, err := c.newRequest(ctx, http.MethodGet, "/healthz", "", nil, "", "", "")
	if err != nil {
		return false
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode == http.StatusOK
}

func (c *HTTPGatewayClient) Readyz(ctx context.Context) bool {
	req, err := c.newRequest(ctx, http.MethodGet, "/readyz", "", nil, "", "", "")
	if err != nil {
		return false
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode == http.StatusOK
}

func (c *HTTPGatewayClient) Metrics(ctx context.Context) (string, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/metrics", "", nil, "", "", "")
	if err != nil {
		return "", err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("search-gateway /metrics returned HTTP %d", resp.StatusCode)
	}
	raw, err := readBounded(resp.Body, maxGatewayResponseBytes)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (c *HTTPGatewayClient) ListDocuments(ctx context.Context, rawQuery, requestID, traceID string) (RawResponse, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/v1/documents", rawQuery, nil, c.searchAPIKey, requestID, traceID)
	if err != nil {
		return RawResponse{}, err
	}
	return c.doRaw(req)
}

func (c *HTTPGatewayClient) traceAPIKey() string {
	if c == nil {
		return ""
	}
	if c.controlPlaneAPIKey != "" {
		return c.controlPlaneAPIKey
	}
	return c.auditAPIKey
}

// TracesEnabled reports whether search-gateway trace storage endpoints can be called.
func (c *HTTPGatewayClient) TracesEnabled() bool {
	return c.traceAPIKey() != ""
}

// IngestTraceBatch posts a redacted span batch to search-gateway POST /internal/v1/traces/batch.
func (c *HTTPGatewayClient) IngestTraceBatch(ctx context.Context, body []byte) error {
	key := c.traceAPIKey()
	if key == "" {
		return errors.New("trace gateway key is not configured")
	}
	req, err := c.newRequest(ctx, http.MethodPost, "/internal/v1/traces/batch", "", bytes.NewReader(body), key, "", "")
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("trace batch ingest returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// ListTraces proxies GET /internal/v1/traces with validated query filters.
func (c *HTTPGatewayClient) ListTraces(ctx context.Context, rawQuery, requestID, traceID string) (RawResponse, error) {
	key := c.traceAPIKey()
	if key == "" {
		return RawResponse{}, errors.New("trace gateway key is not configured")
	}
	req, err := c.newRequest(ctx, http.MethodGet, "/internal/v1/traces", rawQuery, nil, key, requestID, traceID)
	if err != nil {
		return RawResponse{}, err
	}
	return c.doRaw(req)
}

// GetTrace proxies GET /internal/v1/traces/:trace_id with optional tenant isolation lock.
func (c *HTTPGatewayClient) GetTrace(ctx context.Context, traceID, lockedTenantFP, requestID, reqTraceID string) (RawResponse, error) {
	key := c.traceAPIKey()
	if key == "" {
		return RawResponse{}, errors.New("trace gateway key is not configured")
	}
	q := url.Values{}
	if strings.TrimSpace(lockedTenantFP) != "" {
		q.Set("tenant_fp", strings.TrimSpace(lockedTenantFP))
	}
	req, err := c.newRequest(ctx, http.MethodGet, "/internal/v1/traces/"+url.PathEscape(traceID), q.Encode(), nil, key, requestID, reqTraceID)
	if err != nil {
		return RawResponse{}, err
	}
	return c.doRaw(req)
}

func (c *HTTPGatewayClient) GetDocument(ctx context.Context, docID, tenantID string, allowedScopes []string, requestID, traceID string) (RawResponse, error) {
	q := url.Values{}
	q.Set("tenant_id", tenantID)
	if len(allowedScopes) > 0 {
		q.Set("data_scopes", strings.Join(allowedScopes, ","))
	}
	req, err := c.newRequest(ctx, http.MethodGet, "/v1/documents/"+url.PathEscape(docID), q.Encode(), nil, c.searchAPIKey, requestID, traceID)
	if err != nil {
		return RawResponse{}, err
	}
	return c.doRaw(req)
}

func (c *HTTPGatewayClient) ListDocumentChunks(
	ctx context.Context,
	docID, tenantID string,
	allowedScopes []string,
	limit, offset int,
	requestID, traceID string,
) (RawResponse, error) {
	q := url.Values{}
	q.Set("tenant_id", tenantID)
	if len(allowedScopes) > 0 {
		q.Set("data_scopes", strings.Join(allowedScopes, ","))
	}
	if limit > 0 {
		q.Set("limit", fmt.Sprintf("%d", limit))
	}
	if offset > 0 {
		q.Set("offset", fmt.Sprintf("%d", offset))
	}
	req, err := c.newRequest(ctx, http.MethodGet, "/v1/documents/"+url.PathEscape(docID)+"/chunks", q.Encode(), nil, c.searchAPIKey, requestID, traceID)
	if err != nil {
		return RawResponse{}, err
	}
	return c.doRaw(req)
}

func (c *HTTPGatewayClient) DocumentStats(ctx context.Context, tenantID string, allowedScopes []string, requestID, traceID string) (RawResponse, error) {
	q := url.Values{}
	q.Set("tenant_id", tenantID)
	if len(allowedScopes) > 0 {
		q.Set("data_scopes", strings.Join(allowedScopes, ","))
	}
	req, err := c.newRequest(ctx, http.MethodGet, "/v1/document-stats", q.Encode(), nil, c.searchAPIKey, requestID, traceID)
	if err != nil {
		return RawResponse{}, err
	}
	return c.doRaw(req)
}

func (c *HTTPGatewayClient) UpsertDocuments(ctx context.Context, body []byte, requestID, traceID string) (RawResponse, error) {
	req, err := c.newRequest(ctx, http.MethodPost, "/v1/documents", "", bytes.NewReader(body), c.searchAPIKey, requestID, traceID)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.doRaw(req)
}

func (c *HTTPGatewayClient) UploadDocument(
	ctx context.Context,
	body []byte,
	contentType string,
	allowedScopes []string,
	requestID, traceID string,
) (RawResponse, error) {
	q := url.Values{}
	if len(allowedScopes) > 0 {
		q.Set("data_scopes", strings.Join(allowedScopes, ","))
	}
	req, err := c.newRequest(ctx, http.MethodPost, "/v1/documents/upload", q.Encode(), bytes.NewReader(body), c.searchAPIKey, requestID, traceID)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Content-Type", contentType)
	return c.doRaw(req)
}

func (c *HTTPGatewayClient) DeleteDocument(ctx context.Context, docID, tenantID string, allowedScopes []string, requestID, traceID string) (RawResponse, error) {
	q := url.Values{}
	q.Set("tenant_id", tenantID)
	if len(allowedScopes) > 0 {
		q.Set("data_scopes", strings.Join(allowedScopes, ","))
	}
	req, err := c.newRequest(ctx, http.MethodDelete, "/v1/documents/"+url.PathEscape(docID), q.Encode(), nil, c.searchAPIKey, requestID, traceID)
	if err != nil {
		return RawResponse{}, err
	}
	return c.doRaw(req)
}

// DoKnowledgeSpace forwards a knowledge space/folder/location request to search-gateway under SearchAPIKey.
func (c *HTTPGatewayClient) DoKnowledgeSpace(
	ctx context.Context,
	method, path, rawQuery string,
	body []byte,
	requestID, traceID string,
) (RawResponse, error) {
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := c.newRequest(ctx, method, path, rawQuery, reader, c.searchAPIKey, requestID, traceID)
	if err != nil {
		return RawResponse{}, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.doRaw(req)
}

func (c *HTTPGatewayClient) ListAuditEvents(ctx context.Context, rawQuery, requestID, traceID string) (RawResponse, error) {
	if !c.AuditEnabled() {
		return RawResponse{Status: http.StatusNotFound, Body: []byte(`{"error":"audit_not_configured"}`)}, nil
	}
	req, err := c.newRequest(ctx, http.MethodGet, "/internal/v1/audit/events", rawQuery, nil, c.auditAPIKey, requestID, traceID)
	if err != nil {
		return RawResponse{}, err
	}
	return c.doRaw(req)
}

func (c *HTTPGatewayClient) InsertAuditEvent(ctx context.Context, event AuditEventPayload, requestID, traceID string) (int, error) {
	if !c.AuditEnabled() {
		return http.StatusNotFound, nil
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		return 0, err
	}
	req, err := c.newRequest(ctx, http.MethodPost, "/internal/v1/audit", "", bytes.NewReader(encoded), c.auditAPIKey, requestID, traceID)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, nil
}

func (c *HTTPGatewayClient) ControlPlaneEnabled() bool {
	return c != nil && c.controlPlaneAPIKey != ""
}

func (c *HTTPGatewayClient) DoControlPlane(
	ctx context.Context,
	method, path, rawQuery string,
	body []byte,
	actorHeaders map[string]string,
	requestID, traceID string,
) (RawResponse, error) {
	if !c.ControlPlaneEnabled() {
		return RawResponse{
			Status: http.StatusServiceUnavailable,
			Body:   []byte(`{"error":"control_plane_not_configured"}`),
		}, nil
	}
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := c.newRequest(ctx, method, path, rawQuery, reader, c.controlPlaneAPIKey, requestID, traceID)
	if err != nil {
		return RawResponse{}, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range actorHeaders {
		if strings.TrimSpace(v) != "" {
			req.Header.Set(k, v)
		}
	}
	return c.doRaw(req)
}

func (c *HTTPGatewayClient) ListAPIKeys(
	ctx context.Context,
	tenantID string,
	actorHeaders map[string]string,
	requestID, traceID string,
) (RawResponse, error) {
	q := url.Values{}
	if strings.TrimSpace(tenantID) != "" {
		q.Set("tenant_id", strings.TrimSpace(tenantID))
	}
	return c.DoControlPlane(ctx, http.MethodGet, "/internal/v1/control-plane/api-keys", q.Encode(), nil, actorHeaders, requestID, traceID)
}

func (c *HTTPGatewayClient) CreateAPIKey(
	ctx context.Context,
	body []byte,
	actorHeaders map[string]string,
	requestID, traceID string,
) (RawResponse, error) {
	return c.DoControlPlane(ctx, http.MethodPost, "/internal/v1/control-plane/api-keys", "", body, actorHeaders, requestID, traceID)
}

func (c *HTTPGatewayClient) RotateAPIKey(
	ctx context.Context,
	keyID, rawQuery string,
	body []byte,
	actorHeaders map[string]string,
	requestID, traceID string,
) (RawResponse, error) {
	if !IsValidAPIKeyID(keyID) {
		return RawResponse{}, errors.New("invalid api key_id")
	}
	return c.DoControlPlane(ctx, http.MethodPost, "/internal/v1/control-plane/api-keys/"+url.PathEscape(keyID)+"/rotate", rawQuery, body, actorHeaders, requestID, traceID)
}

func (c *HTTPGatewayClient) RevokeAPIKey(
	ctx context.Context,
	keyID, rawQuery string,
	body []byte,
	actorHeaders map[string]string,
	requestID, traceID string,
) (RawResponse, error) {
	if !IsValidAPIKeyID(keyID) {
		return RawResponse{}, errors.New("invalid api key_id")
	}
	return c.DoControlPlane(ctx, http.MethodPost, "/internal/v1/control-plane/api-keys/"+url.PathEscape(keyID)+"/revoke", rawQuery, body, actorHeaders, requestID, traceID)
}

// UsageSummary proxies GET /internal/v1/usage/summary scoped to an authoritative tenant_id.
func (c *HTTPGatewayClient) UsageSummary(
	ctx context.Context,
	tenantID, from, to, requestID, traceID string,
) (RawResponse, error) {
	trimmedTenant := strings.TrimSpace(tenantID)
	if trimmedTenant == "" {
		return RawResponse{}, errors.New("tenant_id is required for usage summary")
	}
	q := url.Values{}
	q.Set("tenant_id", trimmedTenant)
	if trimmed := strings.TrimSpace(from); trimmed != "" {
		q.Set("from", trimmed)
	}
	if trimmed := strings.TrimSpace(to); trimmed != "" {
		q.Set("to", trimmed)
	}
	return c.DoControlPlane(ctx, http.MethodGet, "/internal/v1/usage/summary", q.Encode(), nil, nil, requestID, traceID)
}

// ListModelPricing proxies GET /internal/v1/control-plane/model-pricing.
func (c *HTTPGatewayClient) ListModelPricing(
	ctx context.Context,
	actorHeaders map[string]string,
	requestID, traceID string,
) (RawResponse, error) {
	return c.DoControlPlane(ctx, http.MethodGet, "/internal/v1/control-plane/model-pricing", "", nil, actorHeaders, requestID, traceID)
}

// UpsertModelPricing proxies PUT /internal/v1/control-plane/model-pricing.
func (c *HTTPGatewayClient) UpsertModelPricing(
	ctx context.Context,
	body []byte,
	actorHeaders map[string]string,
	requestID, traceID string,
) (RawResponse, error) {
	return c.DoControlPlane(ctx, http.MethodPut, "/internal/v1/control-plane/model-pricing", "", body, actorHeaders, requestID, traceID)
}
