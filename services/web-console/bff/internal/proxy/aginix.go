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

const (
	maxUpstreamResponseBytes = 2 * 1024 * 1024
	maxAuthResponseBytes     = 64 * 1024
)

// IdentityProjection matches aginix-server's GET /v1/auth/me response contract.
type IdentityProjection struct {
	SubjectFingerprint   string   `json:"subject_fingerprint"`
	TenantFingerprint    string   `json:"tenant_fingerprint"`
	TenantID             string   `json:"tenant_id"`
	Permissions          []string `json:"permissions"`
	DataScopes           []string `json:"data_scopes"`
	AvailableTenants     []string `json:"available_tenants,omitempty"`
	PolicyVersion        string   `json:"policy_version"`
	AuthenticationSource string   `json:"authentication_source"`
	ExpiresAtUnixSecs    *int64   `json:"expires_at_unix_secs"`
}

// TenantCandidate represents one tenant option returned when explicit tenant selection is required.
type TenantCandidate struct {
	TenantID    string   `json:"tenant_id"`
	Permissions []string `json:"permissions"`
	DataScopes  []string `json:"data_scopes"`
}

// PublicOIDCProvider describes one configured OIDC SSO provider returned by GET /v1/auth/providers.
type PublicOIDCProvider struct {
	ProviderID  string `json:"provider_id"`
	DisplayName string `json:"display_name"`
}

// AuthProvidersSummary matches aginix-server's GET /v1/auth/providers payload.
type AuthProvidersSummary struct {
	GitHubEnabled bool                 `json:"github_enabled"`
	OIDCProviders []PublicOIDCProvider `json:"oidc_providers"`
}

// OAuthStartResult carries the upstream redirect and binding cookie from /auth/github/start.
type OAuthStartResult struct {
	Status        int
	Location      string
	BindingCookie string
}

// OAuthCallbackResult carries the issued Aginix session token from /auth/github/callback.
type OAuthCallbackResult struct {
	Status         int
	StatusTag      string            `json:"status"`
	SessionToken   string            `json:"session_token"`
	SelectionToken string            `json:"selection_token"`
	TenantID       string            `json:"tenant_id"`
	Tenants        []TenantCandidate `json:"tenants"`
	ExpiresInSecs  int64             `json:"expires_in_secs"`
}

// RawResponse holds a bounded upstream response body and status code.
type RawResponse struct {
	Status      int
	ContentType string
	Body        []byte
	RequestID   string
	TraceID     string
}

// AginixClient abstracts server-to-server calls from BFF to aginix-server.
type AginixClient interface {
	Healthz(ctx context.Context) bool
	Readyz(ctx context.Context) bool
	Metrics(ctx context.Context) (string, error)
	AuthProviders(ctx context.Context, requestID, traceID string) (AuthProvidersSummary, int, error)
	OAuthStart(ctx context.Context, requestID, traceID string) (OAuthStartResult, error)
	OAuthCallback(ctx context.Context, rawQuery, bindingCookie, requestID, traceID string) (OAuthCallbackResult, error)
	OidcStart(ctx context.Context, provider, requestID, traceID string) (OAuthStartResult, error)
	OidcCallback(ctx context.Context, provider, rawQuery, bindingCookie, requestID, traceID string) (OAuthCallbackResult, error)
	PeekTenantSelection(ctx context.Context, selectionToken, requestID, traceID string) ([]TenantCandidate, int, error)
	OidcPeekTenantSelection(ctx context.Context, selectionToken, requestID, traceID string) ([]TenantCandidate, int, error)
	SelectTenant(ctx context.Context, selectionToken, tenantID, requestID, traceID string) (OAuthCallbackResult, error)
	OidcSelectTenant(ctx context.Context, selectionToken, tenantID, requestID, traceID string) (OAuthCallbackResult, error)
	SwitchTenant(ctx context.Context, bearerToken, tenantID, requestID, traceID string) (OAuthCallbackResult, error)
	OidcSwitchTenant(ctx context.Context, bearerToken, tenantID, requestID, traceID string) (OAuthCallbackResult, error)
	AuthMe(ctx context.Context, bearerToken, requestID, traceID string) (IdentityProjection, int, error)
	Logout(ctx context.Context, bearerToken, requestID, traceID string) (int, error)
	OidcLogout(ctx context.Context, bearerToken, requestID, traceID string) (int, error)
	Search(ctx context.Context, bearerToken string, body []byte, requestID, traceID string) (RawResponse, error)
	SearchStream(ctx context.Context, bearerToken string, body []byte, requestID, traceID string) (*http.Response, error)
	AdminQuota(ctx context.Context, bearerToken, requestID, traceID string) (RawResponse, error)
	AdminStatus(ctx context.Context, bearerToken, requestID, traceID string) (RawResponse, error)
	AdminConfig(ctx context.Context, bearerToken, requestID, traceID string) (RawResponse, error)
	AdminFingerprintIDs(ctx context.Context, bearerToken string, body []byte, requestID, traceID string) (RawResponse, error)
	RevokeAPIKeyInstant(ctx context.Context, bearerToken, keyID string, body []byte, requestID, traceID string) (RawResponse, error)
}

// HTTPClient implements AginixClient over bounded, allowlisted HTTP/HTTPS transport.
type HTTPClient struct {
	baseURL       string
	allowedHosts  []string
	forwardedHost string
	client        *http.Client
	streamClient  *http.Client
}

// NewHTTPClient constructs a validated upstream client for aginix-server.
func NewHTTPClient(cfg config.AginixUpstreamConfig) (*HTTPClient, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CACertPath != "" {
		pemBytes, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("read upstream CA cert: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("upstream CA bundle contains no valid PEM certificates")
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

	// Dedicated SSE streaming client: no overall request timeout (Timeout: 0) so long
	// synthesis streams are never aborted after cfg.Timeout, while still bounding initial
	// upstream response headers via ResponseHeaderTimeout.
	streamTransport := transport.Clone()
	if cfg.Timeout > 0 {
		streamTransport.ResponseHeaderTimeout = cfg.Timeout
	}
	streamClient := &http.Client{
		Transport: streamTransport,
		Timeout:   0,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &HTTPClient{
		baseURL:       strings.TrimRight(cfg.BaseURL, "/"),
		allowedHosts:  append([]string(nil), cfg.AllowedHosts...),
		forwardedHost: cfg.ForwardedHost,
		client:        client,
		streamClient:  streamClient,
	}, nil
}

func (c *HTTPClient) newRequest(
	ctx context.Context,
	method, path, rawQuery string,
	body io.Reader,
	requestID, traceID string,
	includeForwarded bool,
) (*http.Request, error) {
	target := c.baseURL + path
	if rawQuery != "" {
		target += "?" + rawQuery
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	if !c.hostAllowed(parsed.Hostname()) {
		return nil, errors.New("upstream host is not in allowlist")
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	if requestID != "" {
		req.Header.Set("X-Request-Id", requestID)
	}
	if traceID != "" {
		req.Header.Set("X-Trace-Id", traceID)
	}
	telemetry.InjectHeaders(ctx, req.Header)
	if includeForwarded && c.forwardedHost != "" {
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-Host", c.forwardedHost)
	}
	return req, nil
}

func (c *HTTPClient) hostAllowed(host string) bool {
	for _, allowed := range c.allowedHosts {
		if strings.EqualFold(host, allowed) {
			return true
		}
	}
	return false
}

// Healthz checks aginix-server GET /healthz without trusted-proxy headers.
func (c *HTTPClient) Healthz(ctx context.Context) bool {
	req, err := c.newRequest(ctx, http.MethodGet, "/healthz", "", nil, "", "", false)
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

// Readyz checks aginix-server GET /readyz without trusted-proxy headers.
func (c *HTTPClient) Readyz(ctx context.Context) bool {
	req, err := c.newRequest(ctx, http.MethodGet, "/readyz", "", nil, "", "", false)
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

// Metrics scrapes aginix-server GET /metrics in Prometheus 0.0.4 text format.
func (c *HTTPClient) Metrics(ctx context.Context) (string, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/metrics", "", nil, "", "", false)
	if err != nil {
		return "", err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("aginix /metrics returned HTTP %d", resp.StatusCode)
	}
	raw, err := readBounded(resp.Body, maxUpstreamResponseBytes)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// AuthProviders fetches GET /v1/auth/providers from aginix-server.
func (c *HTTPClient) AuthProviders(
	ctx context.Context,
	requestID, traceID string,
) (AuthProvidersSummary, int, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/v1/auth/providers", "", nil, requestID, traceID, true)
	if err != nil {
		return AuthProvidersSummary{}, 0, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return AuthProvidersSummary{}, 0, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxAuthResponseBytes)
	if err != nil {
		return AuthProvidersSummary{}, resp.StatusCode, err
	}
	if resp.StatusCode != http.StatusOK {
		return AuthProvidersSummary{}, resp.StatusCode, nil
	}
	var summary AuthProvidersSummary
	if err := json.Unmarshal(raw, &summary); err != nil {
		return AuthProvidersSummary{}, resp.StatusCode, errors.New("invalid /v1/auth/providers JSON")
	}
	if summary.OIDCProviders == nil {
		summary.OIDCProviders = []PublicOIDCProvider{}
	}
	return summary, resp.StatusCode, nil
}

// OAuthStart proxies GET /auth/github/start and extracts the redirect location and binding cookie.
func (c *HTTPClient) OAuthStart(ctx context.Context, requestID, traceID string) (OAuthStartResult, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/auth/github/start", "", nil, requestID, traceID, true)
	if err != nil {
		return OAuthStartResult{}, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return OAuthStartResult{}, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAuthResponseBytes))

	result := OAuthStartResult{
		Status:   resp.StatusCode,
		Location: resp.Header.Get("Location"),
	}
	for _, setCookie := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(setCookie, "aginix_oauth_binding=") {
			result.BindingCookie = setCookie
			break
		}
	}
	return result, nil
}

// OAuthCallback proxies GET /auth/github/callback carrying only the binding cookie.
func (c *HTTPClient) OAuthCallback(
	ctx context.Context,
	rawQuery, bindingCookie, requestID, traceID string,
) (OAuthCallbackResult, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/auth/github/callback", rawQuery, nil, requestID, traceID, true)
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	if bindingCookie != "" {
		req.Header.Set("Cookie", "aginix_oauth_binding="+bindingCookie)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxAuthResponseBytes)
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	result := OAuthCallbackResult{Status: resp.StatusCode}
	if resp.StatusCode != http.StatusOK {
		return result, nil
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return OAuthCallbackResult{}, errors.New("invalid callback JSON from aginix-server")
	}
	result.Status = resp.StatusCode
	return result, nil
}

// OidcStart proxies GET /auth/oidc/:provider/start and extracts the redirect location and aginix_oidc_binding cookie.
func (c *HTTPClient) OidcStart(
	ctx context.Context,
	provider, requestID, traceID string,
) (OAuthStartResult, error) {
	path := "/auth/oidc/" + url.PathEscape(provider) + "/start"
	req, err := c.newRequest(ctx, http.MethodGet, path, "", nil, requestID, traceID, true)
	if err != nil {
		return OAuthStartResult{}, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return OAuthStartResult{}, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAuthResponseBytes))

	result := OAuthStartResult{
		Status:   resp.StatusCode,
		Location: resp.Header.Get("Location"),
	}
	for _, setCookie := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(setCookie, "aginix_oidc_binding=") {
			result.BindingCookie = setCookie
			break
		}
	}
	return result, nil
}

// OidcCallback proxies GET /auth/oidc/:provider/callback carrying only the aginix_oidc_binding cookie.
func (c *HTTPClient) OidcCallback(
	ctx context.Context,
	provider, rawQuery, bindingCookie, requestID, traceID string,
) (OAuthCallbackResult, error) {
	path := "/auth/oidc/" + url.PathEscape(provider) + "/callback"
	req, err := c.newRequest(ctx, http.MethodGet, path, rawQuery, nil, requestID, traceID, true)
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	if bindingCookie != "" {
		req.Header.Set("Cookie", "aginix_oidc_binding="+bindingCookie)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxAuthResponseBytes)
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	result := OAuthCallbackResult{Status: resp.StatusCode}
	if resp.StatusCode != http.StatusOK {
		return result, nil
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return OAuthCallbackResult{}, errors.New("invalid OIDC callback JSON from aginix-server")
	}
	result.Status = resp.StatusCode
	return result, nil
}

// PeekTenantSelection calls POST /auth/github/tenant-selection to read candidate tenants without consuming the token.
func (c *HTTPClient) PeekTenantSelection(
	ctx context.Context,
	selectionToken, requestID, traceID string,
) ([]TenantCandidate, int, error) {
	return c.peekTenantSelectionAt(ctx, "/auth/github/tenant-selection", selectionToken, requestID, traceID)
}

// OidcPeekTenantSelection calls POST /auth/oidc/tenant-selection to read candidate tenants without consuming the token.
func (c *HTTPClient) OidcPeekTenantSelection(
	ctx context.Context,
	selectionToken, requestID, traceID string,
) ([]TenantCandidate, int, error) {
	return c.peekTenantSelectionAt(ctx, "/auth/oidc/tenant-selection", selectionToken, requestID, traceID)
}

func (c *HTTPClient) peekTenantSelectionAt(
	ctx context.Context,
	endpointPath, selectionToken, requestID, traceID string,
) ([]TenantCandidate, int, error) {
	payload, err := json.Marshal(map[string]string{
		"selection_token": selectionToken,
	})
	if err != nil {
		return nil, 0, err
	}
	req, err := c.newRequest(ctx, http.MethodPost, endpointPath, "", bytes.NewReader(payload), requestID, traceID, true)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxUpstreamResponseBytes)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}
	var decoded struct {
		Tenants []TenantCandidate `json:"tenants"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, resp.StatusCode, errors.New("invalid tenant-selection JSON from aginix-server")
	}
	return decoded.Tenants, resp.StatusCode, nil
}

// SelectTenant calls POST /auth/github/select-tenant to exchange a one-time selection token for a session.
func (c *HTTPClient) SelectTenant(
	ctx context.Context,
	selectionToken, tenantID, requestID, traceID string,
) (OAuthCallbackResult, error) {
	return c.selectTenantAt(ctx, "/auth/github/select-tenant", selectionToken, tenantID, requestID, traceID)
}

// OidcSelectTenant calls POST /auth/oidc/select-tenant to exchange an OIDC selection token for a session.
func (c *HTTPClient) OidcSelectTenant(
	ctx context.Context,
	selectionToken, tenantID, requestID, traceID string,
) (OAuthCallbackResult, error) {
	return c.selectTenantAt(ctx, "/auth/oidc/select-tenant", selectionToken, tenantID, requestID, traceID)
}

func (c *HTTPClient) selectTenantAt(
	ctx context.Context,
	endpointPath, selectionToken, tenantID, requestID, traceID string,
) (OAuthCallbackResult, error) {
	payload, err := json.Marshal(map[string]string{
		"selection_token": selectionToken,
		"tenant_id":       tenantID,
	})
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	req, err := c.newRequest(ctx, http.MethodPost, endpointPath, "", bytes.NewReader(payload), requestID, traceID, true)
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxAuthResponseBytes)
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	result := OAuthCallbackResult{Status: resp.StatusCode}
	if resp.StatusCode != http.StatusOK {
		return result, nil
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return OAuthCallbackResult{}, errors.New("invalid select-tenant JSON from aginix-server")
	}
	result.Status = resp.StatusCode
	return result, nil
}

// SwitchTenant calls POST /auth/github/switch-tenant to rotate the active session to another authorized tenant.
func (c *HTTPClient) SwitchTenant(
	ctx context.Context,
	bearerToken, tenantID, requestID, traceID string,
) (OAuthCallbackResult, error) {
	return c.switchTenantAt(ctx, "/auth/github/switch-tenant", bearerToken, tenantID, requestID, traceID)
}

// OidcSwitchTenant calls POST /auth/oidc/switch-tenant to rotate an active OIDC session to another authorized tenant.
func (c *HTTPClient) OidcSwitchTenant(
	ctx context.Context,
	bearerToken, tenantID, requestID, traceID string,
) (OAuthCallbackResult, error) {
	return c.switchTenantAt(ctx, "/auth/oidc/switch-tenant", bearerToken, tenantID, requestID, traceID)
}

func (c *HTTPClient) switchTenantAt(
	ctx context.Context,
	endpointPath, bearerToken, tenantID, requestID, traceID string,
) (OAuthCallbackResult, error) {
	payload, err := json.Marshal(map[string]string{
		"tenant_id": tenantID,
	})
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	req, err := c.newRequest(ctx, http.MethodPost, endpointPath, "", bytes.NewReader(payload), requestID, traceID, true)
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxAuthResponseBytes)
	if err != nil {
		return OAuthCallbackResult{}, err
	}
	result := OAuthCallbackResult{Status: resp.StatusCode}
	if resp.StatusCode != http.StatusOK {
		return result, nil
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return OAuthCallbackResult{}, errors.New("invalid switch-tenant JSON from aginix-server")
	}
	result.Status = resp.StatusCode
	return result, nil
}

// AuthMe calls GET /v1/auth/me with the user's sealed Bearer session token.
func (c *HTTPClient) AuthMe(
	ctx context.Context,
	bearerToken, requestID, traceID string,
) (IdentityProjection, int, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/v1/auth/me", "", nil, requestID, traceID, true)
	if err != nil {
		return IdentityProjection{}, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	resp, err := c.client.Do(req)
	if err != nil {
		return IdentityProjection{}, 0, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxAuthResponseBytes)
	if err != nil {
		return IdentityProjection{}, resp.StatusCode, err
	}
	if resp.StatusCode != http.StatusOK {
		return IdentityProjection{}, resp.StatusCode, nil
	}
	var proj IdentityProjection
	if err := json.Unmarshal(raw, &proj); err != nil {
		return IdentityProjection{}, resp.StatusCode, errors.New("invalid /v1/auth/me JSON")
	}
	return proj, resp.StatusCode, nil
}

// Logout calls POST /auth/github/logout to enqueue encrypted revocation and remove the session.
func (c *HTTPClient) Logout(ctx context.Context, bearerToken, requestID, traceID string) (int, error) {
	return c.logoutAt(ctx, "/auth/github/logout", bearerToken, requestID, traceID)
}

// OidcLogout calls POST /auth/oidc/logout to remove an OIDC session.
func (c *HTTPClient) OidcLogout(ctx context.Context, bearerToken, requestID, traceID string) (int, error) {
	return c.logoutAt(ctx, "/auth/oidc/logout", bearerToken, requestID, traceID)
}

func (c *HTTPClient) logoutAt(ctx context.Context, endpointPath, bearerToken, requestID, traceID string) (int, error) {
	req, err := c.newRequest(ctx, http.MethodPost, endpointPath, "", nil, requestID, traceID, true)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAuthResponseBytes))
	return resp.StatusCode, nil
}

// Search forwards POST /v1/search with the user's Bearer session and returns the bounded response.
// EvalCompareAginixClient is an optional interface implemented by HTTPClient to invoke
// aginix-server's controlled experiment endpoint POST /v1/eval/compare.
type EvalCompareAginixClient interface {
	EvalCompare(ctx context.Context, bearerToken string, body []byte, requestID, traceID string) (RawResponse, error)
}

// EvalCompare forwards a controlled experiment search comparison to POST /v1/eval/compare.
func (c *HTTPClient) EvalCompare(
	ctx context.Context,
	bearerToken string,
	body []byte,
	requestID, traceID string,
) (RawResponse, error) {
	req, err := c.newRequest(ctx, http.MethodPost, "/v1/eval/compare", "", bytes.NewReader(body), requestID, traceID, true)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return RawResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxUpstreamResponseBytes)
	if err != nil {
		return RawResponse{}, err
	}
	return RawResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        raw,
		RequestID:   resp.Header.Get("X-Request-Id"),
		TraceID:     resp.Header.Get("X-Trace-Id"),
	}, nil
}

func (c *HTTPClient) Search(
	ctx context.Context,
	bearerToken string,
	body []byte,
	requestID, traceID string,
) (RawResponse, error) {
	req, err := c.newRequest(ctx, http.MethodPost, "/v1/search", "", bytes.NewReader(body), requestID, traceID, true)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return RawResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxUpstreamResponseBytes)
	if err != nil {
		return RawResponse{}, err
	}
	return RawResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        raw,
		RequestID:   resp.Header.Get("X-Request-Id"),
		TraceID:     resp.Header.Get("X-Trace-Id"),
	}, nil
}

// SearchStream opens a streaming POST /v1/search/stream request using the dedicated
// no-overall-timeout streamClient and returns the raw open *http.Response.
// Callers are responsible for closing resp.Body.
func (c *HTTPClient) SearchStream(
	ctx context.Context,
	bearerToken string,
	body []byte,
	requestID, traceID string,
) (*http.Response, error) {
	req, err := c.newRequest(ctx, http.MethodPost, "/v1/search/stream", "", bytes.NewReader(body), requestID, traceID, true)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	return c.streamClient.Do(req)
}

// AdminStatus proxies GET /v1/admin/status with the user's Bearer session token.
func (c *HTTPClient) AdminStatus(
	ctx context.Context,
	bearerToken, requestID, traceID string,
) (RawResponse, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/v1/admin/status", "", nil, requestID, traceID, true)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	resp, err := c.client.Do(req)
	if err != nil {
		return RawResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxAuthResponseBytes)
	if err != nil {
		return RawResponse{}, err
	}
	return RawResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        raw,
		RequestID:   resp.Header.Get("X-Request-Id"),
		TraceID:     resp.Header.Get("X-Trace-Id"),
	}, nil
}

// AdminConfig proxies GET /v1/admin/config with the user's Bearer session token.
func (c *HTTPClient) AdminConfig(
	ctx context.Context,
	bearerToken, requestID, traceID string,
) (RawResponse, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/v1/admin/config", "", nil, requestID, traceID, true)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	resp, err := c.client.Do(req)
	if err != nil {
		return RawResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxAuthResponseBytes)
	if err != nil {
		return RawResponse{}, err
	}
	return RawResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        raw,
		RequestID:   resp.Header.Get("X-Request-Id"),
		TraceID:     resp.Header.Get("X-Trace-Id"),
	}, nil
}

// AdminQuota proxies GET /v1/admin/quota with the user's Bearer session token.
func (c *HTTPClient) AdminQuota(
	ctx context.Context,
	bearerToken, requestID, traceID string,
) (RawResponse, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/v1/admin/quota", "", nil, requestID, traceID, true)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	resp, err := c.client.Do(req)
	if err != nil {
		return RawResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxAuthResponseBytes)
	if err != nil {
		return RawResponse{}, err
	}
	return RawResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        raw,
		RequestID:   resp.Header.Get("X-Request-Id"),
		TraceID:     resp.Header.Get("X-Trace-Id"),
	}, nil
}

// AdminFingerprintIDs proxies POST /v1/admin/fingerprint-ids with the user's Bearer session token.
func (c *HTTPClient) AdminFingerprintIDs(
	ctx context.Context,
	bearerToken string,
	body []byte,
	requestID, traceID string,
) (RawResponse, error) {
	req, err := c.newRequest(ctx, http.MethodPost, "/v1/admin/fingerprint-ids", "", bytes.NewReader(body), requestID, traceID, true)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return RawResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxUpstreamResponseBytes)
	if err != nil {
		return RawResponse{}, err
	}
	return RawResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        raw,
		RequestID:   resp.Header.Get("X-Request-Id"),
		TraceID:     resp.Header.Get("X-Trace-Id"),
	}, nil
}

// ModelAdminAginixClient is an optional extension implemented by HTTPClient for
// model catalog, live model probes, and immediate control-plane sync triggers.
type ModelAdminAginixClient interface {
	AdminModels(ctx context.Context, bearerToken, requestID, traceID string) (RawResponse, error)
	AdminModelProbe(ctx context.Context, bearerToken, providerID string, body []byte, requestID, traceID string) (RawResponse, error)
	TriggerControlPlaneSync(ctx context.Context, bearerToken, requestID, traceID string) (RawResponse, error)
}

// GovernanceAginixClient is an optional extension implemented by HTTPClient for
// reranker probes and Redis OAuth revoke dead-letter queue administration.
type GovernanceAginixClient interface {
	ProbeReranker(ctx context.Context, bearerToken, requestID, traceID string) (RawResponse, error)
	ListRevokeDeadLetters(ctx context.Context, bearerToken string, limit int, requestID, traceID string) (RawResponse, error)
	ReplayRevokeDeadLetter(ctx context.Context, bearerToken, recordID, requestID, traceID string) (RawResponse, error)
	PurgeRevokeDeadLetter(ctx context.Context, bearerToken, recordID, requestID, traceID string) (RawResponse, error)
}

// AdminModels proxies GET /v1/admin/models with the user's Bearer session token.
func (c *HTTPClient) AdminModels(
	ctx context.Context,
	bearerToken, requestID, traceID string,
) (RawResponse, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/v1/admin/models", "", nil, requestID, traceID, true)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	resp, err := c.client.Do(req)
	if err != nil {
		return RawResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxUpstreamResponseBytes)
	if err != nil {
		return RawResponse{}, err
	}
	return RawResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        raw,
		RequestID:   resp.Header.Get("X-Request-Id"),
		TraceID:     resp.Header.Get("X-Trace-Id"),
	}, nil
}

func (c *HTTPClient) doAdminJSON(
	ctx context.Context,
	method, path, rawQuery, bearerToken, requestID, traceID string,
) (RawResponse, error) {
	req, err := c.newRequest(ctx, method, path, rawQuery, nil, requestID, traceID, true)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	resp, err := c.client.Do(req)
	if err != nil {
		return RawResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxUpstreamResponseBytes)
	if err != nil {
		return RawResponse{}, err
	}
	return RawResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        raw,
		RequestID:   resp.Header.Get("X-Request-Id"),
		TraceID:     resp.Header.Get("X-Trace-Id"),
	}, nil
}

// ProbeReranker proxies POST /v1/admin/reranker/probe.
func (c *HTTPClient) ProbeReranker(ctx context.Context, bearerToken, requestID, traceID string) (RawResponse, error) {
	return c.doAdminJSON(ctx, http.MethodPost, "/v1/admin/reranker/probe", "", bearerToken, requestID, traceID)
}

// ListRevokeDeadLetters proxies GET /v1/admin/revoke-outbox/dead-letters.
func (c *HTTPClient) ListRevokeDeadLetters(ctx context.Context, bearerToken string, limit int, requestID, traceID string) (RawResponse, error) {
	rawQuery := ""
	if limit > 0 {
		rawQuery = fmt.Sprintf("limit=%d", limit)
	}
	return c.doAdminJSON(ctx, http.MethodGet, "/v1/admin/revoke-outbox/dead-letters", rawQuery, bearerToken, requestID, traceID)
}

// ReplayRevokeDeadLetter proxies POST /v1/admin/revoke-outbox/dead-letters/:record_id/replay.
func (c *HTTPClient) ReplayRevokeDeadLetter(ctx context.Context, bearerToken, recordID, requestID, traceID string) (RawResponse, error) {
	return c.doAdminJSON(ctx, http.MethodPost, "/v1/admin/revoke-outbox/dead-letters/"+url.PathEscape(recordID)+"/replay", "", bearerToken, requestID, traceID)
}

// PurgeRevokeDeadLetter proxies DELETE /v1/admin/revoke-outbox/dead-letters/:record_id.
func (c *HTTPClient) PurgeRevokeDeadLetter(ctx context.Context, bearerToken, recordID, requestID, traceID string) (RawResponse, error) {
	return c.doAdminJSON(ctx, http.MethodDelete, "/v1/admin/revoke-outbox/dead-letters/"+url.PathEscape(recordID), "", bearerToken, requestID, traceID)
}

// AdminModelProbe proxies POST /v1/admin/models/:provider_id/probe with the user's Bearer session token.
func (c *HTTPClient) AdminModelProbe(
	ctx context.Context,
	bearerToken, providerID string,
	body []byte,
	requestID, traceID string,
) (RawResponse, error) {
	req, err := c.newRequest(
		ctx,
		http.MethodPost,
		"/v1/admin/models/"+url.PathEscape(providerID)+"/probe",
		"",
		bytes.NewReader(body),
		requestID,
		traceID,
		true,
	)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return RawResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxUpstreamResponseBytes)
	if err != nil {
		return RawResponse{}, err
	}
	return RawResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        raw,
		RequestID:   resp.Header.Get("X-Request-Id"),
		TraceID:     resp.Header.Get("X-Trace-Id"),
	}, nil
}

// RevokeAPIKeyInstant calls POST /v1/admin/api-keys/:key_id/revoke on aginix-server for <1s Redis blacklist invalidation.
func (c *HTTPClient) RevokeAPIKeyInstant(
	ctx context.Context,
	bearerToken, keyID string,
	body []byte,
	requestID, traceID string,
) (RawResponse, error) {
	if !IsValidAPIKeyID(keyID) {
		return RawResponse{}, errors.New("invalid api key_id")
	}
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := c.newRequest(
		ctx,
		http.MethodPost,
		"/v1/admin/api-keys/"+url.PathEscape(keyID)+"/revoke",
		"",
		reader,
		requestID,
		traceID,
		true,
	)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return RawResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxAuthResponseBytes)
	if err != nil {
		return RawResponse{}, err
	}
	return RawResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        raw,
		RequestID:   resp.Header.Get("X-Request-Id"),
		TraceID:     resp.Header.Get("X-Trace-Id"),
	}, nil
}

// TriggerControlPlaneSync proxies POST /v1/admin/control-plane/sync so writes take effect immediately.
func (c *HTTPClient) TriggerControlPlaneSync(
	ctx context.Context,
	bearerToken, requestID, traceID string,
) (RawResponse, error) {
	req, err := c.newRequest(ctx, http.MethodPost, "/v1/admin/control-plane/sync", "", nil, requestID, traceID, true)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	resp, err := c.client.Do(req)
	if err != nil {
		return RawResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := readBounded(resp.Body, maxUpstreamResponseBytes)
	if err != nil {
		return RawResponse{}, err
	}
	return RawResponse{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        raw,
		RequestID:   resp.Header.Get("X-Request-Id"),
		TraceID:     resp.Header.Get("X-Trace-Id"),
	}, nil
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("upstream response exceeded size limit")
	}
	return data, nil
}
