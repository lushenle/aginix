package config

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	toml "github.com/pelletier/go-toml/v2"
)

const (
	maxSecretFileBytes   = 16 * 1024
	defaultBindAddr      = "0.0.0.0:8090"
	defaultMaxBodyBytes  = int64(256 * 1024)
	defaultMaxKBBytes    = int64(4 * 1024 * 1024)
	defaultMaxKBUpload   = int64(12 * 1024 * 1024)
	maxKBUploadCeiling   = int64(32 * 1024 * 1024)
	defaultReadTimeout   = 10 * time.Second
	defaultWriteTimeout  = 15 * time.Second
	defaultDrainTimeout  = 20 * time.Second
	defaultMaxConn       = 256
	defaultUpstreamSecs  = 15
	defaultCookieName    = "aginix_console_session"
	defaultCSRFCookie    = "aginix_console_csrf"
	maxPreDrainDelaySecs = 300
)

// Config is the validated runtime configuration for the Aginix Web Console BFF.
type Config struct {
	Env           string
	Server        ServerConfig
	Upstream      UpstreamConfig
	Auth          AuthConfig
	Observability ObservabilityConfig
}

// ObservabilityConfig controls OpenTelemetry tracing and built-in trace span export for the BFF.
type ObservabilityConfig struct {
	OTLPEndpoint         string
	SampleRatio          float64
	InternalTraceEnabled bool
	GrafanaURL           string
}

// String returns a redacted representation that never prints resolved secret material.
func (c Config) String() string {
	return fmt.Sprintf(
		"Config{env=%q bind=%q aginix=%q dev_session_login=%t cookie_key=<redacted>}",
		c.Env,
		c.Server.BindAddr,
		c.Upstream.Aginix.BaseURL,
		c.Auth.DevSessionLogin,
	)
}

// ServerConfig defines HTTP listener, body, timeout, concurrency, and drain bounds.
type ServerConfig struct {
	BindAddr       string
	MaxBodyBytes   int64
	ReadTimeout    time.Duration
	WriteTimeout   time.Duration
	PreDrainDelay  time.Duration
	DrainTimeout   time.Duration
	MaxConnections int
}

// UpstreamConfig defines upstream service endpoints accessed from the BFF server side.
type UpstreamConfig struct {
	Aginix        AginixUpstreamConfig
	SearchGateway *SearchGatewayUpstreamConfig
	Prometheus    *PrometheusUpstreamConfig
	IngestAgent   *IngestAgentUpstreamConfig
}

// IngestAgentUpstreamConfig configures optional internal calls to the standalone Python ingest-agent service.
type IngestAgentUpstreamConfig struct {
	BaseURL      string
	AllowedHosts []string
	APIKey       string
	Timeout      time.Duration
}

// Enabled reports whether an ingest-agent upstream is configured.
func (i *IngestAgentUpstreamConfig) Enabled() bool {
	return i != nil && i.BaseURL != "" && i.APIKey != ""
}

// PrometheusUpstreamConfig configures optional cluster Prometheus HTTP Query API access
// for multi-replica aggregated operational metrics.
type PrometheusUpstreamConfig struct {
	BaseURL      string
	AllowedHosts []string
	CACertPath   string
	Timeout      time.Duration
}

// Enabled reports whether a cluster Prometheus upstream is configured.
func (p *PrometheusUpstreamConfig) Enabled() bool {
	return p != nil && p.BaseURL != ""
}

// SearchGatewayUpstreamConfig configures server-side HTTPS calls to search-gateway.
type SearchGatewayUpstreamConfig struct {
	BaseURL            string
	AllowedHosts       []string
	CACertPath         string
	SearchAPIKey       string
	AuditAPIKey        string
	ControlPlaneAPIKey string
	Timeout            time.Duration
	MaxKBBodyBytes     int64
	MaxKBUploadBytes   int64
}

// Enabled reports whether a search-gateway upstream is configured.
func (s *SearchGatewayUpstreamConfig) Enabled() bool {
	return s != nil && s.BaseURL != ""
}

// AginixUpstreamConfig configures outbound communication to aginix-server.
type AginixUpstreamConfig struct {
	BaseURL       string
	AllowedHosts  []string
	ForwardedHost string
	CACertPath    string
	Timeout       time.Duration
}

// AuthConfig configures browser session cookie sealing, CSRF origins, and local dev login.
type AuthConfig struct {
	CookieName      string
	CSRFCookieName  string
	CookieSecure    bool
	CookieAESKey    [32]byte
	AllowedOrigins  []string
	DevSessionLogin bool
}

type rawConfig struct {
	Env           string                  `toml:"env"`
	Server        rawServerConfig         `toml:"server"`
	Upstream      rawUpstreamConfig       `toml:"upstream"`
	Auth          rawAuthConfig           `toml:"auth"`
	Observability *rawObservabilityConfig `toml:"observability"`
}

type rawObservabilityConfig struct {
	OTLPEndpoint         string   `toml:"otlp_endpoint"`
	SampleRatio          *float64 `toml:"sample_ratio"`
	InternalTraceEnabled *bool    `toml:"internal_trace_enabled"`
	GrafanaURL           string   `toml:"grafana_url"`
}

type rawServerConfig struct {
	BindAddr          string `toml:"bind_addr"`
	MaxBodyBytes      int64  `toml:"max_body_bytes"`
	ReadTimeoutSecs   int    `toml:"read_timeout_secs"`
	WriteTimeoutSecs  int    `toml:"write_timeout_secs"`
	PreDrainDelaySecs int    `toml:"pre_drain_delay_secs"`
	DrainTimeoutSecs  int    `toml:"drain_timeout_secs"`
	MaxConnections    int    `toml:"max_connections"`
}

type rawUpstreamConfig struct {
	Aginix        rawAginixUpstream         `toml:"aginix"`
	SearchGateway *rawSearchGatewayUpstream `toml:"search_gateway"`
	Prometheus    *rawPrometheusUpstream    `toml:"prometheus"`
	IngestAgent   *rawIngestAgentUpstream   `toml:"ingest_agent"`
}

type rawIngestAgentUpstream struct {
	BaseURL      string   `toml:"base_url"`
	AllowedHosts []string `toml:"allowed_hosts"`
	APIKeyRef    string   `toml:"api_key_ref"`
	TimeoutSecs  int      `toml:"timeout_secs"`
}

type rawPrometheusUpstream struct {
	BaseURL      string   `toml:"base_url"`
	AllowedHosts []string `toml:"allowed_hosts"`
	CACertPath   string   `toml:"ca_cert_path"`
	TimeoutSecs  int      `toml:"timeout_secs"`
}

type rawSearchGatewayUpstream struct {
	BaseURL               string   `toml:"base_url"`
	AllowedHosts          []string `toml:"allowed_hosts"`
	CACertPath            string   `toml:"ca_cert_path"`
	SearchAPIKeyRef       string   `toml:"search_api_key_ref"`
	AuditAPIKeyRef        string   `toml:"audit_api_key_ref"`
	ControlPlaneAPIKeyRef string   `toml:"control_plane_api_key_ref"`
	TimeoutSecs           int      `toml:"timeout_secs"`
	MaxKBBodyBytes        int64    `toml:"max_kb_body_bytes"`
	MaxKBUploadBytes      int64    `toml:"max_kb_upload_bytes"`
}

type rawAginixUpstream struct {
	BaseURL       string   `toml:"base_url"`
	AllowedHosts  []string `toml:"allowed_hosts"`
	ForwardedHost string   `toml:"forwarded_host"`
	CACertPath    string   `toml:"ca_cert_path"`
	TimeoutSecs   int      `toml:"timeout_secs"`
}

type rawAuthConfig struct {
	CookieName      string   `toml:"cookie_name"`
	CSRFCookieName  string   `toml:"csrf_cookie_name"`
	CookieSecure    *bool    `toml:"cookie_secure"`
	CookieAESKeyRef string   `toml:"cookie_aes_key_ref"`
	AllowedOrigins  []string `toml:"allowed_origins"`
	DevSessionLogin bool     `toml:"dev_session_login"`
}

// LoadFromFile parses, resolves secret references, and validates a BFF TOML config file.
func LoadFromFile(path string) (Config, error) {
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config file: %w", err)
	}
	return LoadFromTOML(rawBytes)
}

// LoadFromTOML parses, resolves secret references, and validates raw TOML bytes.
func LoadFromTOML(rawBytes []byte) (Config, error) {
	var raw rawConfig
	dec := toml.NewDecoder(bytes.NewReader(rawBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return Config{}, fmt.Errorf("decode config TOML: %w", err)
	}

	env := strings.TrimSpace(raw.Env)
	if env == "" {
		env = "production"
	}
	if env != "local" && env != "production" {
		return Config{}, fmt.Errorf("env must be \"local\" or \"production\", got %q", env)
	}

	srv := ServerConfig{
		BindAddr:       defaultString(raw.Server.BindAddr, defaultBindAddr),
		MaxBodyBytes:   defaultInt64(raw.Server.MaxBodyBytes, defaultMaxBodyBytes),
		ReadTimeout:    defaultDurationSecs(raw.Server.ReadTimeoutSecs, defaultReadTimeout),
		WriteTimeout:   defaultDurationSecs(raw.Server.WriteTimeoutSecs, defaultWriteTimeout),
		PreDrainDelay:  time.Duration(raw.Server.PreDrainDelaySecs) * time.Second,
		DrainTimeout:   defaultDurationSecs(raw.Server.DrainTimeoutSecs, defaultDrainTimeout),
		MaxConnections: defaultInt(raw.Server.MaxConnections, defaultMaxConn),
	}
	if raw.Server.PreDrainDelaySecs < 0 || raw.Server.PreDrainDelaySecs > maxPreDrainDelaySecs {
		return Config{}, fmt.Errorf("server.pre_drain_delay_secs must be in 0..=%d", maxPreDrainDelaySecs)
	}

	upstreamTimeoutSecs := raw.Upstream.Aginix.TimeoutSecs
	if upstreamTimeoutSecs == 0 {
		upstreamTimeoutSecs = defaultUpstreamSecs
	}
	aginixCfg := AginixUpstreamConfig{
		BaseURL:       strings.TrimRight(strings.TrimSpace(raw.Upstream.Aginix.BaseURL), "/"),
		AllowedHosts:  cleanStrings(raw.Upstream.Aginix.AllowedHosts),
		ForwardedHost: strings.TrimSpace(raw.Upstream.Aginix.ForwardedHost),
		CACertPath:    strings.TrimSpace(raw.Upstream.Aginix.CACertPath),
		Timeout:       time.Duration(upstreamTimeoutSecs) * time.Second,
	}

	var gatewayCfg *SearchGatewayUpstreamConfig
	if raw.Upstream.SearchGateway != nil {
		gwRaw := raw.Upstream.SearchGateway
		searchKey, err := ResolveSecretRef(gwRaw.SearchAPIKeyRef)
		if err != nil {
			return Config{}, fmt.Errorf("upstream.search_gateway.search_api_key_ref: %w", err)
		}
		var auditKey string
		if strings.TrimSpace(gwRaw.AuditAPIKeyRef) != "" {
			auditKey, err = ResolveSecretRef(gwRaw.AuditAPIKeyRef)
			if err != nil {
				return Config{}, fmt.Errorf("upstream.search_gateway.audit_api_key_ref: %w", err)
			}
		}
		var cpKey string
		if strings.TrimSpace(gwRaw.ControlPlaneAPIKeyRef) != "" {
			cpKey, err = ResolveSecretRef(gwRaw.ControlPlaneAPIKeyRef)
			if err != nil {
				return Config{}, fmt.Errorf("upstream.search_gateway.control_plane_api_key_ref: %w", err)
			}
		}
		gwTimeout := gwRaw.TimeoutSecs
		if gwTimeout == 0 {
			gwTimeout = defaultUpstreamSecs
		}
		gatewayCfg = &SearchGatewayUpstreamConfig{
			BaseURL:            strings.TrimRight(strings.TrimSpace(gwRaw.BaseURL), "/"),
			AllowedHosts:       cleanStrings(gwRaw.AllowedHosts),
			CACertPath:         strings.TrimSpace(gwRaw.CACertPath),
			SearchAPIKey:       searchKey,
			AuditAPIKey:        auditKey,
			ControlPlaneAPIKey: cpKey,
			Timeout:            time.Duration(gwTimeout) * time.Second,
			MaxKBBodyBytes:     defaultInt64(gwRaw.MaxKBBodyBytes, defaultMaxKBBytes),
			MaxKBUploadBytes:   defaultInt64(gwRaw.MaxKBUploadBytes, defaultMaxKBUpload),
		}
	}

	cookieSecure := true
	if raw.Auth.CookieSecure != nil {
		cookieSecure = *raw.Auth.CookieSecure
	}
	keyRaw, err := ResolveSecretRef(raw.Auth.CookieAESKeyRef)
	if err != nil {
		return Config{}, fmt.Errorf("auth.cookie_aes_key_ref: %w", err)
	}
	cookieKey, err := decodeKey32(keyRaw)
	if err != nil {
		return Config{}, fmt.Errorf("auth.cookie_aes_key_ref: %w", err)
	}

	authCfg := AuthConfig{
		CookieName:      defaultString(raw.Auth.CookieName, defaultCookieName),
		CSRFCookieName:  defaultString(raw.Auth.CSRFCookieName, defaultCSRFCookie),
		CookieSecure:    cookieSecure,
		CookieAESKey:    cookieKey,
		AllowedOrigins:  cleanStrings(raw.Auth.AllowedOrigins),
		DevSessionLogin: raw.Auth.DevSessionLogin,
	}

	var promCfg *PrometheusUpstreamConfig
	if raw.Upstream.Prometheus != nil {
		prRaw := raw.Upstream.Prometheus
		prTimeout := prRaw.TimeoutSecs
		if prTimeout == 0 {
			prTimeout = 5
		}
		promCfg = &PrometheusUpstreamConfig{
			BaseURL:      strings.TrimRight(strings.TrimSpace(prRaw.BaseURL), "/"),
			AllowedHosts: cleanStrings(prRaw.AllowedHosts),
			CACertPath:   strings.TrimSpace(prRaw.CACertPath),
			Timeout:      time.Duration(prTimeout) * time.Second,
		}
	}
	var ingestCfg *IngestAgentUpstreamConfig
	if raw.Upstream.IngestAgent != nil {
		iaRaw := raw.Upstream.IngestAgent
		iaTimeout := iaRaw.TimeoutSecs
		if iaTimeout <= 0 {
			iaTimeout = 60
		}
		var iaKey string
		if strings.TrimSpace(iaRaw.APIKeyRef) != "" {
			resolved, err := ResolveSecretRef(iaRaw.APIKeyRef)
			if err != nil {
				return Config{}, fmt.Errorf("upstream.ingest_agent.api_key_ref: %w", err)
			}
			iaKey = resolved
		}
		ingestCfg = &IngestAgentUpstreamConfig{
			BaseURL:      strings.TrimRight(strings.TrimSpace(iaRaw.BaseURL), "/"),
			AllowedHosts: cleanStrings(iaRaw.AllowedHosts),
			APIKey:       iaKey,
			Timeout:      time.Duration(iaTimeout) * time.Second,
		}
	}

	obsCfg := ObservabilityConfig{
		SampleRatio:          1.0,
		InternalTraceEnabled: gatewayCfg.Enabled() && (gatewayCfg.ControlPlaneAPIKey != "" || gatewayCfg.AuditAPIKey != ""),
	}
	if raw.Observability != nil {
		obsCfg.OTLPEndpoint = strings.TrimSpace(raw.Observability.OTLPEndpoint)
		if obsCfg.OTLPEndpoint != "" {
			if u, err := url.Parse(obsCfg.OTLPEndpoint); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Fragment != "" {
				return Config{}, errors.New("observability.otlp_endpoint must be a valid http:// or https:// URL without fragments")
			}
		}
		if raw.Observability.SampleRatio != nil {
			if *raw.Observability.SampleRatio < 0 || *raw.Observability.SampleRatio > 1 {
				return Config{}, errors.New("observability.sample_ratio must be within 0..=1")
			}
			obsCfg.SampleRatio = *raw.Observability.SampleRatio
		}
		if raw.Observability.InternalTraceEnabled != nil {
			obsCfg.InternalTraceEnabled = *raw.Observability.InternalTraceEnabled
		}
		grafanaURL, err := validateOptionalGrafanaURL(raw.Observability.GrafanaURL)
		if err != nil {
			return Config{}, err
		}
		obsCfg.GrafanaURL = grafanaURL
	}

	cfg := Config{
		Env:           env,
		Server:        srv,
		Upstream:      UpstreamConfig{Aginix: aginixCfg, SearchGateway: gatewayCfg, Prometheus: promCfg, IngestAgent: ingestCfg},
		Auth:          authCfg,
		Observability: obsCfg,
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks all security and operational bounds.
func (c Config) Validate() error {
	if c.Env != "local" && c.Env != "production" {
		return errors.New("env must be local or production")
	}
	if strings.TrimSpace(c.Server.BindAddr) == "" {
		return errors.New("server.bind_addr must not be empty")
	}
	if c.Server.MaxBodyBytes <= 0 || c.Server.MaxBodyBytes > 8*1024*1024 {
		return errors.New("server.max_body_bytes must be within 1..=8MiB")
	}
	if c.Server.ReadTimeout <= 0 || c.Server.WriteTimeout <= 0 || c.Server.DrainTimeout <= 0 {
		return errors.New("server timeouts must be positive")
	}
	if c.Server.PreDrainDelay < 0 || c.Server.PreDrainDelay > maxPreDrainDelaySecs*time.Second {
		return errors.New("server.pre_drain_delay_secs out of bounds")
	}
	if c.Server.MaxConnections <= 0 || c.Server.MaxConnections > 10000 {
		return errors.New("server.max_connections must be within 1..=10000")
	}

	parsed, err := url.Parse(c.Upstream.Aginix.BaseURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return errors.New("upstream.aginix.base_url must be a valid http:// or https:// URL")
	}
	if parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return errors.New("upstream.aginix.base_url must not contain credentials, query, or fragment")
	}
	if len(c.Upstream.Aginix.AllowedHosts) == 0 {
		return errors.New("upstream.aginix.allowed_hosts must not be empty")
	}
	if !hostAllowed(parsed.Hostname(), c.Upstream.Aginix.AllowedHosts) {
		return errors.New("upstream.aginix.base_url host is not in allowed_hosts")
	}
	if c.Upstream.Aginix.ForwardedHost != "" {
		if hasControlOrSpace(c.Upstream.Aginix.ForwardedHost) || strings.Contains(c.Upstream.Aginix.ForwardedHost, "*") {
			return errors.New("upstream.aginix.forwarded_host must be an exact authority without wildcards or whitespace")
		}
	}
	if c.Upstream.Aginix.CACertPath != "" {
		info, statErr := os.Stat(c.Upstream.Aginix.CACertPath)
		if statErr != nil || info.IsDir() {
			return errors.New("upstream.aginix.ca_cert_path must point to a readable file")
		}
	}
	if c.Upstream.Aginix.Timeout <= 0 || c.Upstream.Aginix.Timeout > 120*time.Second {
		return errors.New("upstream.aginix.timeout_secs must be within 1..=120")
	}

	if c.Upstream.SearchGateway != nil {
		gw := c.Upstream.SearchGateway
		gwURL, gwErr := url.Parse(gw.BaseURL)
		if gwErr != nil || gwURL.Host == "" || gwURL.Scheme != "https" {
			return errors.New("upstream.search_gateway.base_url must be a valid https:// URL")
		}
		if gwURL.User != nil || gwURL.Fragment != "" || gwURL.RawQuery != "" {
			return errors.New("upstream.search_gateway.base_url must not contain credentials, query, or fragment")
		}
		if len(gw.AllowedHosts) == 0 || !hostAllowed(gwURL.Hostname(), gw.AllowedHosts) {
			return errors.New("upstream.search_gateway.base_url host must be in allowed_hosts")
		}
		if gw.CACertPath != "" {
			info, statErr := os.Stat(gw.CACertPath)
			if statErr != nil || info.IsDir() {
				return errors.New("upstream.search_gateway.ca_cert_path must point to a readable file")
			}
		}
		if strings.TrimSpace(gw.SearchAPIKey) == "" {
			return errors.New("upstream.search_gateway.search_api_key_ref must resolve to a non-empty key")
		}
		if gw.AuditAPIKey != "" && gw.AuditAPIKey == gw.SearchAPIKey {
			return errors.New("upstream.search_gateway audit_api_key_ref must be strictly distinct from search_api_key_ref")
		}
		if gw.ControlPlaneAPIKey != "" {
			if gw.ControlPlaneAPIKey == gw.SearchAPIKey {
				return errors.New("upstream.search_gateway control_plane_api_key_ref must be strictly distinct from search_api_key_ref")
			}
			if gw.AuditAPIKey != "" && gw.ControlPlaneAPIKey == gw.AuditAPIKey {
				return errors.New("upstream.search_gateway control_plane_api_key_ref must be strictly distinct from audit_api_key_ref")
			}
		}
		if gw.Timeout <= 0 || gw.Timeout > 120*time.Second {
			return errors.New("upstream.search_gateway.timeout_secs must be within 1..=120")
		}
		if gw.MaxKBBodyBytes <= 0 || gw.MaxKBBodyBytes > 8*1024*1024 {
			return errors.New("upstream.search_gateway.max_kb_body_bytes must be within 1..=8MiB")
		}
		if gw.MaxKBUploadBytes < 0 || gw.MaxKBUploadBytes > maxKBUploadCeiling {
			return errors.New("upstream.search_gateway.max_kb_upload_bytes must be within 1..=32MiB")
		}
	}

	if c.Upstream.Prometheus != nil {
		pr := c.Upstream.Prometheus
		prURL, prErr := url.Parse(pr.BaseURL)
		if prErr != nil || prURL.Host == "" || (prURL.Scheme != "http" && prURL.Scheme != "https") {
			return errors.New("upstream.prometheus.base_url must be a valid http:// or https:// URL")
		}
		if prURL.User != nil || prURL.Fragment != "" || prURL.RawQuery != "" {
			return errors.New("upstream.prometheus.base_url must not contain credentials, query, or fragment")
		}
		if len(pr.AllowedHosts) == 0 || !hostAllowed(prURL.Hostname(), pr.AllowedHosts) {
			return errors.New("upstream.prometheus.base_url host must be in allowed_hosts")
		}
		if pr.CACertPath != "" {
			info, statErr := os.Stat(pr.CACertPath)
			if statErr != nil || info.IsDir() {
				return errors.New("upstream.prometheus.ca_cert_path must point to a readable file")
			}
		}
		if pr.Timeout <= 0 || pr.Timeout > 60*time.Second {
			return errors.New("upstream.prometheus.timeout_secs must be within 1..=60")
		}
	}

	if c.Upstream.IngestAgent != nil {
		ia := c.Upstream.IngestAgent
		iaURL, iaErr := url.Parse(ia.BaseURL)
		if iaErr != nil || iaURL.Host == "" || (iaURL.Scheme != "http" && iaURL.Scheme != "https") {
			return errors.New("upstream.ingest_agent.base_url must be a valid http:// or https:// URL")
		}
		if iaURL.User != nil || iaURL.Fragment != "" || iaURL.RawQuery != "" {
			return errors.New("upstream.ingest_agent.base_url must not contain credentials, query, or fragment")
		}
		if len(ia.AllowedHosts) == 0 || !hostAllowed(iaURL.Hostname(), ia.AllowedHosts) {
			return errors.New("upstream.ingest_agent.base_url host must be in allowed_hosts")
		}
		if strings.TrimSpace(ia.APIKey) == "" {
			return errors.New("upstream.ingest_agent.api_key_ref is required when upstream.ingest_agent is configured")
		}
		if ia.Timeout <= 0 || ia.Timeout > 300*time.Second {
			return errors.New("upstream.ingest_agent.timeout_secs must be within 1..=300")
		}
	}

	if c.Env != "local" && c.Auth.DevSessionLogin {
		return errors.New("auth.dev_session_login is forbidden when env != \"local\"")
	}
	if c.Env != "local" && !c.Auth.CookieSecure {
		return errors.New("auth.cookie_secure must be true when env != \"local\"")
	}
	if !validCookieToken(c.Auth.CookieName) || !validCookieToken(c.Auth.CSRFCookieName) {
		return errors.New("auth cookie names contain invalid characters")
	}
	if c.Auth.CookieName == c.Auth.CSRFCookieName {
		return errors.New("auth.cookie_name and auth.csrf_cookie_name must be distinct")
	}
	if len(c.Auth.AllowedOrigins) == 0 {
		return errors.New("auth.allowed_origins must not be empty")
	}
	for _, origin := range c.Auth.AllowedOrigins {
		if err := validateOrigin(origin, c.Env == "local"); err != nil {
			return fmt.Errorf("auth.allowed_origins entry %q: %w", origin, err)
		}
	}
	return nil
}

// ResolveSecretRef resolves strictly `env:<VAR>` or `file:<PATH>` secret references.
func ResolveSecretRef(ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return "", errors.New("secret reference must not be empty")
	}
	if envName, ok := strings.CutPrefix(trimmed, "env:"); ok {
		if envName == "" || hasControlOrSpace(envName) {
			return "", errors.New("invalid env secret reference")
		}
		val, exists := os.LookupEnv(envName)
		if !exists || strings.TrimSpace(val) == "" {
			return "", fmt.Errorf("environment variable %s is unset or empty", envName)
		}
		return strings.TrimSpace(val), nil
	}
	if filePath, ok := strings.CutPrefix(trimmed, "file:"); ok {
		filePath = strings.TrimSpace(filePath)
		if filePath == "" || hasControlOrSpace(filePath) {
			return "", errors.New("invalid file secret reference")
		}
		f, err := os.Open(filePath)
		if err != nil {
			return "", fmt.Errorf("open secret file: %w", err)
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxSecretFileBytes+1))
		if err != nil {
			return "", fmt.Errorf("read secret file: %w", err)
		}
		if len(data) > maxSecretFileBytes {
			return "", errors.New("secret file exceeds size limit")
		}
		val := strings.TrimSpace(string(data))
		if val == "" {
			return "", errors.New("secret file is empty")
		}
		return val, nil
	}
	return "", errors.New("plaintext secrets are forbidden; use env:<VAR> or file:<PATH>")
}

func decodeKey32(raw string) ([32]byte, error) {
	var out [32]byte
	if len(raw) == 64 {
		if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == 32 {
			copy(out[:], decoded)
			return out, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(raw); err == nil && len(decoded) == 32 {
			copy(out[:], decoded)
			return out, nil
		}
	}
	return out, errors.New("key must decode to exactly 32 bytes (64-char hex or base64)")
}

func validateOrigin(raw string, allowHTTP bool) error {
	if strings.Contains(raw, "*") || hasControlOrSpace(raw) {
		return errors.New("origin must not contain wildcards or whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("origin must be scheme://host[:port] only")
	}
	if u.Scheme == "https" {
		return nil
	}
	if allowHTTP && u.Scheme == "http" {
		return nil
	}
	return errors.New("origin must use https:// in production")
}

func hostAllowed(host string, allowed []string) bool {
	for _, candidate := range allowed {
		if strings.Contains(candidate, "*") {
			return false
		}
		if strings.EqualFold(host, candidate) {
			return true
		}
	}
	return false
}

func validCookieToken(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-') {
			return false
		}
	}
	return true
}

func hasControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func cleanStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func defaultString(val, fallback string) string {
	if trimmed := strings.TrimSpace(val); trimmed != "" {
		return trimmed
	}
	return fallback
}

func defaultInt(val, fallback int) int {
	if val == 0 {
		return fallback
	}
	return val
}

func defaultInt64(val, fallback int64) int64 {
	if val == 0 {
		return fallback
	}
	return val
}

func defaultDurationSecs(secs int, fallback time.Duration) time.Duration {
	if secs == 0 {
		return fallback
	}
	return time.Duration(secs) * time.Second
}

func validateOptionalGrafanaURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f || r == '#' {
			return "", errors.New("observability.grafana_url must not contain control characters or fragments")
		}
	}
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		cleaned := strings.TrimRight(trimmed, "/")
		if cleaned == "" {
			return "/", nil
		}
		return cleaned, nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", errors.New("observability.grafana_url must be a relative path starting with / or an http(s) URL")
	}
	return strings.TrimRight(trimmed, "/"), nil
}
