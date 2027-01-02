package config

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	toml "github.com/pelletier/go-toml/v2"
)

const (
	maxConfigBytes       = 1024 * 1024
	maxSecretBytes       = 64 * 1024
	maxPreDrainDelaySecs = 300
	maxConnectionAgeSecs = 86400
	maxAuditConcurrency  = 1024
	maxAuditPoolConns    = 100
	defaultAuditMaxConc  = 16
	defaultAuditPoolMin  = 1
	defaultAuditPoolMax  = 4
	defaultAuditStmtMs   = 2000

	// DefaultEmbeddingDims is the default pgvector dimension used for document_chunks.embedding.
	DefaultEmbeddingDims = 1536
	// MinEmbeddingDims is the minimum allowed pgvector dimension.
	MinEmbeddingDims = 64
	// MaxEmbeddingDims is the maximum allowed pgvector dimension supported by
	// pgvector HNSW indexes (vector_cosine_ops hard limit is 2000).
	MaxEmbeddingDims = 2000

	defaultIngestMaxConcurrency          = 8
	maxIngestConcurrency                 = 128
	defaultIngestMaxFileBytes      int64 = 10 * 1024 * 1024
	minIngestMaxFileBytes          int64 = 1024
	maxIngestMaxFileBytes          int64 = 100 * 1024 * 1024
	defaultIngestMaxZipExpandRatio       = 20
	maxIngestZipExpandRatio              = 100
	defaultIngestMaxZipUncompBytes int64 = 50 * 1024 * 1024
	minIngestMaxZipUncompBytes     int64 = 1024
	maxIngestMaxZipUncompBytes     int64 = 500 * 1024 * 1024
	defaultIngestMaxPages                = 300
	maxIngestPages                       = 5000
	defaultIngestMaxChunks               = 1000
	maxIngestChunks                      = 10000
	defaultIngestParseTimeoutSecs        = 15
	maxIngestParseTimeoutSecs            = 120
	defaultIngestChunkMaxChars           = 1000
	minIngestChunkMaxChars               = 100
	maxIngestChunkMaxChars               = 16000
	defaultIngestChunkOverlapChars       = 150
)

// IngestConfig holds bounded safety limits and concurrency settings for document upload/parsing.
type IngestConfig struct {
	MaxConcurrency          int
	MaxFileBytes            int64
	MaxZipExpandRatio       int
	MaxZipUncompressedBytes int64
	MaxPages                int
	MaxChunks               int
	ParseTimeout            time.Duration
	ChunkMaxChars           int
	ChunkOverlapChars       int
}

// DefaultIngestConfig returns the production safety defaults for document ingestion.
func DefaultIngestConfig() IngestConfig {
	return IngestConfig{
		MaxConcurrency:          defaultIngestMaxConcurrency,
		MaxFileBytes:            defaultIngestMaxFileBytes,
		MaxZipExpandRatio:       defaultIngestMaxZipExpandRatio,
		MaxZipUncompressedBytes: defaultIngestMaxZipUncompBytes,
		MaxPages:                defaultIngestMaxPages,
		MaxChunks:               defaultIngestMaxChunks,
		ParseTimeout:            defaultIngestParseTimeoutSecs * time.Second,
		ChunkMaxChars:           defaultIngestChunkMaxChars,
		ChunkOverlapChars:       defaultIngestChunkOverlapChars,
	}
}

// WithDefaults fills unset (zero) fields with DefaultIngestConfig values.
func (i IngestConfig) WithDefaults() IngestConfig {
	def := DefaultIngestConfig()
	if i.MaxConcurrency <= 0 {
		i.MaxConcurrency = def.MaxConcurrency
	}
	if i.MaxFileBytes <= 0 {
		i.MaxFileBytes = def.MaxFileBytes
	}
	if i.MaxZipExpandRatio <= 0 {
		i.MaxZipExpandRatio = def.MaxZipExpandRatio
	}
	if i.MaxZipUncompressedBytes <= 0 {
		i.MaxZipUncompressedBytes = def.MaxZipUncompressedBytes
	}
	if i.MaxPages <= 0 {
		i.MaxPages = def.MaxPages
	}
	if i.MaxChunks <= 0 {
		i.MaxChunks = def.MaxChunks
	}
	if i.ParseTimeout <= 0 {
		i.ParseTimeout = def.ParseTimeout
	}
	if i.ChunkMaxChars <= 0 {
		i.ChunkMaxChars = def.ChunkMaxChars
	}
	if i.ChunkOverlapChars < 0 {
		i.ChunkOverlapChars = 0
	}
	return i
}

// VectorConfig holds pgvector dimension settings for migrations and vector validation.
type VectorConfig struct {
	EmbeddingDims int
}

// EmbeddingConfig holds optional OpenAI-compatible /v1/embeddings settings for pgvector hybrid search.
type EmbeddingConfig struct {
	Endpoint string
	APIKey   string
	Model    string
	Timeout  time.Duration
}

// Enabled reports whether all required embedding settings are configured.
func (e EmbeddingConfig) Enabled() bool {
	return e.Endpoint != "" && e.APIKey != "" && e.Model != ""
}

// PartiallyConfigured reports whether some, but not all, embedding settings were supplied.
func (e EmbeddingConfig) PartiallyConfigured() bool {
	set := 0
	if e.Endpoint != "" {
		set++
	}
	if e.APIKey != "" {
		set++
	}
	if e.Model != "" {
		set++
	}
	return set > 0 && set < 3
}

// AuditConfig holds optional isolated settings for PostgreSQL audit event ingestion.
type AuditConfig struct {
	APIKey                string
	MaxConcurrency        int
	DBPoolMin             int32
	DBPoolMax             int32
	SQLStatementTimeoutMs int
}

// Enabled reports whether the dedicated audit ingestion path is configured.
func (a AuditConfig) Enabled() bool {
	return a.APIKey != ""
}

// ControlPlaneConfig holds optional settings for dynamic tenant/policy/model control-plane endpoints.
type ControlPlaneConfig struct {
	APIKey                string
	APIKeyHMACKey         []byte
	ProviderSecretsAESKey []byte
	AllowedChatModels     map[string][]string
}

// Enabled reports whether control-plane internal endpoints are enabled.
func (c ControlPlaneConfig) Enabled() bool {
	return c.APIKey != ""
}

// APIKeyHMACEnabled reports whether a validated 32-byte HMAC key is configured for tenant API keys.
func (c ControlPlaneConfig) APIKeyHMACEnabled() bool {
	return len(c.APIKeyHMACKey) == 32
}

// ProviderSecretsEnabled reports whether a validated 32-byte AES-256-GCM key is configured for dynamic providers.
func (c ControlPlaneConfig) ProviderSecretsEnabled() bool {
	return len(c.ProviderSecretsAESKey) == 32
}

// HasAllowedChatModels reports whether an explicit chat provider/model allowlist is configured.
func (c ControlPlaneConfig) HasAllowedChatModels() bool {
	return len(c.AllowedChatModels) > 0
}

// IsChatModelAllowed reports whether (providerID, model) is permitted by AllowedChatModels.
// When AllowedChatModels is empty, any model is permitted. When model is empty or the provider's
// allowlist slice is empty, only provider registration is enforced.
func (c ControlPlaneConfig) IsChatModelAllowed(providerID, model string) bool {
	if len(c.AllowedChatModels) == 0 {
		return true
	}
	pid := strings.TrimSpace(providerID)
	if pid == "" {
		return false
	}
	models, ok := c.AllowedChatModels[pid]
	if !ok {
		return false
	}
	trimmedModel := strings.TrimSpace(model)
	if trimmedModel == "" || len(models) == 0 {
		return true
	}
	for _, allowed := range models {
		if strings.TrimSpace(allowed) == trimmedModel {
			return true
		}
	}
	return false
}

// ObservabilityConfig controls OpenTelemetry export, built-in trace span storage, and slow-query logging.
type ObservabilityConfig struct {
	OTLPEndpoint       string
	SampleRatio        float64
	TraceStoreEnabled  bool
	TraceRetentionDays int
	SlowQueryMs        int
}

// Config holds validated runtime settings for search-gateway.
type Config struct {
	BindAddr              string
	TLSCertPath           string
	TLSKeyPath            string
	SearchAPIKey          string
	BackendName           string
	IndexVersion          string
	DatabaseURL           string
	DatabasePassword      string
	DBPoolMin             int32
	DBPoolMax             int32
	DBConnectTimeout      time.Duration
	SQLStatementTimeoutMs int
	PgBouncerCompat       bool
	MaxConcurrency        int
	MaxBodyBytes          int64
	ReadTimeout           time.Duration
	WriteTimeout          time.Duration
	DrainTimeout          time.Duration
	PreDrainDelay         time.Duration
	MaxConnectionAge      time.Duration
	Embedding             EmbeddingConfig
	Audit                 AuditConfig
	ControlPlane          ControlPlaneConfig
	Observability         ObservabilityConfig
	Vector                VectorConfig
	Ingest                IngestConfig
}

type fileConfig struct {
	Server        serverSection         `toml:"server"`
	Auth          authSection           `toml:"auth"`
	Search        searchSection         `toml:"search"`
	Database      databaseSection       `toml:"database"`
	Embedding     *embeddingSection     `toml:"embedding"`
	Audit         *auditSection         `toml:"audit"`
	ControlPlane  *controlPlaneSection  `toml:"control_plane"`
	Observability *observabilitySection `toml:"observability"`
	Vector        *vectorSection        `toml:"vector"`
	Ingest        *ingestSection        `toml:"ingest"`
}

type serverSection struct {
	BindAddr             string `toml:"bind_addr"`
	TLSCertPath          string `toml:"tls_cert_path"`
	TLSKeyPath           string `toml:"tls_key_path"`
	MaxConcurrency       int    `toml:"max_concurrency"`
	MaxBodyBytes         int64  `toml:"max_body_bytes"`
	ReadTimeoutSecs      int    `toml:"read_timeout_secs"`
	WriteTimeoutSecs     int    `toml:"write_timeout_secs"`
	DrainTimeoutSecs     int    `toml:"drain_timeout_secs"`
	PreDrainDelaySecs    int    `toml:"pre_drain_delay_secs"`
	MaxConnectionAgeSecs int    `toml:"max_connection_age_secs"`
}

type authSection struct {
	APIKeyRef string `toml:"api_key_ref"`
}

type searchSection struct {
	BackendName  string `toml:"backend_name"`
	IndexVersion string `toml:"index_version"`
}

type databaseSection struct {
	URLRef             string `toml:"url_ref"`
	PasswordRef        string `toml:"password_ref"`
	PoolMin            int    `toml:"pool_min"`
	PoolMax            int    `toml:"pool_max"`
	ConnectTimeoutSecs int    `toml:"connect_timeout_secs"`
	StatementTimeoutMs int    `toml:"statement_timeout_ms"`
	PgBouncerCompat    bool   `toml:"pgbouncer_compat"`
}

type embeddingSection struct {
	Endpoint    string `toml:"endpoint"`
	Model       string `toml:"model"`
	APIKeyRef   string `toml:"api_key_ref"`
	TimeoutSecs int    `toml:"timeout_secs"`
}

type auditSection struct {
	APIKeyRef          string `toml:"api_key_ref"`
	MaxConcurrency     *int   `toml:"max_concurrency"`
	PoolMin            *int   `toml:"pool_min"`
	PoolMax            *int   `toml:"pool_max"`
	StatementTimeoutMs *int   `toml:"statement_timeout_ms"`
}

type controlPlaneSection struct {
	APIKeyRef                string              `toml:"api_key_ref"`
	APIKeyHMACKeyRef         string              `toml:"api_key_hmac_key_ref"`
	ProviderSecretsAESKeyRef string              `toml:"provider_secrets_aes_key_ref"`
	AllowedChatModels        map[string][]string `toml:"allowed_chat_models"`
}

type observabilitySection struct {
	OTLPEndpoint       string   `toml:"otlp_endpoint"`
	SampleRatio        *float64 `toml:"sample_ratio"`
	TraceStoreEnabled  *bool    `toml:"trace_store_enabled"`
	TraceRetentionDays *int     `toml:"trace_retention_days"`
	SlowQueryMs        *int     `toml:"slow_query_ms"`
}

type vectorSection struct {
	EmbeddingDims *int `toml:"embedding_dims"`
}

type ingestSection struct {
	MaxConcurrency          *int   `toml:"max_concurrency"`
	MaxFileBytes            *int64 `toml:"max_file_bytes"`
	MaxZipExpandRatio       *int   `toml:"max_zip_expand_ratio"`
	MaxZipUncompressedBytes *int64 `toml:"max_zip_uncompressed_bytes"`
	MaxPages                *int   `toml:"max_pages"`
	MaxChunks               *int   `toml:"max_chunks"`
	ParseTimeoutSecs        *int   `toml:"parse_timeout_secs"`
	ChunkMaxChars           *int   `toml:"chunk_max_chars"`
	ChunkOverlapChars       *int   `toml:"chunk_overlap_chars"`
}

// LoadFromFile parses a strict TOML gateway configuration file and resolves `env:` / `file:` secret refs.
func LoadFromFile(path string) (Config, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return Config{}, errors.New("config path must not be empty")
	}
	f, err := os.Open(cleanPath)
	if err != nil {
		return Config{}, fmt.Errorf("open config file: %w", err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("read config file: %w", err)
	}
	if len(raw) > maxConfigBytes {
		return Config{}, errors.New("config file exceeds 1 MiB limit")
	}

	fc := fileConfig{
		Server: serverSection{
			BindAddr:         "0.0.0.0:8443",
			TLSCertPath:      "/certs/server.pem",
			TLSKeyPath:       "/certs/server.key",
			MaxConcurrency:   128,
			MaxBodyBytes:     1024 * 1024,
			ReadTimeoutSecs:  10,
			WriteTimeoutSecs: 30,
			DrainTimeoutSecs: 15,
		},
		Search: searchSection{
			BackendName:  "pgvector-search",
			IndexVersion: "pgvector-v1",
		},
		Database: databaseSection{
			PoolMin:            2,
			PoolMax:            20,
			ConnectTimeoutSecs: 5,
			StatementTimeoutMs: 5000,
		},
	}

	dec := toml.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fc); err != nil {
		return Config{}, fmt.Errorf("parse TOML config: %w", err)
	}

	apiKey, err := resolveSecretRef(fc.Auth.APIKeyRef, "auth.api_key_ref")
	if err != nil {
		return Config{}, err
	}
	databaseURL, err := resolveSecretRef(fc.Database.URLRef, "database.url_ref")
	if err != nil {
		return Config{}, err
	}
	var databasePassword string
	if strings.TrimSpace(fc.Database.PasswordRef) != "" {
		databasePassword, err = resolveSecretRef(fc.Database.PasswordRef, "database.password_ref")
		if err != nil {
			return Config{}, err
		}
	}
	if err := validatePoolBounds(fc.Database.PoolMin, fc.Database.PoolMax); err != nil {
		return Config{}, err
	}
	if fc.Server.PreDrainDelaySecs < 0 || fc.Server.PreDrainDelaySecs > maxPreDrainDelaySecs {
		return Config{}, fmt.Errorf("pre_drain_delay_secs must be in 0..=%d", maxPreDrainDelaySecs)
	}
	if fc.Server.MaxConnectionAgeSecs < 0 || fc.Server.MaxConnectionAgeSecs > maxConnectionAgeSecs {
		return Config{}, fmt.Errorf("max_connection_age_secs must be in 0..=%d", maxConnectionAgeSecs)
	}

	var emb EmbeddingConfig
	if fc.Embedding != nil {
		timeoutSecs := fc.Embedding.TimeoutSecs
		if timeoutSecs == 0 {
			timeoutSecs = 5
		}
		embKey, err := resolveSecretRef(fc.Embedding.APIKeyRef, "embedding.api_key_ref")
		if err != nil {
			return Config{}, err
		}
		emb = EmbeddingConfig{
			Endpoint: strings.TrimSpace(fc.Embedding.Endpoint),
			APIKey:   embKey,
			Model:    strings.TrimSpace(fc.Embedding.Model),
			Timeout:  time.Duration(timeoutSecs) * time.Second,
		}
	}

	var auditCfg AuditConfig
	if fc.Audit != nil {
		auditKey, err := resolveSecretRef(fc.Audit.APIKeyRef, "audit.api_key_ref")
		if err != nil {
			return Config{}, err
		}
		maxConc := defaultAuditMaxConc
		if fc.Audit.MaxConcurrency != nil {
			maxConc = *fc.Audit.MaxConcurrency
		}
		poolMin := defaultAuditPoolMin
		if fc.Audit.PoolMin != nil {
			poolMin = *fc.Audit.PoolMin
		}
		poolMax := defaultAuditPoolMax
		if fc.Audit.PoolMax != nil {
			poolMax = *fc.Audit.PoolMax
		}
		stmtMs := defaultAuditStmtMs
		if fc.Audit.StatementTimeoutMs != nil {
			stmtMs = *fc.Audit.StatementTimeoutMs
		}
		if err := validateAuditPoolBounds(poolMin, poolMax); err != nil {
			return Config{}, err
		}
		auditCfg = AuditConfig{
			APIKey:                auditKey,
			MaxConcurrency:        maxConc,
			DBPoolMin:             int32(poolMin),
			DBPoolMax:             int32(poolMax),
			SQLStatementTimeoutMs: stmtMs,
		}
	}

	var cpCfg ControlPlaneConfig
	if fc.ControlPlane != nil {
		if strings.TrimSpace(fc.ControlPlane.APIKeyRef) == "" {
			if strings.TrimSpace(fc.ControlPlane.APIKeyHMACKeyRef) != "" {
				return Config{}, errors.New("control_plane.api_key_hmac_key_ref requires control_plane.api_key_ref")
			}
			if strings.TrimSpace(fc.ControlPlane.ProviderSecretsAESKeyRef) != "" {
				return Config{}, errors.New("control_plane.provider_secrets_aes_key_ref requires control_plane.api_key_ref")
			}
			if len(fc.ControlPlane.AllowedChatModels) > 0 {
				return Config{}, errors.New("control_plane.allowed_chat_models requires control_plane.api_key_ref")
			}
		}
		cpKey, err := resolveSecretRef(fc.ControlPlane.APIKeyRef, "control_plane.api_key_ref")
		if err != nil {
			return Config{}, err
		}
		var hmacKey []byte
		if strings.TrimSpace(fc.ControlPlane.APIKeyHMACKeyRef) != "" {
			rawHMAC, err := resolveSecretRef(fc.ControlPlane.APIKeyHMACKeyRef, "control_plane.api_key_hmac_key_ref")
			if err != nil {
				return Config{}, err
			}
			hmacKey, err = decodeKey32(rawHMAC, "control_plane.api_key_hmac_key_ref")
			if err != nil {
				return Config{}, err
			}
		}
		var providerAESKey []byte
		if strings.TrimSpace(fc.ControlPlane.ProviderSecretsAESKeyRef) != "" {
			rawAES, err := resolveSecretRef(fc.ControlPlane.ProviderSecretsAESKeyRef, "control_plane.provider_secrets_aes_key_ref")
			if err != nil {
				return Config{}, err
			}
			providerAESKey, err = decodeKey32(rawAES, "control_plane.provider_secrets_aes_key_ref")
			if err != nil {
				return Config{}, err
			}
		}
		allowedModels, err := normalizeAllowedChatModels(fc.ControlPlane.AllowedChatModels)
		if err != nil {
			return Config{}, err
		}
		cpCfg = ControlPlaneConfig{
			APIKey:                cpKey,
			APIKeyHMACKey:         hmacKey,
			ProviderSecretsAESKey: providerAESKey,
			AllowedChatModels:     allowedModels,
		}
	}

	obsCfg := ObservabilityConfig{
		SampleRatio:        1.0,
		TraceStoreEnabled:  cpCfg.Enabled() || auditCfg.Enabled(),
		TraceRetentionDays: 7,
		SlowQueryMs:        200,
	}
	if fc.Observability != nil {
		obsCfg.OTLPEndpoint = strings.TrimSpace(fc.Observability.OTLPEndpoint)
		if obsCfg.OTLPEndpoint != "" {
			if u, err := url.Parse(obsCfg.OTLPEndpoint); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Fragment != "" {
				return Config{}, errors.New("observability.otlp_endpoint must be a valid http:// or https:// URL without fragments")
			}
		}
		if fc.Observability.SampleRatio != nil {
			if *fc.Observability.SampleRatio < 0 || *fc.Observability.SampleRatio > 1 {
				return Config{}, errors.New("observability.sample_ratio must be in 0..=1")
			}
			obsCfg.SampleRatio = *fc.Observability.SampleRatio
		}
		if fc.Observability.TraceStoreEnabled != nil {
			obsCfg.TraceStoreEnabled = *fc.Observability.TraceStoreEnabled
		}
		if fc.Observability.TraceRetentionDays != nil {
			if *fc.Observability.TraceRetentionDays < 1 || *fc.Observability.TraceRetentionDays > 90 {
				return Config{}, errors.New("observability.trace_retention_days must be in 1..=90")
			}
			obsCfg.TraceRetentionDays = *fc.Observability.TraceRetentionDays
		}
		if fc.Observability.SlowQueryMs != nil {
			if *fc.Observability.SlowQueryMs < 1 || *fc.Observability.SlowQueryMs > 60000 {
				return Config{}, errors.New("observability.slow_query_ms must be in 1..=60000")
			}
			obsCfg.SlowQueryMs = *fc.Observability.SlowQueryMs
		}
	}

	vecCfg := VectorConfig{EmbeddingDims: DefaultEmbeddingDims}
	if fc.Vector != nil && fc.Vector.EmbeddingDims != nil {
		if err := validateEmbeddingDims(*fc.Vector.EmbeddingDims); err != nil {
			return Config{}, err
		}
		vecCfg.EmbeddingDims = *fc.Vector.EmbeddingDims
	}

	ingestCfg := DefaultIngestConfig()
	if fc.Ingest != nil {
		if fc.Ingest.MaxConcurrency != nil {
			ingestCfg.MaxConcurrency = *fc.Ingest.MaxConcurrency
		}
		if fc.Ingest.MaxFileBytes != nil {
			ingestCfg.MaxFileBytes = *fc.Ingest.MaxFileBytes
		}
		if fc.Ingest.MaxZipExpandRatio != nil {
			ingestCfg.MaxZipExpandRatio = *fc.Ingest.MaxZipExpandRatio
		}
		if fc.Ingest.MaxZipUncompressedBytes != nil {
			ingestCfg.MaxZipUncompressedBytes = *fc.Ingest.MaxZipUncompressedBytes
		}
		if fc.Ingest.MaxPages != nil {
			ingestCfg.MaxPages = *fc.Ingest.MaxPages
		}
		if fc.Ingest.MaxChunks != nil {
			ingestCfg.MaxChunks = *fc.Ingest.MaxChunks
		}
		if fc.Ingest.ParseTimeoutSecs != nil {
			ingestCfg.ParseTimeout = time.Duration(*fc.Ingest.ParseTimeoutSecs) * time.Second
		}
		if fc.Ingest.ChunkMaxChars != nil {
			ingestCfg.ChunkMaxChars = *fc.Ingest.ChunkMaxChars
		}
		if fc.Ingest.ChunkOverlapChars != nil {
			ingestCfg.ChunkOverlapChars = *fc.Ingest.ChunkOverlapChars
		}
	}

	cfg := Config{
		BindAddr:              strings.TrimSpace(fc.Server.BindAddr),
		TLSCertPath:           strings.TrimSpace(fc.Server.TLSCertPath),
		TLSKeyPath:            strings.TrimSpace(fc.Server.TLSKeyPath),
		SearchAPIKey:          apiKey,
		BackendName:           strings.TrimSpace(fc.Search.BackendName),
		IndexVersion:          strings.TrimSpace(fc.Search.IndexVersion),
		DatabaseURL:           databaseURL,
		DatabasePassword:      databasePassword,
		DBPoolMin:             int32(fc.Database.PoolMin),
		DBPoolMax:             int32(fc.Database.PoolMax),
		DBConnectTimeout:      time.Duration(fc.Database.ConnectTimeoutSecs) * time.Second,
		SQLStatementTimeoutMs: fc.Database.StatementTimeoutMs,
		PgBouncerCompat:       fc.Database.PgBouncerCompat,
		MaxConcurrency:        fc.Server.MaxConcurrency,
		MaxBodyBytes:          fc.Server.MaxBodyBytes,
		ReadTimeout:           time.Duration(fc.Server.ReadTimeoutSecs) * time.Second,
		WriteTimeout:          time.Duration(fc.Server.WriteTimeoutSecs) * time.Second,
		DrainTimeout:          time.Duration(fc.Server.DrainTimeoutSecs) * time.Second,
		PreDrainDelay:         time.Duration(fc.Server.PreDrainDelaySecs) * time.Second,
		MaxConnectionAge:      time.Duration(fc.Server.MaxConnectionAgeSecs) * time.Second,
		Embedding:             emb,
		Audit:                 auditCfg,
		ControlPlane:          cpCfg,
		Observability:         obsCfg,
		Vector:                vecCfg,
		Ingest:                ingestCfg,
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func resolveSecretRef(ref, field string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	if name, ok := strings.CutPrefix(trimmed, "env:"); ok {
		name = strings.TrimSpace(name)
		if name == "" {
			return "", fmt.Errorf("%s env secret name must not be empty", field)
		}
		val := strings.TrimSpace(os.Getenv(name))
		if val == "" {
			return "", fmt.Errorf("%s environment variable %s is unset or empty", field, name)
		}
		return val, nil
	}
	if path, ok := strings.CutPrefix(trimmed, "file:"); ok {
		path = strings.TrimSpace(path)
		if path == "" {
			return "", fmt.Errorf("%s file secret path must not be empty", field)
		}
		f, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("%s cannot open secret file: %w", field, err)
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxSecretBytes+1))
		if err != nil {
			return "", fmt.Errorf("%s cannot read secret file: %w", field, err)
		}
		if len(data) > maxSecretBytes {
			return "", fmt.Errorf("%s secret file exceeds limit", field)
		}
		val := strings.TrimSpace(string(data))
		if val == "" {
			return "", fmt.Errorf("%s secret file is empty", field)
		}
		return val, nil
	}
	return "", fmt.Errorf("%s must use an explicit env:<VAR> or file:<PATH> reference (plaintext secrets are forbidden)", field)
}

func decodeKey32(raw, field string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == 64 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(trimmed); err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("%s must decode to exactly 32 bytes (64 hex chars or base64)", field)
}

// LoadFromEnv reads and validates gateway configuration from environment variables.
func LoadFromEnv() (Config, error) {
	host := envString("GATEWAY_BIND_HOST", "0.0.0.0")
	port := envString("GATEWAY_PORT", "8443")
	dbPoolMin, err := envInt("DB_POOL_MIN", 2)
	if err != nil {
		return Config{}, err
	}
	dbPoolMax, err := envInt("DB_POOL_MAX", 20)
	if err != nil {
		return Config{}, err
	}
	if err := validatePoolBounds(dbPoolMin, dbPoolMax); err != nil {
		return Config{}, err
	}
	dbConnectSecs, err := envInt("DB_CONNECT_TIMEOUT_SECS", 5)
	if err != nil {
		return Config{}, err
	}
	stmtTimeoutMs, err := envInt("SQL_STATEMENT_TIMEOUT_MS", 5000)
	if err != nil {
		return Config{}, err
	}
	maxConcurrency, err := envInt("GATEWAY_MAX_CONCURRENCY", 128)
	if err != nil {
		return Config{}, err
	}
	maxBodyBytes, err := envInt64("GATEWAY_MAX_REQUEST_BYTES", 1024*1024)
	if err != nil {
		return Config{}, err
	}
	readTimeoutSecs, err := envInt("GATEWAY_READ_TIMEOUT_SECS", 10)
	if err != nil {
		return Config{}, err
	}
	writeTimeoutSecs, err := envInt("GATEWAY_WRITE_TIMEOUT_SECS", 30)
	if err != nil {
		return Config{}, err
	}
	drainTimeoutSecs, err := envInt("GATEWAY_DRAIN_TIMEOUT_SECS", 15)
	if err != nil {
		return Config{}, err
	}
	preDrainDelaySecs, err := envInt("GATEWAY_PRE_DRAIN_DELAY_SECS", 0)
	if err != nil {
		return Config{}, err
	}
	if preDrainDelaySecs < 0 || preDrainDelaySecs > maxPreDrainDelaySecs {
		return Config{}, fmt.Errorf("GATEWAY_PRE_DRAIN_DELAY_SECS must be in 0..=%d", maxPreDrainDelaySecs)
	}
	maxConnAgeSecs, err := envInt("GATEWAY_MAX_CONNECTION_AGE_SECS", 0)
	if err != nil {
		return Config{}, err
	}
	if maxConnAgeSecs < 0 || maxConnAgeSecs > maxConnectionAgeSecs {
		return Config{}, fmt.Errorf("GATEWAY_MAX_CONNECTION_AGE_SECS must be in 0..=%d", maxConnectionAgeSecs)
	}
	pgBouncerCompat, err := envBool("DB_PGBOUNCER_COMPAT", false)
	if err != nil {
		return Config{}, err
	}
	embedTimeoutSecs, err := envInt("EMBEDDING_TIMEOUT_SECS", 5)
	if err != nil {
		return Config{}, err
	}
	embeddingDims, err := envInt("VECTOR_EMBEDDING_DIMS", DefaultEmbeddingDims)
	if err != nil {
		return Config{}, err
	}
	if err := validateEmbeddingDims(embeddingDims); err != nil {
		return Config{}, err
	}

	var auditCfg AuditConfig
	if auditAPIKey := strings.TrimSpace(os.Getenv("AGINIX_AUDIT_API_KEY")); auditAPIKey != "" {
		auditMaxConc, err := envInt("GATEWAY_AUDIT_MAX_CONCURRENCY", defaultAuditMaxConc)
		if err != nil {
			return Config{}, err
		}
		auditPoolMin, err := envInt("AUDIT_DB_POOL_MIN", defaultAuditPoolMin)
		if err != nil {
			return Config{}, err
		}
		auditPoolMax, err := envInt("AUDIT_DB_POOL_MAX", defaultAuditPoolMax)
		if err != nil {
			return Config{}, err
		}
		if err := validateAuditPoolBounds(auditPoolMin, auditPoolMax); err != nil {
			return Config{}, err
		}
		auditStmtTimeoutMs, err := envInt("AUDIT_SQL_STATEMENT_TIMEOUT_MS", defaultAuditStmtMs)
		if err != nil {
			return Config{}, err
		}
		auditCfg = AuditConfig{
			APIKey:                auditAPIKey,
			MaxConcurrency:        auditMaxConc,
			DBPoolMin:             int32(auditPoolMin),
			DBPoolMax:             int32(auditPoolMax),
			SQLStatementTimeoutMs: auditStmtTimeoutMs,
		}
	}

	cfg := Config{
		BindAddr:              host + ":" + port,
		TLSCertPath:           envString("GATEWAY_TLS_CERT", "/certs/server.pem"),
		TLSKeyPath:            envString("GATEWAY_TLS_KEY", "/certs/server.key"),
		SearchAPIKey:          strings.TrimSpace(os.Getenv("AGINIX_SEARCH_API_KEY")),
		BackendName:           envString("SEARCH_BACKEND_NAME", "pgvector-search"),
		IndexVersion:          envString("SEARCH_INDEX_VERSION", "pgvector-v1"),
		DatabaseURL:           strings.TrimSpace(os.Getenv("DATABASE_URL")),
		DatabasePassword:      strings.TrimSpace(os.Getenv("POSTGRES_PASSWORD")),
		DBPoolMin:             int32(dbPoolMin),
		DBPoolMax:             int32(dbPoolMax),
		DBConnectTimeout:      time.Duration(dbConnectSecs) * time.Second,
		SQLStatementTimeoutMs: stmtTimeoutMs,
		PgBouncerCompat:       pgBouncerCompat,
		MaxConcurrency:        maxConcurrency,
		MaxBodyBytes:          maxBodyBytes,
		ReadTimeout:           time.Duration(readTimeoutSecs) * time.Second,
		WriteTimeout:          time.Duration(writeTimeoutSecs) * time.Second,
		DrainTimeout:          time.Duration(drainTimeoutSecs) * time.Second,
		PreDrainDelay:         time.Duration(preDrainDelaySecs) * time.Second,
		MaxConnectionAge:      time.Duration(maxConnAgeSecs) * time.Second,
		Embedding: EmbeddingConfig{
			Endpoint: strings.TrimSpace(os.Getenv("EMBEDDING_API_ENDPOINT")),
			APIKey:   strings.TrimSpace(os.Getenv("EMBEDDING_API_KEY")),
			Model:    strings.TrimSpace(os.Getenv("EMBEDDING_MODEL")),
			Timeout:  time.Duration(embedTimeoutSecs) * time.Second,
		},
		Audit:  auditCfg,
		Vector: VectorConfig{EmbeddingDims: embeddingDims},
		Ingest: DefaultIngestConfig(),
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate enforces fail-fast startup bounds.
func (c Config) Validate() error {
	if c.SearchAPIKey == "" {
		return errors.New("AGINIX_SEARCH_API_KEY must be set")
	}
	if c.DatabaseURL == "" {
		return errors.New("DATABASE_URL must be set")
	}
	if c.TLSCertPath == "" || c.TLSKeyPath == "" {
		return errors.New("GATEWAY_TLS_CERT and GATEWAY_TLS_KEY must be set")
	}
	if c.BackendName == "" || c.IndexVersion == "" {
		return errors.New("SEARCH_BACKEND_NAME and SEARCH_INDEX_VERSION must be non-empty")
	}
	if err := validatePoolBounds(int(c.DBPoolMin), int(c.DBPoolMax)); err != nil {
		return err
	}
	if c.DBConnectTimeout <= 0 || c.SQLStatementTimeoutMs < 100 {
		return errors.New("database timeouts must be positive (statement_timeout >= 100ms)")
	}
	if c.MaxConcurrency <= 0 || c.MaxBodyBytes < 1024 {
		return errors.New("GATEWAY_MAX_CONCURRENCY must be positive and GATEWAY_MAX_REQUEST_BYTES >= 1024")
	}
	if c.ReadTimeout <= 0 || c.WriteTimeout <= 0 || c.DrainTimeout <= 0 {
		return errors.New("HTTP read, write, and drain timeouts must be positive")
	}
	if c.PreDrainDelay < 0 || c.PreDrainDelay > maxPreDrainDelaySecs*time.Second {
		return fmt.Errorf("pre_drain_delay_secs must be in 0..=%d", maxPreDrainDelaySecs)
	}
	if c.MaxConnectionAge < 0 || c.MaxConnectionAge > maxConnectionAgeSecs*time.Second {
		return fmt.Errorf("max_connection_age_secs must be in 0..=%d", maxConnectionAgeSecs)
	}
	if c.Embedding.PartiallyConfigured() {
		return errors.New("EMBEDDING_API_ENDPOINT, EMBEDDING_API_KEY, and EMBEDDING_MODEL must all be set together")
	}
	if c.Embedding.Enabled() {
		if !strings.HasPrefix(c.Embedding.Endpoint, "https://") {
			return errors.New("EMBEDDING_API_ENDPOINT must use https://")
		}
		if c.Embedding.Timeout <= 0 {
			return errors.New("EMBEDDING_TIMEOUT_SECS must be positive")
		}
	}
	if c.Audit.Enabled() {
		if subtle.ConstantTimeCompare([]byte(c.Audit.APIKey), []byte(c.SearchAPIKey)) == 1 {
			return errors.New("audit API key must be distinct from search API key")
		}
		if c.Audit.MaxConcurrency <= 0 || c.Audit.MaxConcurrency > maxAuditConcurrency {
			return fmt.Errorf("audit max_concurrency must be in 1..=%d", maxAuditConcurrency)
		}
		if err := validateAuditPoolBounds(int(c.Audit.DBPoolMin), int(c.Audit.DBPoolMax)); err != nil {
			return err
		}
		if c.Audit.SQLStatementTimeoutMs < 100 {
			return errors.New("audit statement_timeout_ms must be >= 100")
		}
	}
	if c.ControlPlane.Enabled() {
		if subtle.ConstantTimeCompare([]byte(c.ControlPlane.APIKey), []byte(c.SearchAPIKey)) == 1 {
			return errors.New("control_plane API key must be distinct from search API key")
		}
		if c.Audit.Enabled() && subtle.ConstantTimeCompare([]byte(c.ControlPlane.APIKey), []byte(c.Audit.APIKey)) == 1 {
			return errors.New("control_plane API key must be distinct from audit API key")
		}
	}
	if len(c.ControlPlane.APIKeyHMACKey) > 0 {
		if !c.ControlPlane.Enabled() {
			return errors.New("control_plane.api_key_hmac_key_ref requires control_plane.api_key_ref")
		}
		if len(c.ControlPlane.APIKeyHMACKey) != 32 {
			return errors.New("control_plane api_key_hmac_key must be exactly 32 bytes")
		}
		if subtle.ConstantTimeCompare(c.ControlPlane.APIKeyHMACKey, []byte(c.SearchAPIKey)) == 1 {
			return errors.New("control_plane api_key_hmac_key must be distinct from search API key")
		}
		if c.Audit.Enabled() && subtle.ConstantTimeCompare(c.ControlPlane.APIKeyHMACKey, []byte(c.Audit.APIKey)) == 1 {
			return errors.New("control_plane api_key_hmac_key must be distinct from audit API key")
		}
		if c.ControlPlane.Enabled() && subtle.ConstantTimeCompare(c.ControlPlane.APIKeyHMACKey, []byte(c.ControlPlane.APIKey)) == 1 {
			return errors.New("control_plane api_key_hmac_key must be distinct from control_plane API key")
		}
	}
	if len(c.ControlPlane.ProviderSecretsAESKey) > 0 {
		if !c.ControlPlane.Enabled() {
			return errors.New("control_plane.provider_secrets_aes_key_ref requires control_plane.api_key_ref")
		}
		if len(c.ControlPlane.ProviderSecretsAESKey) != 32 {
			return errors.New("control_plane provider_secrets_aes_key must be exactly 32 bytes")
		}
	}
	if len(c.ControlPlane.AllowedChatModels) > 0 {
		if !c.ControlPlane.Enabled() {
			return errors.New("control_plane.allowed_chat_models requires control_plane.api_key_ref")
		}
		if _, err := normalizeAllowedChatModels(c.ControlPlane.AllowedChatModels); err != nil {
			return err
		}
	}
	if err := validateEmbeddingDims(c.Vector.EmbeddingDims); err != nil {
		return err
	}
	if err := validateIngestConfig(c.Ingest); err != nil {
		return err
	}
	return nil
}

// RedactedSummary returns a safe diagnostic string without secrets or database credentials.
func (c Config) RedactedSummary() string {
	return fmt.Sprintf(
		"bind=%s backend=%s index_version=%s pool=%d..%d stmt_timeout_ms=%d max_concurrency=%d ingest_max_concurrency=%d pre_drain_secs=%d max_conn_age_secs=%d pgbouncer_compat=%t embedding_dims=%d embedding_enabled=%t audit_enabled=%t control_plane_enabled=%t api_key_hmac_enabled=%t",
		c.BindAddr,
		c.BackendName,
		c.IndexVersion,
		c.DBPoolMin,
		c.DBPoolMax,
		c.SQLStatementTimeoutMs,
		c.MaxConcurrency,
		c.Ingest.MaxConcurrency,
		int(c.PreDrainDelay/time.Second),
		int(c.MaxConnectionAge/time.Second),
		c.PgBouncerCompat,
		c.Vector.EmbeddingDims,
		c.Embedding.Enabled(),
		c.Audit.Enabled(),
		c.ControlPlane.Enabled(),
		c.ControlPlane.APIKeyHMACEnabled(),
	)
}

func validateIngestConfig(in IngestConfig) error {
	if in.MaxConcurrency <= 0 || in.MaxConcurrency > maxIngestConcurrency {
		return fmt.Errorf("ingest.max_concurrency must be in 1..=%d", maxIngestConcurrency)
	}
	if in.MaxFileBytes < minIngestMaxFileBytes || in.MaxFileBytes > maxIngestMaxFileBytes {
		return fmt.Errorf("ingest.max_file_bytes must be in %d..=%d", minIngestMaxFileBytes, maxIngestMaxFileBytes)
	}
	if in.MaxZipExpandRatio <= 0 || in.MaxZipExpandRatio > maxIngestZipExpandRatio {
		return fmt.Errorf("ingest.max_zip_expand_ratio must be in 1..=%d", maxIngestZipExpandRatio)
	}
	if in.MaxZipUncompressedBytes < minIngestMaxZipUncompBytes || in.MaxZipUncompressedBytes > maxIngestMaxZipUncompBytes {
		return fmt.Errorf("ingest.max_zip_uncompressed_bytes must be in %d..=%d", minIngestMaxZipUncompBytes, maxIngestMaxZipUncompBytes)
	}
	if in.MaxPages <= 0 || in.MaxPages > maxIngestPages {
		return fmt.Errorf("ingest.max_pages must be in 1..=%d", maxIngestPages)
	}
	if in.MaxChunks <= 0 || in.MaxChunks > maxIngestChunks {
		return fmt.Errorf("ingest.max_chunks must be in 1..=%d", maxIngestChunks)
	}
	if in.ParseTimeout < time.Second || in.ParseTimeout > maxIngestParseTimeoutSecs*time.Second {
		return fmt.Errorf("ingest.parse_timeout_secs must be in 1..=%d", maxIngestParseTimeoutSecs)
	}
	if in.ChunkMaxChars < minIngestChunkMaxChars || in.ChunkMaxChars > maxIngestChunkMaxChars {
		return fmt.Errorf("ingest.chunk_max_chars must be in %d..=%d", minIngestChunkMaxChars, maxIngestChunkMaxChars)
	}
	if in.ChunkOverlapChars < 0 || in.ChunkOverlapChars >= in.ChunkMaxChars {
		return errors.New("ingest.chunk_overlap_chars must be in 0..<chunk_max_chars")
	}
	return nil
}

func validateEmbeddingDims(dims int) error {
	if dims < MinEmbeddingDims || dims > MaxEmbeddingDims {
		return fmt.Errorf("vector.embedding_dims must be in %d..=%d", MinEmbeddingDims, MaxEmbeddingDims)
	}
	return nil
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func normalizeAllowedChatModels(raw map[string][]string) (map[string][]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(map[string][]string, len(raw))
	for rawPID, rawModels := range raw {
		pid := strings.TrimSpace(rawPID)
		if pid == "" || len(pid) > 128 || hasASCIIControl(pid) {
			return nil, errors.New("control_plane.allowed_chat_models provider_id must be 1..=128 non-control chars")
		}
		if _, dup := out[pid]; dup {
			return nil, fmt.Errorf("control_plane.allowed_chat_models contains duplicate provider_id %q", pid)
		}
		seen := make(map[string]struct{}, len(rawModels))
		cleaned := make([]string, 0, len(rawModels))
		for _, rawModel := range rawModels {
			m := strings.TrimSpace(rawModel)
			if m == "" || len(m) > 128 || hasASCIIControl(m) {
				return nil, fmt.Errorf("control_plane.allowed_chat_models[%q] model must be 1..=128 non-control chars", pid)
			}
			if _, dup := seen[m]; dup {
				continue
			}
			seen[m] = struct{}{}
			cleaned = append(cleaned, m)
		}
		out[pid] = cleaned
	}
	return out, nil
}

func validatePoolBounds(minConns, maxConns int) error {
	if minConns <= 0 || maxConns < minConns || maxConns > 1000 {
		return errors.New("DB_POOL_MIN must be 1..=DB_POOL_MAX and DB_POOL_MAX <= 1000")
	}
	return nil
}

func validateAuditPoolBounds(minConns, maxConns int) error {
	if minConns <= 0 || maxConns < minConns || maxConns > maxAuditPoolConns {
		return fmt.Errorf("AUDIT_DB_POOL_MIN must be 1..=AUDIT_DB_POOL_MAX and AUDIT_DB_POOL_MAX <= %d", maxAuditPoolConns)
	}
	return nil
}

func envString(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer: %w", key, err)
	}
	return v, nil
}

func envInt64(key string, fallback int64) (int64, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer: %w", key, err)
	}
	return v, nil
}

func envBool(key string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s must be a boolean: %w", key, err)
	}
	return v, nil
}
