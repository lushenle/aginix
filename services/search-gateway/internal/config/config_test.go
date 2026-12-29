package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aginix/search-gateway/internal/config"
)

func TestLoadFromFileParsesValidTOMLAndResolvesEnvAndFileSecrets(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "db_url.secret")
	if err := os.WriteFile(secretFile, []byte("postgresql://aginix:pw@postgres:5432/aginix\n"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	t.Setenv("TEST_GW_SEARCH_KEY", "search-secret-123")
	t.Setenv("TEST_GW_EMBED_KEY", "embed-secret-456")
	t.Setenv("TEST_GW_PG_PASS", "p@ss#word?with/special%chars!")

	tomlPath := filepath.Join(dir, "gateway.toml")
	content := `
[server]
bind_addr = "0.0.0.0:8443"
tls_cert_path = "/certs/server.pem"
tls_key_path = "/certs/server.key"
max_concurrency = 64
max_body_bytes = 524288
read_timeout_secs = 8
write_timeout_secs = 20
drain_timeout_secs = 10

[auth]
api_key_ref = "env:TEST_GW_SEARCH_KEY"

[search]
backend_name = "pgvector-search"
index_version = "pgvector-v1"

[database]
url_ref = "file:` + secretFile + `"
password_ref = "env:TEST_GW_PG_PASS"
pool_min = 2
pool_max = 16
connect_timeout_secs = 4
statement_timeout_ms = 3000

[embedding]
endpoint = "https://api.openai.com/v1/embeddings"
model = "text-embedding-3-small"
api_key_ref = "env:TEST_GW_EMBED_KEY"
timeout_secs = 6
`
	if err := os.WriteFile(tomlPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write toml: %v", err)
	}

	cfg, err := config.LoadFromFile(tomlPath)
	if err != nil {
		t.Fatalf("LoadFromFile failed: %v", err)
	}
	if cfg.SearchAPIKey != "search-secret-123" || cfg.BackendName != "pgvector-search" {
		t.Fatalf("unexpected cfg: %+v", cfg.RedactedSummary())
	}
	if cfg.DatabasePassword != "p@ss#word?with/special%chars!" {
		t.Fatalf("unexpected database password resolution")
	}
	if !cfg.Embedding.Enabled() || cfg.Embedding.Model != "text-embedding-3-small" {
		t.Fatalf("expected embedding enabled, got %+v", cfg.Embedding)
	}
}

func TestLoadFromFileRejectsPlaintextSecretsAndUnknownFields(t *testing.T) {
	dir := t.TempDir()

	plaintextPath := filepath.Join(dir, "plaintext.toml")
	plaintextTOML := `
[auth]
api_key_ref = "plain-secret-not-allowed"
[database]
url_ref = "env:DATABASE_URL"
`
	if err := os.WriteFile(plaintextPath, []byte(plaintextTOML), 0o600); err != nil {
		t.Fatalf("write plaintext toml: %v", err)
	}
	if _, err := config.LoadFromFile(plaintextPath); err == nil {
		t.Fatal("expected plaintext secret ref to be rejected")
	}

	unknownPath := filepath.Join(dir, "unknown.toml")
	t.Setenv("TEST_GW_KEY_U", "k")
	t.Setenv("TEST_GW_DB_U", "postgresql://u:p@h:5432/db")
	unknownTOML := `
[auth]
api_key_ref = "env:TEST_GW_KEY_U"
[database]
url_ref = "env:TEST_GW_DB_U"
[unexpected_section]
foo = "bar"
`
	if err := os.WriteFile(unknownPath, []byte(unknownTOML), 0o600); err != nil {
		t.Fatalf("write unknown toml: %v", err)
	}
	if _, err := config.LoadFromFile(unknownPath); err == nil {
		t.Fatal("expected unknown TOML field to be rejected")
	}

	overflowPath := filepath.Join(dir, "overflow.toml")
	overflowTOML := `
[auth]
api_key_ref = "env:TEST_GW_KEY_U"
[database]
url_ref = "env:TEST_GW_DB_U"
pool_min = 2
pool_max = 5000000000
`
	if err := os.WriteFile(overflowPath, []byte(overflowTOML), 0o600); err != nil {
		t.Fatalf("write overflow toml: %v", err)
	}
	if _, err := config.LoadFromFile(overflowPath); err == nil {
		t.Fatal("expected pool_max overflow to be rejected before int32 cast")
	}
}

func TestLoadFromFileWithAuditAndK8sOptions(t *testing.T) {
	t.Setenv("TEST_K8S_SEARCH_KEY", "search-key-1")
	t.Setenv("TEST_K8S_AUDIT_KEY", "audit-key-2")
	t.Setenv("TEST_K8S_DB_URL", "postgresql://aginix:secretpw@postgres:5432/aginix")

	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.toml")
	content := `
[server]
bind_addr = "0.0.0.0:8443"
tls_cert_path = "/certs/server.pem"
tls_key_path = "/certs/server.key"
pre_drain_delay_secs = 5
max_connection_age_secs = 60

[auth]
api_key_ref = "env:TEST_K8S_SEARCH_KEY"

[database]
url_ref = "env:TEST_K8S_DB_URL"
pgbouncer_compat = true

[audit]
api_key_ref = "env:TEST_K8S_AUDIT_KEY"
max_concurrency = 16
pool_min = 1
pool_max = 4
statement_timeout_ms = 2000
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadFromFile(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.PreDrainDelay != 5*time.Second || cfg.MaxConnectionAge != 60*time.Second || !cfg.PgBouncerCompat {
		t.Fatalf("unexpected k8s config options: %s", cfg.RedactedSummary())
	}
	if !cfg.Audit.Enabled() || cfg.Audit.APIKey != "audit-key-2" || cfg.Audit.MaxConcurrency != 16 ||
		cfg.Audit.DBPoolMin != 1 || cfg.Audit.DBPoolMax != 4 || cfg.Audit.SQLStatementTimeoutMs != 2000 {
		t.Fatalf("unexpected audit config: enabled=%t max_conc=%d pool=%d..%d timeout=%d",
			cfg.Audit.Enabled(), cfg.Audit.MaxConcurrency, cfg.Audit.DBPoolMin, cfg.Audit.DBPoolMax, cfg.Audit.SQLStatementTimeoutMs)
	}

	summary := cfg.RedactedSummary()
	for _, want := range []string{"pre_drain_secs=5", "max_conn_age_secs=60", "pgbouncer_compat=true", "audit_enabled=true"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("RedactedSummary missing %q: %s", want, summary)
		}
	}
	for _, secret := range []string{"search-key-1", "audit-key-2", "secretpw"} {
		if strings.Contains(summary, secret) {
			t.Fatalf("RedactedSummary leaked secret %q: %s", secret, summary)
		}
	}

	// [audit] defaults apply when optional tuning keys are omitted.
	defaultsPath := filepath.Join(dir, "audit-defaults.toml")
	defaultsTOML := `
[auth]
api_key_ref = "env:TEST_K8S_SEARCH_KEY"
[database]
url_ref = "env:TEST_K8S_DB_URL"
[audit]
api_key_ref = "env:TEST_K8S_AUDIT_KEY"
`
	if err := os.WriteFile(defaultsPath, []byte(defaultsTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	defCfg, err := config.LoadFromFile(defaultsPath)
	if err != nil {
		t.Fatalf("LoadFromFile audit defaults failed: %v", err)
	}
	if defCfg.Audit.MaxConcurrency != 16 || defCfg.Audit.DBPoolMin != 1 || defCfg.Audit.DBPoolMax != 4 || defCfg.Audit.SQLStatementTimeoutMs != 2000 {
		t.Fatalf("unexpected audit defaults: %+v", defCfg.Audit)
	}

	// Audit API key equal to search API key must be rejected.
	t.Setenv("TEST_K8S_AUDIT_KEY", "search-key-1")
	if _, err := config.LoadFromFile(path); err == nil {
		t.Fatal("expected error when audit API key equals search API key")
	}
}

func TestLoadFromFileRejectsInvalidAuditAndK8sBounds(t *testing.T) {
	t.Setenv("TEST_NEG_SEARCH_KEY", "search-key-a")
	t.Setenv("TEST_NEG_AUDIT_KEY", "audit-key-b")
	t.Setenv("TEST_NEG_DB_URL", "postgresql://aginix@postgres:5432/aginix")

	cases := []struct {
		name string
		toml string
	}{
		{
			name: "plaintext audit api_key_ref",
			toml: `
[auth]
api_key_ref = "env:TEST_NEG_SEARCH_KEY"
[database]
url_ref = "env:TEST_NEG_DB_URL"
[audit]
api_key_ref = "plaintext-audit-secret"
`,
		},
		{
			name: "missing audit api_key_ref when audit section present",
			toml: `
[auth]
api_key_ref = "env:TEST_NEG_SEARCH_KEY"
[database]
url_ref = "env:TEST_NEG_DB_URL"
[audit]
max_concurrency = 8
`,
		},
		{
			name: "negative pre_drain_delay_secs",
			toml: `
[server]
pre_drain_delay_secs = -1
[auth]
api_key_ref = "env:TEST_NEG_SEARCH_KEY"
[database]
url_ref = "env:TEST_NEG_DB_URL"
`,
		},
		{
			name: "excessive pre_drain_delay_secs",
			toml: `
[server]
pre_drain_delay_secs = 301
[auth]
api_key_ref = "env:TEST_NEG_SEARCH_KEY"
[database]
url_ref = "env:TEST_NEG_DB_URL"
`,
		},
		{
			name: "negative max_connection_age_secs",
			toml: `
[server]
max_connection_age_secs = -1
[auth]
api_key_ref = "env:TEST_NEG_SEARCH_KEY"
[database]
url_ref = "env:TEST_NEG_DB_URL"
`,
		},
		{
			name: "excessive max_connection_age_secs",
			toml: `
[server]
max_connection_age_secs = 86401
[auth]
api_key_ref = "env:TEST_NEG_SEARCH_KEY"
[database]
url_ref = "env:TEST_NEG_DB_URL"
`,
		},
		{
			name: "audit pool_min greater than pool_max",
			toml: `
[auth]
api_key_ref = "env:TEST_NEG_SEARCH_KEY"
[database]
url_ref = "env:TEST_NEG_DB_URL"
[audit]
api_key_ref = "env:TEST_NEG_AUDIT_KEY"
pool_min = 5
pool_max = 4
`,
		},
		{
			name: "audit pool_min zero",
			toml: `
[auth]
api_key_ref = "env:TEST_NEG_SEARCH_KEY"
[database]
url_ref = "env:TEST_NEG_DB_URL"
[audit]
api_key_ref = "env:TEST_NEG_AUDIT_KEY"
pool_min = 0
pool_max = 4
`,
		},
		{
			name: "audit pool_max exceeds 100",
			toml: `
[auth]
api_key_ref = "env:TEST_NEG_SEARCH_KEY"
[database]
url_ref = "env:TEST_NEG_DB_URL"
[audit]
api_key_ref = "env:TEST_NEG_AUDIT_KEY"
pool_min = 1
pool_max = 101
`,
		},
		{
			name: "audit pool_max int32 overflow",
			toml: `
[auth]
api_key_ref = "env:TEST_NEG_SEARCH_KEY"
[database]
url_ref = "env:TEST_NEG_DB_URL"
[audit]
api_key_ref = "env:TEST_NEG_AUDIT_KEY"
pool_min = 1
pool_max = 5000000000
`,
		},
		{
			name: "audit statement_timeout_ms below 100",
			toml: `
[auth]
api_key_ref = "env:TEST_NEG_SEARCH_KEY"
[database]
url_ref = "env:TEST_NEG_DB_URL"
[audit]
api_key_ref = "env:TEST_NEG_AUDIT_KEY"
statement_timeout_ms = 99
`,
		},
		{
			name: "audit max_concurrency zero",
			toml: `
[auth]
api_key_ref = "env:TEST_NEG_SEARCH_KEY"
[database]
url_ref = "env:TEST_NEG_DB_URL"
[audit]
api_key_ref = "env:TEST_NEG_AUDIT_KEY"
max_concurrency = 0
`,
		},
		{
			name: "audit max_concurrency above 1024",
			toml: `
[auth]
api_key_ref = "env:TEST_NEG_SEARCH_KEY"
[database]
url_ref = "env:TEST_NEG_DB_URL"
[audit]
api_key_ref = "env:TEST_NEG_AUDIT_KEY"
max_concurrency = 1025
`,
		},
	}

	dir := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".toml")
			if err := os.WriteFile(p, []byte(tc.toml), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := config.LoadFromFile(p); err == nil {
				t.Fatalf("expected error for case %q", tc.name)
			}
		})
	}
}

func TestLoadFromEnvWithAuditAndK8sOptions(t *testing.T) {
	t.Setenv("AGINIX_SEARCH_API_KEY", "env-search-secret")
	t.Setenv("AGINIX_AUDIT_API_KEY", "env-audit-secret")
	t.Setenv("DATABASE_URL", "postgresql://aginix@postgres:5432/aginix")
	t.Setenv("GATEWAY_PRE_DRAIN_DELAY_SECS", "10")
	t.Setenv("GATEWAY_MAX_CONNECTION_AGE_SECS", "120")
	t.Setenv("DB_PGBOUNCER_COMPAT", "true")
	t.Setenv("GATEWAY_AUDIT_MAX_CONCURRENCY", "32")
	t.Setenv("AUDIT_DB_POOL_MIN", "2")
	t.Setenv("AUDIT_DB_POOL_MAX", "6")
	t.Setenv("AUDIT_SQL_STATEMENT_TIMEOUT_MS", "1500")

	cfg, err := config.LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv failed: %v", err)
	}
	if cfg.PreDrainDelay != 10*time.Second || cfg.MaxConnectionAge != 120*time.Second || !cfg.PgBouncerCompat {
		t.Fatalf("unexpected k8s env fields: %s", cfg.RedactedSummary())
	}
	if !cfg.Audit.Enabled() || cfg.Audit.APIKey != "env-audit-secret" ||
		cfg.Audit.MaxConcurrency != 32 || cfg.Audit.DBPoolMin != 2 || cfg.Audit.DBPoolMax != 6 ||
		cfg.Audit.SQLStatementTimeoutMs != 1500 {
		t.Fatalf("unexpected audit env config: %+v", cfg.Audit)
	}
	if strings.Contains(cfg.RedactedSummary(), "env-audit-secret") || strings.Contains(cfg.RedactedSummary(), "env-search-secret") {
		t.Fatalf("RedactedSummary leaked env secrets: %s", cfg.RedactedSummary())
	}

	// Negative: invalid boolean for DB_PGBOUNCER_COMPAT
	t.Setenv("DB_PGBOUNCER_COMPAT", "not-a-bool")
	if _, err := config.LoadFromEnv(); err == nil {
		t.Fatal("expected error for invalid DB_PGBOUNCER_COMPAT")
	}
	t.Setenv("DB_PGBOUNCER_COMPAT", "true")

	// Negative: matching search & audit keys
	t.Setenv("AGINIX_AUDIT_API_KEY", "env-search-secret")
	if _, err := config.LoadFromEnv(); err == nil {
		t.Fatal("expected error when AGINIX_AUDIT_API_KEY equals AGINIX_SEARCH_API_KEY")
	}
}

func extractConfigMapBlock(t *testing.T, manifestPath, key string) string {
	t.Helper()
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest %s: %v", manifestPath, err)
	}
	marker := "  " + key + ": |"
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		if strings.TrimRight(line, "\r") == marker {
			var out []string
			for _, content := range lines[i+1:] {
				clean := strings.TrimRight(content, "\r")
				if strings.HasPrefix(clean, "    ") {
					out = append(out, strings.TrimPrefix(clean, "    "))
				} else if strings.TrimSpace(clean) == "" {
					out = append(out, "")
				} else {
					break
				}
			}
			joined := strings.Join(out, "\n")
			if strings.TrimSpace(joined) == "" {
				t.Fatalf("empty ConfigMap block for key %q in %s", key, manifestPath)
			}
			return joined
		}
	}
	t.Fatalf("ConfigMap key %q not found in %s", key, manifestPath)
	return ""
}

func TestK8sBaseGatewayTomlLoadsCleanly(t *testing.T) {
	manifests := []string{
		filepath.Join("..", "..", "..", "..", "deploy", "k8s", "base", "configmap-gateway.yaml"),
		filepath.Join("..", "..", "..", "..", "deploy", "k8s", "overlays", "prod", "configmap-gateway-patch.yaml"),
	}

	const (
		searchSecret  = "k8s-canary-search-api-key-112233"
		auditSecret   = "k8s-canary-audit-api-key-445566"
		cpSecret      = "k8s-canary-cp-api-key-556677"
		apiKeyHMACKey = "7777777777777777777777777777777777777777777777777777777777777777"
		dbURLSecret   = "postgresql://aginix:supersecret@postgres.database.svc.cluster.local:5432/aginix?sslmode=require"
		pgPassSecret  = "k8s-canary-pg-password-778899"
	)

	for _, manifestPath := range manifests {
		t.Run(filepath.Base(manifestPath), func(t *testing.T) {
			dir := t.TempDir()
			secretsDir := filepath.Join(dir, "secrets")
			if err := os.MkdirAll(secretsDir, 0o700); err != nil {
				t.Fatalf("mkdir secrets: %v", err)
			}
			files := map[string]string{
				"aginix_search_api_key":        searchSecret,
				"aginix_audit_api_key":         auditSecret,
				"aginix_control_plane_api_key": cpSecret,
				"aginix_api_key_hmac.key":      apiKeyHMACKey,
				"database_url":                 dbURLSecret,
				"postgres_password":            pgPassSecret,
			}
			for name, val := range files {
				if err := os.WriteFile(filepath.Join(secretsDir, name), []byte(val+"\n"), 0o600); err != nil {
					t.Fatalf("write secret %s: %v", name, err)
				}
			}

			tomlText := extractConfigMapBlock(t, manifestPath, "gateway.toml")
			rewritten := strings.ReplaceAll(tomlText, "file:/run/secrets/", "file:"+secretsDir+string(filepath.Separator))
			cfgPath := filepath.Join(dir, "gateway.toml")
			if err := os.WriteFile(cfgPath, []byte(rewritten), 0o600); err != nil {
				t.Fatalf("write rewritten gateway.toml: %v", err)
			}

			cfg, err := config.LoadFromFile(cfgPath)
			if err != nil {
				t.Fatalf("LoadFromFile(%s) failed: %v", manifestPath, err)
			}
			if !cfg.Audit.Enabled() {
				t.Fatalf("%s: expected audit to be enabled", manifestPath)
			}
			if !cfg.ControlPlane.Enabled() || !cfg.ControlPlane.APIKeyHMACEnabled() {
				t.Fatalf("%s: expected control_plane and api_key_hmac to be enabled", manifestPath)
			}
			if cfg.PreDrainDelay != 5*time.Second {
				t.Fatalf("%s: expected PreDrainDelay=5s, got %v", manifestPath, cfg.PreDrainDelay)
			}
			if cfg.MaxConnectionAge != 60*time.Second {
				t.Fatalf("%s: expected MaxConnectionAge=60s, got %v", manifestPath, cfg.MaxConnectionAge)
			}
			if cfg.DrainTimeout != 20*time.Second {
				t.Fatalf("%s: expected DrainTimeout=20s, got %v", manifestPath, cfg.DrainTimeout)
			}

			summary := cfg.RedactedSummary()
			for _, secret := range []string{searchSecret, auditSecret, cpSecret, apiKeyHMACKey, dbURLSecret, pgPassSecret, "supersecret"} {
				if strings.Contains(summary, secret) {
					t.Fatalf("%s: RedactedSummary leaked secret %q: %s", manifestPath, secret, summary)
				}
			}
		})
	}
}

func TestDockerExampleGatewayTomlLoadsCleanly(t *testing.T) {
	examplePath := filepath.Join("..", "..", "..", "..", "deploy", "docker", "gateway.example.toml")
	raw, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatalf("read %s: %v", examplePath, err)
	}
	for _, documented := range []string{
		"pre_drain_delay_secs",
		"max_connection_age_secs",
		"pgbouncer_compat",
		"[audit]",
		"api_key_ref",
		"max_concurrency",
		"pool_min",
		"pool_max",
		"statement_timeout_ms",
		"api_key_hmac_key_ref",
		"[vector]",
		"[ingest]",
	} {
		if !strings.Contains(string(raw), documented) {
			t.Fatalf("deploy/docker/gateway.example.toml must document %q", documented)
		}
	}

	const (
		searchSecret = "docker-example-search-canary-key"
		dbURLSecret  = "postgresql://aginix@postgres:5432/aginix"
		pgPassSecret = "docker-example-pg-canary-pass"
	)
	t.Setenv("AGINIX_SEARCH_API_KEY", searchSecret)
	t.Setenv("DATABASE_URL", dbURLSecret)
	t.Setenv("POSTGRES_PASSWORD", pgPassSecret)

	cfg, err := config.LoadFromFile(examplePath)
	if err != nil {
		t.Fatalf("LoadFromFile(%s) failed: %v", examplePath, err)
	}
	if cfg.BindAddr != "0.0.0.0:8443" || cfg.BackendName != "pgvector-search" || cfg.IndexVersion != "pgvector-v1" {
		t.Fatalf("unexpected docker example config: %s", cfg.RedactedSummary())
	}
	if cfg.DBPoolMin != 2 || cfg.DBPoolMax != 20 || cfg.SQLStatementTimeoutMs != 5000 {
		t.Fatalf("unexpected docker example DB pool settings: %s", cfg.RedactedSummary())
	}
	if cfg.PreDrainDelay != 0 || cfg.MaxConnectionAge != 0 || cfg.PgBouncerCompat {
		t.Fatalf("expected optional K8s fields to default off in docker example: %s", cfg.RedactedSummary())
	}
	if cfg.Audit.Enabled() || cfg.Embedding.Enabled() {
		t.Fatalf("expected optional audit and embedding sections commented out by default: %s", cfg.RedactedSummary())
	}

	summary := cfg.RedactedSummary()
	for _, secret := range []string{searchSecret, dbURLSecret, pgPassSecret} {
		if strings.Contains(summary, secret) {
			t.Fatalf("RedactedSummary leaked secret %q: %s", secret, summary)
		}
	}
}

func TestVectorEmbeddingDimsDefaultAndValidation(t *testing.T) {
	t.Setenv("TEST_VEC_SEARCH_KEY", "vec-search-key")
	t.Setenv("TEST_VEC_DB_URL", "postgresql://aginix@postgres:5432/aginix")

	dir := t.TempDir()

	// Default when [vector] section is omitted.
	defaultPath := filepath.Join(dir, "default.toml")
	defaultTOML := `
[auth]
api_key_ref = "env:TEST_VEC_SEARCH_KEY"
[database]
url_ref = "env:TEST_VEC_DB_URL"
`
	if err := os.WriteFile(defaultPath, []byte(defaultTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFromFile(defaultPath)
	if err != nil {
		t.Fatalf("LoadFromFile default vector failed: %v", err)
	}
	if cfg.Vector.EmbeddingDims != 1536 {
		t.Fatalf("default Vector.EmbeddingDims = %d, want 1536", cfg.Vector.EmbeddingDims)
	}

	validCases := []struct {
		name string
		toml string
		want int
	}{
		{"min 64", "[auth]\napi_key_ref = \"env:TEST_VEC_SEARCH_KEY\"\n[database]\nurl_ref = \"env:TEST_VEC_DB_URL\"\n[vector]\nembedding_dims = 64\n", 64},
		{"mid 768", "[auth]\napi_key_ref = \"env:TEST_VEC_SEARCH_KEY\"\n[database]\nurl_ref = \"env:TEST_VEC_DB_URL\"\n[vector]\nembedding_dims = 768\n", 768},
		{"max 2000", "[auth]\napi_key_ref = \"env:TEST_VEC_SEARCH_KEY\"\n[database]\nurl_ref = \"env:TEST_VEC_DB_URL\"\n[vector]\nembedding_dims = 2000\n", 2000},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".toml")
			if err := os.WriteFile(p, []byte(tc.toml), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := config.LoadFromFile(p)
			if err != nil {
				t.Fatalf("LoadFromFile(%s) failed: %v", tc.name, err)
			}
			if got.Vector.EmbeddingDims != tc.want {
				t.Fatalf("Vector.EmbeddingDims = %d, want %d", got.Vector.EmbeddingDims, tc.want)
			}
		})
	}

	invalidCases := []struct {
		name string
		val  string
	}{
		{"zero", "0"},
		{"negative", "-1"},
		{"below_min", "63"},
		{"above_hnsw_max", "2001"},
		{"legacy_4096", "4096"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			p := filepath.Join(dir, "invalid_"+tc.name+".toml")
			body := "[auth]\napi_key_ref = \"env:TEST_VEC_SEARCH_KEY\"\n[database]\nurl_ref = \"env:TEST_VEC_DB_URL\"\n[vector]\nembedding_dims = " + tc.val + "\n"
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := config.LoadFromFile(p); err == nil {
				t.Fatalf("expected LoadFromFile to reject embedding_dims=%s", tc.val)
			}
		})
	}

	// Env loading default & invalid bounds.
	t.Setenv("AGINIX_SEARCH_API_KEY", "env-vec-search")
	t.Setenv("DATABASE_URL", "postgresql://aginix@postgres:5432/aginix")
	envCfg, err := config.LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv default vector failed: %v", err)
	}
	if envCfg.Vector.EmbeddingDims != 1536 {
		t.Fatalf("env default Vector.EmbeddingDims = %d, want 1536", envCfg.Vector.EmbeddingDims)
	}
	t.Setenv("VECTOR_EMBEDDING_DIMS", "1024")
	envCfg, err = config.LoadFromEnv()
	if err != nil || envCfg.Vector.EmbeddingDims != 1024 {
		t.Fatalf("LoadFromEnv with VECTOR_EMBEDDING_DIMS=1024 failed: dims=%d err=%v", envCfg.Vector.EmbeddingDims, err)
	}
	t.Setenv("VECTOR_EMBEDDING_DIMS", "32")
	if _, err := config.LoadFromEnv(); err == nil {
		t.Fatal("expected LoadFromEnv to reject VECTOR_EMBEDDING_DIMS=32")
	}
	t.Setenv("VECTOR_EMBEDDING_DIMS", "2001")
	if _, err := config.LoadFromEnv(); err == nil {
		t.Fatal("expected LoadFromEnv to reject VECTOR_EMBEDDING_DIMS=2001")
	}

	// Config.Validate() directly rejects zero and out-of-range EmbeddingDims.
	base := cfg
	for _, bad := range []int{0, -1, 63, 2001, 4096} {
		c := base
		c.Vector.EmbeddingDims = bad
		if err := c.Validate(); err == nil {
			t.Fatalf("expected Config.Validate() to reject EmbeddingDims=%d", bad)
		}
	}
	for _, good := range []int{64, 1536, 2000} {
		c := base
		c.Vector.EmbeddingDims = good
		if err := c.Validate(); err != nil {
			t.Fatalf("expected Config.Validate() to accept EmbeddingDims=%d, got %v", good, err)
		}
	}
}

func TestIngestConfigDefaultsCustomAndValidation(t *testing.T) {
	t.Setenv("TEST_ING_SEARCH_KEY", "ing-search-key")
	t.Setenv("TEST_ING_DB_URL", "postgresql://aginix@postgres:5432/aginix")

	dir := t.TempDir()

	// 1. Omitted [ingest] section gets safe defaults.
	defaultPath := filepath.Join(dir, "default.toml")
	defaultTOML := `
[auth]
api_key_ref = "env:TEST_ING_SEARCH_KEY"
[database]
url_ref = "env:TEST_ING_DB_URL"
`
	if err := os.WriteFile(defaultPath, []byte(defaultTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFromFile(defaultPath)
	if err != nil {
		t.Fatalf("LoadFromFile default ingest failed: %v", err)
	}
	def := config.DefaultIngestConfig()
	if cfg.Ingest != def {
		t.Fatalf("default Ingest = %+v, want %+v", cfg.Ingest, def)
	}
	if cfg.Ingest.MaxConcurrency != 8 ||
		cfg.Ingest.MaxFileBytes != 10*1024*1024 ||
		cfg.Ingest.MaxZipExpandRatio != 20 ||
		cfg.Ingest.MaxZipUncompressedBytes != 50*1024*1024 ||
		cfg.Ingest.MaxPages != 300 ||
		cfg.Ingest.MaxChunks != 1000 ||
		cfg.Ingest.ParseTimeout != 15*time.Second ||
		cfg.Ingest.ChunkMaxChars != 1000 ||
		cfg.Ingest.ChunkOverlapChars != 150 {
		t.Fatalf("unexpected ingest defaults: %+v", cfg.Ingest)
	}

	// 2. Explicit [ingest] overrides apply cleanly.
	customPath := filepath.Join(dir, "custom.toml")
	customTOML := `
[auth]
api_key_ref = "env:TEST_ING_SEARCH_KEY"
[database]
url_ref = "env:TEST_ING_DB_URL"
[ingest]
max_concurrency = 4
max_file_bytes = 2097152
max_zip_expand_ratio = 10
max_zip_uncompressed_bytes = 10485760
max_pages = 50
max_chunks = 200
parse_timeout_secs = 20
chunk_max_chars = 800
chunk_overlap_chars = 100
`
	if err := os.WriteFile(customPath, []byte(customTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	customCfg, err := config.LoadFromFile(customPath)
	if err != nil {
		t.Fatalf("LoadFromFile custom ingest failed: %v", err)
	}
	if customCfg.Ingest.MaxConcurrency != 4 ||
		customCfg.Ingest.MaxFileBytes != 2097152 ||
		customCfg.Ingest.MaxZipExpandRatio != 10 ||
		customCfg.Ingest.MaxZipUncompressedBytes != 10485760 ||
		customCfg.Ingest.MaxPages != 50 ||
		customCfg.Ingest.MaxChunks != 200 ||
		customCfg.Ingest.ParseTimeout != 20*time.Second ||
		customCfg.Ingest.ChunkMaxChars != 800 ||
		customCfg.Ingest.ChunkOverlapChars != 100 {
		t.Fatalf("unexpected custom ingest config: %+v", customCfg.Ingest)
	}

	// 3. Invalid [ingest] bounds must fail validation.
	badCases := []struct {
		name   string
		ingest string
	}{
		{"max_concurrency_zero", "max_concurrency = 0"},
		{"max_concurrency_excessive", "max_concurrency = 129"},
		{"max_file_bytes_too_small", "max_file_bytes = 512"},
		{"max_file_bytes_too_large", "max_file_bytes = 200000000"},
		{"max_zip_expand_ratio_zero", "max_zip_expand_ratio = 0"},
		{"max_zip_expand_ratio_excessive", "max_zip_expand_ratio = 101"},
		{"max_zip_uncompressed_too_small", "max_zip_uncompressed_bytes = 512"},
		{"max_pages_zero", "max_pages = 0"},
		{"max_pages_excessive", "max_pages = 5001"},
		{"max_chunks_zero", "max_chunks = 0"},
		{"max_chunks_excessive", "max_chunks = 10001"},
		{"parse_timeout_zero", "parse_timeout_secs = 0"},
		{"parse_timeout_excessive", "parse_timeout_secs = 121"},
		{"chunk_max_chars_too_small", "chunk_max_chars = 50"},
		{"chunk_overlap_negative", "chunk_overlap_chars = -1"},
		{"chunk_overlap_gte_max", "chunk_max_chars = 500\nchunk_overlap_chars = 500"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, "bad_"+tc.name+".toml")
			body := "[auth]\napi_key_ref = \"env:TEST_ING_SEARCH_KEY\"\n[database]\nurl_ref = \"env:TEST_ING_DB_URL\"\n[ingest]\n" + tc.ingest + "\n"
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := config.LoadFromFile(p); err == nil {
				t.Fatalf("expected error for invalid ingest case %q", tc.name)
			}
		})
	}

	// 4. Env loading applies default Ingest config cleanly.
	t.Setenv("AGINIX_SEARCH_API_KEY", "env-ing-search")
	t.Setenv("DATABASE_URL", "postgresql://aginix@postgres:5432/aginix")
	envCfg, err := config.LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv default ingest failed: %v", err)
	}
	if envCfg.Ingest != def {
		t.Fatalf("LoadFromEnv Ingest = %+v, want %+v", envCfg.Ingest, def)
	}
}

func TestControlPlaneAPIKeyHMACKeyRefValidation(t *testing.T) {
	const (
		hexKey32 = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
		b64Key32 = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	)
	t.Setenv("TEST_CP_HMAC_SEARCH", "search-key-cp")
	t.Setenv("TEST_CP_HMAC_DB", "postgresql://aginix@postgres:5432/aginix")
	t.Setenv("TEST_CP_HMAC_CPKEY", "cp-key-secret")
	t.Setenv("TEST_CP_HMAC_HEX", hexKey32)
	t.Setenv("TEST_CP_HMAC_B64", b64Key32)
	t.Setenv("TEST_CP_HMAC_SHORT", "01020304")
	t.Setenv("TEST_CP_HMAC_BAD", "not-valid-key-material!!!")

	dir := t.TempDir()

	// 1. Valid 64-char hex key via env:
	hexPath := filepath.Join(dir, "hex.toml")
	hexTOML := `
[auth]
api_key_ref = "env:TEST_CP_HMAC_SEARCH"
[database]
url_ref = "env:TEST_CP_HMAC_DB"
[control_plane]
api_key_ref = "env:TEST_CP_HMAC_CPKEY"
api_key_hmac_key_ref = "env:TEST_CP_HMAC_HEX"
`
	if err := os.WriteFile(hexPath, []byte(hexTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgHex, err := config.LoadFromFile(hexPath)
	if err != nil {
		t.Fatalf("LoadFromFile hex api_key_hmac_key_ref failed: %v", err)
	}
	if !cfgHex.ControlPlane.APIKeyHMACEnabled() || len(cfgHex.ControlPlane.APIKeyHMACKey) != 32 {
		t.Fatalf("expected 32-byte APIKeyHMACKey, got len=%d", len(cfgHex.ControlPlane.APIKeyHMACKey))
	}
	if strings.Contains(cfgHex.RedactedSummary(), hexKey32) {
		t.Fatalf("RedactedSummary leaked api_key_hmac_key: %s", cfgHex.RedactedSummary())
	}

	// 2. Valid base64 key decodes to identical 32 bytes.
	b64Path := filepath.Join(dir, "b64.toml")
	b64TOML := strings.ReplaceAll(hexTOML, "env:TEST_CP_HMAC_HEX", "env:TEST_CP_HMAC_B64")
	if err := os.WriteFile(b64Path, []byte(b64TOML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgB64, err := config.LoadFromFile(b64Path)
	if err != nil {
		t.Fatalf("LoadFromFile b64 api_key_hmac_key_ref failed: %v", err)
	}
	if string(cfgHex.ControlPlane.APIKeyHMACKey) != string(cfgB64.ControlPlane.APIKeyHMACKey) {
		t.Fatalf("hex and base64 decoded keys differ")
	}

	// 3. Valid file: secret reference.
	keyFile := filepath.Join(dir, "hmac.key")
	if err := os.WriteFile(keyFile, []byte(hexKey32+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(dir, "file.toml")
	fileTOML := strings.ReplaceAll(hexTOML, "env:TEST_CP_HMAC_HEX", "file:"+keyFile)
	if err := os.WriteFile(filePath, []byte(fileTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgFile, err := config.LoadFromFile(filePath)
	if err != nil {
		t.Fatalf("LoadFromFile file api_key_hmac_key_ref failed: %v", err)
	}
	if string(cfgFile.ControlPlane.APIKeyHMACKey) != string(cfgHex.ControlPlane.APIKeyHMACKey) {
		t.Fatalf("file decoded key differs from env hex key")
	}

	// 4. Optional when omitted: control_plane still loads cleanly.
	omitPath := filepath.Join(dir, "omit.toml")
	omitTOML := strings.ReplaceAll(hexTOML, "api_key_hmac_key_ref = \"env:TEST_CP_HMAC_HEX\"\n", "")
	if err := os.WriteFile(omitPath, []byte(omitTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgOmit, err := config.LoadFromFile(omitPath)
	if err != nil {
		t.Fatalf("LoadFromFile omitted api_key_hmac_key_ref failed: %v", err)
	}
	if cfgOmit.ControlPlane.APIKeyHMACEnabled() {
		t.Fatalf("expected APIKeyHMACEnabled=false when omitted")
	}

	// 5. Negative cases: plaintext ref, wrong length, invalid encoding, non-32-byte key.
	for _, tc := range []struct {
		name string
		ref  string
	}{
		{"plaintext", hexKey32},
		{"short", "env:TEST_CP_HMAC_SHORT"},
		{"bad_encoding", "env:TEST_CP_HMAC_BAD"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, "bad_"+tc.name+".toml")
			body := strings.ReplaceAll(hexTOML, "env:TEST_CP_HMAC_HEX", tc.ref)
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := config.LoadFromFile(p); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
	badCfg := cfgHex
	badCfg.ControlPlane.APIKeyHMACKey = []byte("too-short")
	if err := badCfg.Validate(); err == nil {
		t.Fatal("expected Validate() to reject non-32-byte APIKeyHMACKey")
	}

	// 6. api_key_hmac_key_ref set without api_key_ref must be rejected by both LoadFromFile and Validate().
	noCPKeyPath := filepath.Join(dir, "hmac_without_cp_key.toml")
	noCPKeyTOML := `
[auth]
api_key_ref = "env:TEST_CP_HMAC_SEARCH"
[database]
url_ref = "env:TEST_CP_HMAC_DB"
[control_plane]
api_key_hmac_key_ref = "env:TEST_CP_HMAC_HEX"
`
	if err := os.WriteFile(noCPKeyPath, []byte(noCPKeyTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadFromFile(noCPKeyPath); err == nil {
		t.Fatal("expected LoadFromFile to reject api_key_hmac_key_ref without api_key_ref")
	}
	noCPKeyCfg := cfgHex
	noCPKeyCfg.ControlPlane.APIKey = ""
	if err := noCPKeyCfg.Validate(); err == nil {
		t.Fatal("expected Validate() to reject APIKeyHMACKey set without ControlPlane.APIKey")
	}
}

func TestControlPlaneAllowedChatModelsValidation(t *testing.T) {
	t.Setenv("TEST_CP_MODELS_SEARCH", "search-key-cp")
	t.Setenv("TEST_CP_MODELS_DB", "postgresql://aginix@postgres:5432/aginix")
	t.Setenv("TEST_CP_MODELS_CPKEY", "cp-key-secret")

	dir := t.TempDir()

	validPath := filepath.Join(dir, "valid.toml")
	validTOML := `
[auth]
api_key_ref = "env:TEST_CP_MODELS_SEARCH"
[database]
url_ref = "env:TEST_CP_MODELS_DB"
[control_plane]
api_key_ref = "env:TEST_CP_MODELS_CPKEY"
[control_plane.allowed_chat_models]
primary = ["gpt-a", "gpt-a-mini", "gpt-a"]
secondary = ["gpt-b"]
`
	if err := os.WriteFile(validPath, []byte(validTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFromFile(validPath)
	if err != nil {
		t.Fatalf("LoadFromFile valid allowed_chat_models failed: %v", err)
	}
	if !cfg.ControlPlane.HasAllowedChatModels() {
		t.Fatal("expected HasAllowedChatModels() == true")
	}
	if !cfg.ControlPlane.IsChatModelAllowed("primary", "gpt-a") ||
		!cfg.ControlPlane.IsChatModelAllowed("secondary", "gpt-b") ||
		cfg.ControlPlane.IsChatModelAllowed("secondary", "gpt-unlisted") ||
		cfg.ControlPlane.IsChatModelAllowed("rogue", "gpt-x") {
		t.Fatalf("unexpected IsChatModelAllowed results for %+v", cfg.ControlPlane.AllowedChatModels)
	}
	if len(cfg.ControlPlane.AllowedChatModels["primary"]) != 2 {
		t.Fatalf("expected deduplicated primary models, got %v", cfg.ControlPlane.AllowedChatModels["primary"])
	}

	// Empty model name is rejected.
	badModelPath := filepath.Join(dir, "bad_model.toml")
	badModelTOML := strings.ReplaceAll(validTOML, `"gpt-b"`, `""`)
	if err := os.WriteFile(badModelPath, []byte(badModelTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadFromFile(badModelPath); err == nil {
		t.Fatal("expected LoadFromFile to reject empty allowed_chat_models entry")
	}

	// allowed_chat_models without control_plane.api_key_ref is rejected.
	noKeyPath := filepath.Join(dir, "no_key.toml")
	noKeyTOML := strings.ReplaceAll(validTOML, `api_key_ref = "env:TEST_CP_MODELS_CPKEY"`+"\n", "")
	if err := os.WriteFile(noKeyPath, []byte(noKeyTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadFromFile(noKeyPath); err == nil {
		t.Fatal("expected LoadFromFile to reject allowed_chat_models without control_plane.api_key_ref")
	}
	badCfg := cfg
	badCfg.ControlPlane.APIKey = ""
	if err := badCfg.Validate(); err == nil {
		t.Fatal("expected Validate() to reject AllowedChatModels without ControlPlane.APIKey")
	}
}
