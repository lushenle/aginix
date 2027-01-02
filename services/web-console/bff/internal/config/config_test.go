package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aginix/web-console/internal/config"
)

const testHexKey32 = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

func TestLoadFromTOMLProductionAndLocalModes(t *testing.T) {
	t.Setenv("TEST_CONSOLE_COOKIE_KEY", testHexKey32)

	prodTOML := `
env = "production"

[server]
bind_addr = "0.0.0.0:8090"
pre_drain_delay_secs = 5

[upstream.aginix]
base_url = "http://aginix-server.aginix.svc.cluster.local:8080"
allowed_hosts = ["aginix-server.aginix.svc.cluster.local"]
forwarded_host = "search.example.com"
timeout_secs = 10

[auth]
cookie_aes_key_ref = "env:TEST_CONSOLE_COOKIE_KEY"
allowed_origins = ["https://search.example.com"]
`
	cfg, err := config.LoadFromTOML([]byte(prodTOML))
	if err != nil {
		t.Fatalf("expected valid production config, got %v", err)
	}
	if !cfg.Auth.CookieSecure {
		t.Fatal("production cookie_secure must default to true")
	}
	if strings.Contains(cfg.String(), testHexKey32) {
		t.Fatalf("Config.String leaked key: %s", cfg.String())
	}

	// File secret reference works in local mode with dev_session_login enabled.
	keyFile := filepath.Join(t.TempDir(), "cookie.key")
	if err := os.WriteFile(keyFile, []byte(testHexKey32+"\n"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	localTOML := `
env = "local"

[upstream.aginix]
base_url = "http://127.0.0.1:8080"
allowed_hosts = ["127.0.0.1"]

[auth]
cookie_secure = false
cookie_aes_key_ref = "file:` + keyFile + `"
allowed_origins = ["http://localhost:5173"]
dev_session_login = true
`
	localCfg, err := config.LoadFromTOML([]byte(localTOML))
	if err != nil {
		t.Fatalf("expected valid local config, got %v", err)
	}
	if !localCfg.Auth.DevSessionLogin || localCfg.Auth.CookieSecure {
		t.Fatalf("unexpected local auth config: %+v", localCfg.Auth)
	}
}

func TestLoadFromTOMLRejectsSecurityViolations(t *testing.T) {
	t.Setenv("TEST_CONSOLE_COOKIE_KEY", testHexKey32)

	cases := []struct {
		name string
		toml string
	}{
		{
			name: "plaintext_cookie_key",
			toml: `
env = "local"
[upstream.aginix]
base_url = "http://127.0.0.1:8080"
allowed_hosts = ["127.0.0.1"]
[auth]
cookie_aes_key_ref = "` + testHexKey32 + `"
allowed_origins = ["http://localhost:5173"]
`,
		},
		{
			name: "dev_session_login_in_production",
			toml: `
env = "production"
[upstream.aginix]
base_url = "http://aginix-server:8080"
allowed_hosts = ["aginix-server"]
[auth]
cookie_aes_key_ref = "env:TEST_CONSOLE_COOKIE_KEY"
allowed_origins = ["https://search.example.com"]
dev_session_login = true
`,
		},
		{
			name: "insecure_cookie_in_production",
			toml: `
env = "production"
[upstream.aginix]
base_url = "http://aginix-server:8080"
allowed_hosts = ["aginix-server"]
[auth]
cookie_secure = false
cookie_aes_key_ref = "env:TEST_CONSOLE_COOKIE_KEY"
allowed_origins = ["https://search.example.com"]
`,
		},
		{
			name: "http_origin_in_production",
			toml: `
env = "production"
[upstream.aginix]
base_url = "http://aginix-server:8080"
allowed_hosts = ["aginix-server"]
[auth]
cookie_aes_key_ref = "env:TEST_CONSOLE_COOKIE_KEY"
allowed_origins = ["http://search.example.com"]
`,
		},
		{
			name: "host_not_in_allowlist",
			toml: `
env = "production"
[upstream.aginix]
base_url = "http://evil.internal:8080"
allowed_hosts = ["aginix-server"]
[auth]
cookie_aes_key_ref = "env:TEST_CONSOLE_COOKIE_KEY"
allowed_origins = ["https://search.example.com"]
`,
		},
		{
			name: "unknown_field",
			toml: `
env = "local"
mystery = true
[upstream.aginix]
base_url = "http://127.0.0.1:8080"
allowed_hosts = ["127.0.0.1"]
[auth]
cookie_aes_key_ref = "env:TEST_CONSOLE_COOKIE_KEY"
allowed_origins = ["http://localhost:5173"]
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.LoadFromTOML([]byte(tc.toml)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestK8sAndDockerConsoleTemplatesValidateOffline(t *testing.T) {
	t.Setenv("AGINIX_CONSOLE_COOKIE_AES_KEY", testHexKey32)
	t.Setenv("AGINIX_SEARCH_API_KEY", "test-search-key-1")
	t.Setenv("AGINIX_AUDIT_API_KEY", "test-audit-key-2")
	tmp := t.TempDir()
	caFile := filepath.Join(tmp, "ca.pem")
	_ = os.WriteFile(caFile, []byte("placeholder-ca"), 0o600)

	dockerPath := filepath.Join("..", "..", "..", "..", "..", "deploy", "docker", "console.example.toml")
	rawDocker, err := os.ReadFile(dockerPath)
	if err != nil {
		t.Fatalf("read docker console.example.toml: %v", err)
	}
	dockerTOML := strings.ReplaceAll(string(rawDocker), "/etc/web-console/certs/ca.pem", caFile)
	if _, err := config.LoadFromTOML([]byte(dockerTOML)); err != nil {
		t.Fatalf("docker console.example.toml failed validation: %v", err)
	}

	// Extract embedded console.toml from K8s ConfigMap and swap secret/CA paths to temp files.
	k8sPath := filepath.Join("..", "..", "..", "..", "..", "deploy", "k8s", "base", "configmap-web-console.yaml")
	rawYAML, err := os.ReadFile(k8sPath)
	if err != nil {
		t.Fatalf("read k8s configmap: %v", err)
	}
	idx := strings.Index(string(rawYAML), "console.toml: |")
	if idx < 0 {
		t.Fatal("console.toml block not found in configmap-web-console.yaml")
	}
	var lines []string
	for _, line := range strings.Split(string(rawYAML)[idx+len("console.toml: |"):], "\n") {
		if strings.HasPrefix(line, "    ") {
			lines = append(lines, strings.TrimPrefix(line, "    "))
		} else if strings.TrimSpace(line) == "" {
			lines = append(lines, "")
		}
	}
	cookieFile := filepath.Join(tmp, "cookie.key")
	searchKeyFile := filepath.Join(tmp, "search.key")
	auditKeyFile := filepath.Join(tmp, "audit.key")
	cpKeyFile := filepath.Join(tmp, "control_plane.key")
	_ = os.WriteFile(cookieFile, []byte(testHexKey32), 0o600)
	_ = os.WriteFile(searchKeyFile, []byte("search-key-1"), 0o600)
	_ = os.WriteFile(auditKeyFile, []byte("audit-key-2"), 0o600)
	_ = os.WriteFile(cpKeyFile, []byte("control-plane-key-3"), 0o600)

	tomlStr := strings.Join(lines, "\n")
	tomlStr = strings.ReplaceAll(tomlStr, "/etc/web-console/certs/ca.pem", caFile)
	tomlStr = strings.ReplaceAll(tomlStr, "/run/secrets/web_console_cookie_aes.key", cookieFile)
	tomlStr = strings.ReplaceAll(tomlStr, "/run/secrets/aginix_search_api_key", searchKeyFile)
	tomlStr = strings.ReplaceAll(tomlStr, "/run/secrets/aginix_audit_api_key", auditKeyFile)
	tomlStr = strings.ReplaceAll(tomlStr, "/run/secrets/aginix_control_plane_api_key", cpKeyFile)
	k8sCfg, err := config.LoadFromTOML([]byte(tomlStr))
	if err != nil {
		t.Fatalf("k8s base configmap-web-console.yaml failed validation: %v", err)
	}
	if k8sCfg.Upstream.SearchGateway == nil || k8sCfg.Upstream.SearchGateway.ControlPlaneAPIKey == "" {
		t.Fatal("k8s base configmap-web-console.yaml must configure control_plane_api_key_ref")
	}
	if k8sCfg.Upstream.SearchGateway.MaxKBUploadBytes != 12582912 {
		t.Fatalf("k8s base configmap-web-console.yaml max_kb_upload_bytes = %d, want 12582912", k8sCfg.Upstream.SearchGateway.MaxKBUploadBytes)
	}
}

func TestGrafanaURLConfig(t *testing.T) {
	t.Setenv("TEST_GRAFANA_COOKIE_KEY", strings.Repeat("a", 64))
	base := `
env = "local"
[server]
bind_addr = "127.0.0.1:8090"
[upstream.aginix]
base_url = "http://127.0.0.1:8080"
allowed_hosts = ["127.0.0.1"]
[auth]
cookie_aes_key_ref = "env:TEST_GRAFANA_COOKIE_KEY"
allowed_origins = ["http://127.0.0.1:8090"]
`
	for _, tc := range []struct {
		name    string
		rawURL  string
		want    string
		wantErr bool
	}{
		{name: "empty allowed", rawURL: "", want: ""},
		{name: "root slash preserved", rawURL: "/", want: "/"},
		{name: "relative path", rawURL: "/grafana/", want: "/grafana"},
		{name: "https url", rawURL: "https://grafana.example.com/", want: "https://grafana.example.com"},
		{name: "javascript rejected", rawURL: "javascript:alert(1)", wantErr: true},
		{name: "protocol relative rejected", rawURL: "//evil.example.com", wantErr: true},
		{name: "fragment rejected", rawURL: "/grafana#frag", wantErr: true},
		{name: "control char rejected", rawURL: `/grafana\u001fevil`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tomlBody := base + "\n[observability]\ngrafana_url = " + `"` + tc.rawURL + `"` + "\n"
			cfg, err := config.LoadFromTOML([]byte(tomlBody))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for grafana_url=%q, got nil", tc.rawURL)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for grafana_url=%q: %v", tc.rawURL, err)
			}
			if cfg.Observability.GrafanaURL != tc.want {
				t.Fatalf("grafana_url = %q, want %q", cfg.Observability.GrafanaURL, tc.want)
			}
		})
	}
}

func TestIngestAgentUpstreamValidation(t *testing.T) {
	t.Setenv("TEST_COOKIE_KEY", strings.Repeat("a", 64))
	t.Setenv("TEST_INGEST_KEY", "ingest-secret-key")

	base := `
env = "local"
[server]
bind_addr = "127.0.0.1:8090"
[upstream.aginix]
base_url = "http://127.0.0.1:8080"
allowed_hosts = ["127.0.0.1"]
[auth]
cookie_aes_key_ref = "env:TEST_COOKIE_KEY"
allowed_origins = ["http://localhost:5173"]
`
	for _, tc := range []struct {
		name    string
		section string
		wantErr bool
	}{
		{
			name: "valid ingest_agent section",
			section: `
[upstream.ingest_agent]
base_url = "http://ingest-agent:8090"
allowed_hosts = ["ingest-agent"]
api_key_ref = "env:TEST_INGEST_KEY"
timeout_secs = 60
`,
			wantErr: false,
		},
		{
			name: "missing api_key_ref rejected",
			section: `
[upstream.ingest_agent]
base_url = "http://ingest-agent:8090"
allowed_hosts = ["ingest-agent"]
`,
			wantErr: true,
		},
		{
			name: "host outside allowed_hosts rejected",
			section: `
[upstream.ingest_agent]
base_url = "http://evil.example.com:8090"
allowed_hosts = ["ingest-agent"]
api_key_ref = "env:TEST_INGEST_KEY"
`,
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.LoadFromTOML([]byte(base + tc.section))
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}
