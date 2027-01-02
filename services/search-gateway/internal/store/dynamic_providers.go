package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"aginix/search-gateway/internal/store/db"
)

// DynamicModelProviderRecord stores one dynamically managed HTTPS Chat Model provider.
// APIKeyCiphertext is persisted encrypted (AES-256-GCM) and never returned in admin list responses.
type DynamicModelProviderRecord struct {
	ProviderID       string    `json:"provider_id"`
	DisplayName      string    `json:"display_name"`
	Endpoint         string    `json:"endpoint"`
	AllowedHosts     []string  `json:"allowed_hosts"`
	DefaultModel     string    `json:"default_model"`
	AllowedModels    []string  `json:"allowed_models"`
	TimeoutSecs      int       `json:"timeout_secs"`
	APIKeyCiphertext string    `json:"api_key_ciphertext,omitempty"`
	SecretConfigured bool      `json:"secret_configured"`
	Enabled          bool      `json:"enabled"`
	Revision         int64     `json:"revision"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// RedactedCopy returns a copy safe for admin list APIs and control_plane_revisions (no ciphertext).
func (r DynamicModelProviderRecord) RedactedCopy() DynamicModelProviderRecord {
	r.SecretConfigured = r.SecretConfigured || strings.TrimSpace(r.APIKeyCiphertext) != ""
	r.APIKeyCiphertext = ""
	return r
}

// DynamicOidcProviderRecord stores one dynamically managed HTTPS OIDC SSO provider.
// ClientSecretCiphertext is persisted encrypted (AES-256-GCM) and never returned in admin list responses.
type DynamicOidcProviderRecord struct {
	ProviderID             string    `json:"provider_id"`
	DisplayName            string    `json:"display_name"`
	Issuer                 string    `json:"issuer"`
	ClientID               string    `json:"client_id"`
	ClientSecretCiphertext string    `json:"client_secret_ciphertext,omitempty"`
	SecretConfigured       bool      `json:"secret_configured"`
	RedirectURI            string    `json:"redirect_uri"`
	AllowedHosts           []string  `json:"allowed_hosts"`
	Scopes                 []string  `json:"scopes"`
	GroupsClaim            string    `json:"groups_claim"`
	Enabled                bool      `json:"enabled"`
	Revision               int64     `json:"revision"`
	UpdatedAt              time.Time `json:"updated_at"`
}

// RedactedCopy returns a copy safe for admin list APIs and control_plane_revisions (no ciphertext).
func (r DynamicOidcProviderRecord) RedactedCopy() DynamicOidcProviderRecord {
	r.SecretConfigured = r.SecretConfigured || strings.TrimSpace(r.ClientSecretCiphertext) != ""
	r.ClientSecretCiphertext = ""
	return r
}

func isValidDynamicProviderID(id string, forbidGitHub bool) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	if forbidGitHub && strings.EqualFold(id, "github") {
		return false
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'
		if !ok {
			return false
		}
	}
	return true
}

var (
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	thisNetPrefix  = netip.MustParsePrefix("0.0.0.0/8")
	reservedPrefix = netip.MustParsePrefix("240.0.0.0/4")
)

func isBlockedDynamicProviderHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return true
	}
	unwrapped := strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if addr, err := netip.ParseAddr(unwrapped); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() ||
			addr.IsPrivate() ||
			addr.IsLinkLocalUnicast() ||
			addr.IsLinkLocalMulticast() ||
			addr.IsMulticast() ||
			addr.IsUnspecified() {
			return true
		}
		if addr.Is4() && (cgnatPrefix.Contains(addr) || thisNetPrefix.Contains(addr) || reservedPrefix.Contains(addr)) {
			return true
		}
		return false
	}
	if h == "localhost" || h == "localhost.localdomain" || h == "metadata.google.internal" || h == "metadata.goog" {
		return true
	}
	for _, suffix := range []string{".local", ".internal", ".localhost", ".svc", ".cluster.local"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	// Reject bare single-label internal service names (e.g., search-gateway, postgres, redis).
	if !strings.Contains(h, ".") {
		return true
	}
	return false
}

func validateExactAllowedHosts(hosts []string) ([]string, error) {
	cleaned := dedupTrimmed(hosts)
	if len(cleaned) == 0 || len(cleaned) > 32 {
		return nil, fmt.Errorf("%w: allowed_hosts must contain 1..=32 exact hosts", ErrInvalidControlPlaneInput)
	}
	out := make([]string, 0, len(cleaned))
	for _, raw := range cleaned {
		h := strings.ToLower(strings.TrimSpace(raw))
		if h == "" || len(h) > 253 || strings.ContainsAny(h, "*/\\ \t\r\n?#") || strings.Contains(h, "://") {
			return nil, fmt.Errorf("%w: invalid allowed_hosts entry %q", ErrInvalidControlPlaneInput, raw)
		}
		if isBlockedDynamicProviderHost(h) {
			return nil, fmt.Errorf("%w: allowed_hosts entry %q targets a blocked internal or private host", ErrInvalidControlPlaneInput, raw)
		}
		out = append(out, h)
	}
	return out, nil
}

func validateHTTPSAllowedURL(rawURL string, allowedHosts []string, field string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || len(trimmed) > 2048 || strings.ContainsAny(trimmed, "\r\n\t#") {
		return "", fmt.Errorf("%w: %s must be a valid https URL without fragments or control chars", ErrInvalidControlPlaneInput, field)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return "", fmt.Errorf("%w: %s must be an https URL without embedded credentials", ErrInvalidControlPlaneInput, field)
	}
	host := strings.ToLower(parsed.Hostname())
	matched := false
	for _, allowed := range allowedHosts {
		if strings.EqualFold(allowed, host) {
			matched = true
			break
		}
	}
	if !matched {
		return "", fmt.Errorf("%w: %s host %q is not in allowed_hosts", ErrInvalidControlPlaneInput, field, host)
	}
	return trimmed, nil
}

// ValidateDynamicModelProvider validates and normalizes a dynamic model provider record.
func ValidateDynamicModelProvider(rec DynamicModelProviderRecord) (DynamicModelProviderRecord, error) {
	rec.ProviderID = strings.TrimSpace(rec.ProviderID)
	if !isValidDynamicProviderID(rec.ProviderID, false) {
		return DynamicModelProviderRecord{}, fmt.Errorf("%w: provider_id must be 1..=64 [a-zA-Z0-9_-]", ErrInvalidControlPlaneInput)
	}
	rec.DisplayName = strings.TrimSpace(rec.DisplayName)
	if rec.DisplayName == "" || len(rec.DisplayName) > 128 {
		return DynamicModelProviderRecord{}, fmt.Errorf("%w: display_name must be 1..=128 chars", ErrInvalidControlPlaneInput)
	}
	hosts, err := validateExactAllowedHosts(rec.AllowedHosts)
	if err != nil {
		return DynamicModelProviderRecord{}, err
	}
	rec.AllowedHosts = hosts
	ep, err := validateHTTPSAllowedURL(rec.Endpoint, rec.AllowedHosts, "endpoint")
	if err != nil {
		return DynamicModelProviderRecord{}, err
	}
	rec.Endpoint = ep
	rec.DefaultModel = strings.TrimSpace(rec.DefaultModel)
	if rec.DefaultModel == "" || len(rec.DefaultModel) > 128 {
		return DynamicModelProviderRecord{}, fmt.Errorf("%w: default_model must be 1..=128 chars", ErrInvalidControlPlaneInput)
	}
	models := dedupTrimmed(rec.AllowedModels)
	if len(models) == 0 {
		models = []string{rec.DefaultModel}
	}
	hasDefault := false
	for _, m := range models {
		if m == rec.DefaultModel {
			hasDefault = true
			break
		}
	}
	if !hasDefault {
		models = append([]string{rec.DefaultModel}, models...)
	}
	rec.AllowedModels = models
	if rec.TimeoutSecs == 0 {
		rec.TimeoutSecs = 30
	}
	if rec.TimeoutSecs < 1 || rec.TimeoutSecs > 120 {
		return DynamicModelProviderRecord{}, fmt.Errorf("%w: timeout_secs must be within 1..=120", ErrInvalidControlPlaneInput)
	}
	return rec, nil
}

// ValidateDynamicOidcProvider validates and normalizes a dynamic OIDC provider record.
func ValidateDynamicOidcProvider(rec DynamicOidcProviderRecord) (DynamicOidcProviderRecord, error) {
	rec.ProviderID = strings.TrimSpace(rec.ProviderID)
	if !isValidDynamicProviderID(rec.ProviderID, true) {
		return DynamicOidcProviderRecord{}, fmt.Errorf("%w: provider_id must be 1..=64 [a-zA-Z0-9_-] and cannot be github", ErrInvalidControlPlaneInput)
	}
	rec.DisplayName = strings.TrimSpace(rec.DisplayName)
	if rec.DisplayName == "" || len(rec.DisplayName) > 128 {
		return DynamicOidcProviderRecord{}, fmt.Errorf("%w: display_name must be 1..=128 chars", ErrInvalidControlPlaneInput)
	}
	hosts, err := validateExactAllowedHosts(rec.AllowedHosts)
	if err != nil {
		return DynamicOidcProviderRecord{}, err
	}
	rec.AllowedHosts = hosts
	issuer, err := validateHTTPSAllowedURL(rec.Issuer, rec.AllowedHosts, "issuer")
	if err != nil {
		return DynamicOidcProviderRecord{}, err
	}
	rec.Issuer = issuer
	rec.ClientID = strings.TrimSpace(rec.ClientID)
	if rec.ClientID == "" || len(rec.ClientID) > 256 {
		return DynamicOidcProviderRecord{}, fmt.Errorf("%w: client_id must be 1..=256 chars", ErrInvalidControlPlaneInput)
	}
	rec.RedirectURI = strings.TrimSpace(rec.RedirectURI)
	if rec.RedirectURI == "" || len(rec.RedirectURI) > 2048 || strings.ContainsAny(rec.RedirectURI, "\r\n\t#") {
		return DynamicOidcProviderRecord{}, fmt.Errorf("%w: redirect_uri must be a valid URL without fragments or control chars", ErrInvalidControlPlaneInput)
	}
	parsedRedirect, err := url.Parse(rec.RedirectURI)
	expectedCallbackPath := "/auth/oidc/" + rec.ProviderID + "/callback"
	if err != nil ||
		parsedRedirect.Scheme != "https" ||
		parsedRedirect.Host == "" ||
		parsedRedirect.User != nil ||
		parsedRedirect.RawQuery != "" ||
		parsedRedirect.Fragment != "" ||
		parsedRedirect.Path != expectedCallbackPath {
		return DynamicOidcProviderRecord{}, fmt.Errorf("%w: redirect_uri must be an https URL with exact path %s and no query/fragment", ErrInvalidControlPlaneInput, expectedCallbackPath)
	}
	scopes := dedupTrimmed(rec.Scopes)
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	rec.Scopes = scopes
	rec.GroupsClaim = strings.TrimSpace(rec.GroupsClaim)
	if rec.GroupsClaim == "" {
		rec.GroupsClaim = "groups"
	}
	return rec, nil
}

// ListDynamicModelProviders returns all dynamic model providers; ciphertext is included only when includeSecrets is true.
func (s *PostgresStore) ListDynamicModelProviders(ctx context.Context, includeSecrets bool) ([]DynamicModelProviderRecord, error) {
	rows, err := s.queries.ListDynamicModelProviders(ctx)
	if err != nil {
		return nil, fmt.Errorf("list dynamic model providers: %w", err)
	}
	out := make([]DynamicModelProviderRecord, 0, len(rows))
	for _, row := range rows {
		r := DynamicModelProviderRecord{
			ProviderID:       row.ProviderID,
			DisplayName:      row.DisplayName,
			Endpoint:         row.Endpoint,
			AllowedHosts:     row.AllowedHosts,
			DefaultModel:     row.DefaultModel,
			AllowedModels:    row.AllowedModels,
			TimeoutSecs:      int(row.TimeoutSecs),
			APIKeyCiphertext: row.ApiKeyCiphertext,
			SecretConfigured: strings.TrimSpace(row.ApiKeyCiphertext) != "",
			Enabled:          row.Enabled,
			Revision:         row.Revision,
			UpdatedAt:        row.UpdatedAt,
		}
		if !includeSecrets {
			r.APIKeyCiphertext = ""
		}
		out = append(out, r)
	}
	return out, nil
}

// UpsertDynamicModelProvider creates or updates an encrypted dynamic model provider.
// When rec.APIKeyCiphertext is empty on an existing provider, the previously stored ciphertext is preserved.
func (s *PostgresStore) UpsertDynamicModelProvider(
	ctx context.Context,
	rec DynamicModelProviderRecord,
	expectedRevision *int64,
	actor ControlPlaneActor,
) (DynamicModelProviderRecord, int64, error) {
	rec, err := ValidateDynamicModelProvider(rec)
	if err != nil {
		return DynamicModelProviderRecord{}, 0, err
	}
	var (
		saved     DynamicModelProviderRecord
		globalRev int64
	)
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		locked, err := qtx.LockDynamicModelProvider(ctx, rec.ProviderID)
		exists := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		currentRev := locked.Revision
		existingCipher := locked.ApiKeyCiphertext
		if expectedRevision != nil {
			if !exists && *expectedRevision != 0 {
				return ErrRevisionConflict
			}
			if exists && currentRev != *expectedRevision {
				return ErrRevisionConflict
			}
		}
		cipherToStore := strings.TrimSpace(rec.APIKeyCiphertext)
		if cipherToStore == "" {
			if !exists || strings.TrimSpace(existingCipher) == "" {
				return fmt.Errorf("%w: api_key is required when creating a dynamic model provider", ErrInvalidControlPlaneInput)
			}
			cipherToStore = existingCipher
		}
		nextRev := int64(1)
		if exists {
			nextRev = currentRev + 1
		}

		savedRow, err := qtx.UpsertDynamicModelProvider(ctx, db.UpsertDynamicModelProviderParams{
			ProviderID:       rec.ProviderID,
			DisplayName:      rec.DisplayName,
			Endpoint:         rec.Endpoint,
			AllowedHosts:     rec.AllowedHosts,
			DefaultModel:     rec.DefaultModel,
			AllowedModels:    rec.AllowedModels,
			TimeoutSecs:      int32(rec.TimeoutSecs),
			ApiKeyCiphertext: cipherToStore,
			Enabled:          rec.Enabled,
			Revision:         nextRev,
		})
		if err != nil {
			return fmt.Errorf("upsert dynamic model provider: %w", err)
		}
		saved = DynamicModelProviderRecord{
			ProviderID:       savedRow.ProviderID,
			DisplayName:      savedRow.DisplayName,
			Endpoint:         savedRow.Endpoint,
			AllowedHosts:     savedRow.AllowedHosts,
			DefaultModel:     savedRow.DefaultModel,
			AllowedModels:    savedRow.AllowedModels,
			TimeoutSecs:      int(savedRow.TimeoutSecs),
			SecretConfigured: true,
			Enabled:          savedRow.Enabled,
			Revision:         savedRow.Revision,
			UpdatedAt:        savedRow.UpdatedAt,
		}
		revisionPayload := map[string]any{
			"provider_id":    saved.ProviderID,
			"display_name":   saved.DisplayName,
			"endpoint":       saved.Endpoint,
			"allowed_hosts":  saved.AllowedHosts,
			"default_model":  saved.DefaultModel,
			"allowed_models": saved.AllowedModels,
			"timeout_secs":   saved.TimeoutSecs,
			"api_key":        "[REDACTED]",
			"enabled":        saved.Enabled,
			"revision":       saved.Revision,
		}
		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "model_provider", saved.ProviderID, "control_plane.model_provider.upsert", revisionPayload, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
		return DynamicModelProviderRecord{}, 0, err
	}
	return saved, globalRev, nil
}

// DeleteDynamicModelProvider removes a dynamically managed model provider and records an audit revision.
func (s *PostgresStore) DeleteDynamicModelProvider(ctx context.Context, providerID string, actor ControlPlaneActor) (int64, error) {
	providerID = strings.TrimSpace(providerID)
	if !isValidDynamicProviderID(providerID, false) {
		return 0, fmt.Errorf("%w: invalid provider_id", ErrInvalidControlPlaneInput)
	}
	var globalRev int64
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		affected, err := qtx.DeleteDynamicModelProvider(ctx, providerID)
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrControlPlaneNotFound
		}
		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "model_provider", providerID, "control_plane.model_provider.delete", map[string]any{"deleted": true, "provider_id": providerID}, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
		return 0, err
	}
	return globalRev, nil
}

// ListDynamicOidcProviders returns all dynamic OIDC providers; ciphertext is included only when includeSecrets is true.
func (s *PostgresStore) ListDynamicOidcProviders(ctx context.Context, includeSecrets bool) ([]DynamicOidcProviderRecord, error) {
	rows, err := s.queries.ListDynamicOidcProviders(ctx)
	if err != nil {
		return nil, fmt.Errorf("list dynamic oidc providers: %w", err)
	}
	out := make([]DynamicOidcProviderRecord, 0, len(rows))
	for _, row := range rows {
		r := DynamicOidcProviderRecord{
			ProviderID:             row.ProviderID,
			DisplayName:            row.DisplayName,
			Issuer:                 row.Issuer,
			ClientID:               row.ClientID,
			ClientSecretCiphertext: row.ClientSecretCiphertext,
			SecretConfigured:       strings.TrimSpace(row.ClientSecretCiphertext) != "",
			RedirectURI:            row.RedirectUri,
			AllowedHosts:           row.AllowedHosts,
			Scopes:                 row.Scopes,
			GroupsClaim:            row.GroupsClaim,
			Enabled:                row.Enabled,
			Revision:               row.Revision,
			UpdatedAt:              row.UpdatedAt,
		}
		if !includeSecrets {
			r.ClientSecretCiphertext = ""
		}
		out = append(out, r)
	}
	return out, nil
}

// UpsertDynamicOidcProvider creates or updates an encrypted dynamic OIDC provider.
func (s *PostgresStore) UpsertDynamicOidcProvider(
	ctx context.Context,
	rec DynamicOidcProviderRecord,
	expectedRevision *int64,
	actor ControlPlaneActor,
) (DynamicOidcProviderRecord, int64, error) {
	rec, err := ValidateDynamicOidcProvider(rec)
	if err != nil {
		return DynamicOidcProviderRecord{}, 0, err
	}
	var (
		saved     DynamicOidcProviderRecord
		globalRev int64
	)
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		locked, err := qtx.LockDynamicOidcProvider(ctx, rec.ProviderID)
		exists := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		currentRev := locked.Revision
		existingCipher := locked.ClientSecretCiphertext
		if expectedRevision != nil {
			if !exists && *expectedRevision != 0 {
				return ErrRevisionConflict
			}
			if exists && currentRev != *expectedRevision {
				return ErrRevisionConflict
			}
		}
		cipherToStore := strings.TrimSpace(rec.ClientSecretCiphertext)
		if cipherToStore == "" {
			if !exists || strings.TrimSpace(existingCipher) == "" {
				return fmt.Errorf("%w: client_secret is required when creating a dynamic oidc provider", ErrInvalidControlPlaneInput)
			}
			cipherToStore = existingCipher
		}
		nextRev := int64(1)
		if exists {
			nextRev = currentRev + 1
		}

		savedRow, err := qtx.UpsertDynamicOidcProvider(ctx, db.UpsertDynamicOidcProviderParams{
			ProviderID:             rec.ProviderID,
			DisplayName:            rec.DisplayName,
			Issuer:                 rec.Issuer,
			ClientID:               rec.ClientID,
			ClientSecretCiphertext: cipherToStore,
			RedirectUri:            rec.RedirectURI,
			AllowedHosts:           rec.AllowedHosts,
			Scopes:                 rec.Scopes,
			GroupsClaim:            rec.GroupsClaim,
			Enabled:                rec.Enabled,
			Revision:               nextRev,
		})
		if err != nil {
			return fmt.Errorf("upsert dynamic oidc provider: %w", err)
		}
		saved = DynamicOidcProviderRecord{
			ProviderID:       savedRow.ProviderID,
			DisplayName:      savedRow.DisplayName,
			Issuer:           savedRow.Issuer,
			ClientID:         savedRow.ClientID,
			SecretConfigured: true,
			RedirectURI:      savedRow.RedirectUri,
			AllowedHosts:     savedRow.AllowedHosts,
			Scopes:           savedRow.Scopes,
			GroupsClaim:      savedRow.GroupsClaim,
			Enabled:          savedRow.Enabled,
			Revision:         savedRow.Revision,
			UpdatedAt:        savedRow.UpdatedAt,
		}
		revisionPayload := map[string]any{
			"provider_id":   saved.ProviderID,
			"display_name":  saved.DisplayName,
			"issuer":        saved.Issuer,
			"client_id":     saved.ClientID,
			"client_secret": "[REDACTED]",
			"redirect_uri":  saved.RedirectURI,
			"allowed_hosts": saved.AllowedHosts,
			"scopes":        saved.Scopes,
			"groups_claim":  saved.GroupsClaim,
			"enabled":       saved.Enabled,
			"revision":      saved.Revision,
		}
		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "oidc_provider", saved.ProviderID, "control_plane.oidc_provider.upsert", revisionPayload, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
		return DynamicOidcProviderRecord{}, 0, err
	}
	return saved, globalRev, nil
}

// DeleteDynamicOidcProvider removes a dynamically managed OIDC provider and records an audit revision.
func (s *PostgresStore) DeleteDynamicOidcProvider(ctx context.Context, providerID string, actor ControlPlaneActor) (int64, error) {
	providerID = strings.TrimSpace(providerID)
	if !isValidDynamicProviderID(providerID, true) {
		return 0, fmt.Errorf("%w: invalid provider_id", ErrInvalidControlPlaneInput)
	}
	var globalRev int64
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		affected, err := qtx.DeleteDynamicOidcProvider(ctx, providerID)
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrControlPlaneNotFound
		}
		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "oidc_provider", providerID, "control_plane.oidc_provider.delete", map[string]any{"deleted": true, "provider_id": providerID}, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
		return 0, err
	}
	return globalRev, nil
}
