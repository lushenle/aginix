package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"aginix/search-gateway/internal/store"
)

const maxControlPlaneBodyBytes = int64(256 * 1024)

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON tokens")
	}
	return nil
}

func actorFromHeaders(c *gin.Context, defaultSummary string) store.ControlPlaneActor {
	return store.ControlPlaneActor{
		RequestID:      strings.TrimSpace(c.GetHeader("X-Request-Id")),
		TraceID:        strings.TrimSpace(c.GetHeader("X-Trace-Id")),
		SubjectFP:      strings.TrimSpace(c.GetHeader("X-Actor-Subject-Fp")),
		TenantFP:       strings.TrimSpace(c.GetHeader("X-Actor-Tenant-Fp")),
		PolicyVersion:  strings.TrimSpace(c.GetHeader("X-Actor-Policy-Version")),
		IdempotencyKey: strings.TrimSpace(c.GetHeader("Idempotency-Key")),
		ChangeSummary:  defaultSummary,
	}
}

func writeControlPlaneError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, store.ErrRevisionConflict):
		c.JSON(http.StatusConflict, gin.H{"error": "revision_conflict"})
	case errors.Is(err, store.ErrControlPlaneForbidden):
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
	case errors.Is(err, store.ErrControlPlaneNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
	case errors.Is(err, store.ErrInvalidControlPlaneInput):
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal_error"})
	}
}

func (h *Handler) handleControlPlaneSnapshot(c *gin.Context) {
	var sinceRev int64
	if raw := strings.TrimSpace(c.Query("since_revision")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_since_revision"})
			return
		}
		sinceRev = parsed
	}
	snap, changed, err := h.cpStore.GetControlPlaneSnapshot(c.Request.Context(), sinceRev)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	if !changed {
		c.Status(http.StatusNotModified)
		return
	}
	c.JSON(http.StatusOK, snap)
}

func (h *Handler) handleListTenants(c *gin.Context) {
	items, err := h.cpStore.ListTenants(c.Request.Context())
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

type upsertTenantRequest struct {
	TenantID         string `json:"tenant_id"`
	DisplayName      string `json:"display_name"`
	Status           string `json:"status"`
	ExpectedRevision *int64 `json:"expected_revision"`
	ChangeSummary    string `json:"change_summary"`
}

func (h *Handler) handleUpsertTenant(c *gin.Context) {
	raw, ok := h.readBoundedBodyWithLimit(c, maxControlPlaneBodyBytes)
	if !ok {
		return
	}
	var req upsertTenantRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	if pathTenant := strings.TrimSpace(c.Param("tenant_id")); pathTenant != "" {
		req.TenantID = pathTenant
	}
	actor := actorFromHeaders(c, req.ChangeSummary)
	saved, rev, err := h.cpStore.UpsertTenant(c.Request.Context(), store.TenantRecord{
		TenantID:    req.TenantID,
		DisplayName: req.DisplayName,
		Status:      req.Status,
	}, req.ExpectedRevision, actor)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"tenant": saved, "global_revision": rev})
}

func (h *Handler) handleListOrgMappings(c *gin.Context) {
	items, rev, err := h.cpStore.ListOrgMappings(c.Request.Context())
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "revision": rev})
}

type replaceOrgMappingsRequest struct {
	Items            []store.OrgTenantMapping `json:"items"`
	ExpectedRevision *int64                   `json:"expected_revision"`
	ChangeSummary    string                   `json:"change_summary"`
}

func (h *Handler) handleReplaceOrgMappings(c *gin.Context) {
	raw, ok := h.readBoundedBodyWithLimit(c, maxControlPlaneBodyBytes)
	if !ok {
		return
	}
	var req replaceOrgMappingsRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	actor := actorFromHeaders(c, req.ChangeSummary)
	saved, rev, err := h.cpStore.ReplaceOrgMappings(c.Request.Context(), req.Items, req.ExpectedRevision, actor)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": saved, "global_revision": rev})
}

func (h *Handler) handleGetTenantPolicy(c *gin.Context) {
	tid := strings.TrimSpace(c.Param("tenant_id"))
	if tid == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing_tenant_id"})
		return
	}
	rec, err := h.cpStore.GetTenantPolicy(c.Request.Context(), tid)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"tenant_id": tid, "policy": rec})
}

type upsertTenantPolicyRequest struct {
	store.TenantPolicyRecord
	ExpectedRevision *int64 `json:"expected_revision"`
	ChangeSummary    string `json:"change_summary"`
}

func (h *Handler) handleUpsertTenantPolicy(c *gin.Context) {
	tid := strings.TrimSpace(c.Param("tenant_id"))
	if tid == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing_tenant_id"})
		return
	}
	raw, ok := h.readBoundedBodyWithLimit(c, maxControlPlaneBodyBytes)
	if !ok {
		return
	}
	var req upsertTenantPolicyRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	req.TenantPolicyRecord.TenantID = tid
	if !h.validateTenantPolicyAllowedChatModels(c, req.TenantPolicyRecord) {
		return
	}
	actor := actorFromHeaders(c, req.ChangeSummary)
	saved, rev, err := h.cpStore.UpsertTenantPolicy(c.Request.Context(), req.TenantPolicyRecord, req.ExpectedRevision, actor)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": saved, "global_revision": rev})
}

func (h *Handler) validateTenantPolicyAllowedChatModels(c *gin.Context, rec store.TenantPolicyRecord) bool {
	if !h.cfg.ControlPlane.HasAllowedChatModels() {
		return true
	}
	pid := ""
	if rec.ChatProviderID != nil {
		pid = strings.TrimSpace(*rec.ChatProviderID)
	}
	model := ""
	if rec.ChatModel != nil {
		model = strings.TrimSpace(*rec.ChatModel)
	}
	if (pid != "" || model != "") && !h.cfg.ControlPlane.IsChatModelAllowed(pid, model) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":   "invalid_chat_model",
			"message": "chat_provider_id or chat_model is not in control_plane.allowed_chat_models",
		})
		return false
	}
	for _, fb := range rec.ChatFallbackModels {
		fbProvider := strings.TrimSpace(fb.ProviderID)
		fbModel := strings.TrimSpace(fb.Model)
		if fbProvider == "" || fbModel == "" || !h.cfg.ControlPlane.IsChatModelAllowed(fbProvider, fbModel) {
			c.JSON(http.StatusBadRequest, gin.H{
				"error":   "invalid_fallback_model",
				"message": "chat_fallback_models entry is not in control_plane.allowed_chat_models",
			})
			return false
		}
	}
	return true
}

func (h *Handler) handleListPromptProfiles(c *gin.Context) {
	items, err := h.cpStore.ListPromptProfiles(c.Request.Context())
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

type upsertPromptProfileRequest struct {
	store.PromptProfileRecord
	ExpectedRevision *int64 `json:"expected_revision"`
	ChangeSummary    string `json:"change_summary"`
}

func (h *Handler) handleUpsertPromptProfile(c *gin.Context) {
	pid := strings.TrimSpace(c.Param("profile_id"))
	if pid == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing_profile_id"})
		return
	}
	raw, ok := h.readBoundedBodyWithLimit(c, maxControlPlaneBodyBytes)
	if !ok {
		return
	}
	var req upsertPromptProfileRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	req.PromptProfileRecord.ProfileID = pid
	actor := actorFromHeaders(c, req.ChangeSummary)
	saved, rev, err := h.cpStore.UpsertPromptProfile(c.Request.Context(), req.PromptProfileRecord, req.ExpectedRevision, actor)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"profile": saved, "global_revision": rev})
}

func (h *Handler) handleDeletePromptProfile(c *gin.Context) {
	pid := strings.TrimSpace(c.Param("profile_id"))
	actor := actorFromHeaders(c, "delete prompt profile "+pid)
	rev, err := h.cpStore.DeletePromptProfile(c.Request.Context(), pid, actor)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true, "global_revision": rev})
}

func (h *Handler) handleListModelPricing(c *gin.Context) {
	items, err := h.cpStore.ListModelPricing(c.Request.Context())
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

type upsertModelPricingRequest struct {
	ProviderID                 string `json:"provider_id"`
	Model                      string `json:"model"`
	InputCostPerMillionMicros  int64  `json:"input_cost_per_million_micros"`
	OutputCostPerMillionMicros int64  `json:"output_cost_per_million_micros"`
	ChangeSummary              string `json:"change_summary"`
}

func (h *Handler) handleUpsertModelPricing(c *gin.Context) {
	raw, ok := h.readBoundedBodyWithLimit(c, maxControlPlaneBodyBytes)
	if !ok {
		return
	}
	var req upsertModelPricingRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	actor := actorFromHeaders(c, req.ChangeSummary)
	saved, rev, err := h.cpStore.UpsertModelPricing(c.Request.Context(), store.ModelPricingRecord{
		ProviderID:                 req.ProviderID,
		Model:                      req.Model,
		InputCostPerMillionMicros:  req.InputCostPerMillionMicros,
		OutputCostPerMillionMicros: req.OutputCostPerMillionMicros,
	}, actor)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"pricing": saved, "global_revision": rev})
}

func (h *Handler) handleListRevisions(c *gin.Context) {
	kind := strings.TrimSpace(c.Query("kind"))
	targetID := strings.TrimSpace(c.Query("target_id"))
	limit := 30
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 100 {
			limit = n
		}
	}
	items, err := h.cpStore.ListRevisions(c.Request.Context(), kind, targetID, limit)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *Handler) handleGetRevision(c *gin.Context) {
	rev, err := strconv.ParseInt(strings.TrimSpace(c.Param("revision")), 10, 64)
	if err != nil || rev <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_revision"})
		return
	}
	item, err := h.cpStore.GetRevision(c.Request.Context(), rev)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	if item == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"revision": item})
}

type rollbackRequest struct {
	Confirm       bool   `json:"confirm"`
	ChangeSummary string `json:"change_summary"`
}

func (h *Handler) handleRollbackRevision(c *gin.Context) {
	rev, err := strconv.ParseInt(strings.TrimSpace(c.Param("revision")), 10, 64)
	if err != nil || rev <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_revision"})
		return
	}
	raw, ok := h.readBoundedBodyWithLimit(c, 4096)
	if !ok {
		return
	}
	var req rollbackRequest
	if err := decodeStrictJSON(raw, &req); err != nil || !req.Confirm {
		c.JSON(http.StatusBadRequest, gin.H{"error": "confirmation_required"})
		return
	}
	if h.cfg.ControlPlane.HasAllowedChatModels() {
		target, err := h.cpStore.GetRevision(c.Request.Context(), rev)
		if err != nil {
			writeControlPlaneError(c, err)
			return
		}
		if target == nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
			return
		}
		if target.Kind == "tenant_policy" {
			var policyRec store.TenantPolicyRecord
			if err := json.Unmarshal(target.PayloadJSON, &policyRec); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_revision_payload"})
				return
			}
			if !h.validateTenantPolicyAllowedChatModels(c, policyRec) {
				return
			}
		}
	}
	actor := actorFromHeaders(c, req.ChangeSummary)
	created, err := h.cpStore.RollbackRevision(c.Request.Context(), rev, actor)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"revision": created})
}

func (h *Handler) handleEmbeddingStatus(c *gin.Context) {
	c.JSON(http.StatusOK, h.embeddingJobs.Status())
}

func (h *Handler) handleEmbeddingProbe(c *gin.Context) {
	c.JSON(http.StatusOK, h.embeddingJobs.Probe(c.Request.Context()))
}

type createEmbeddingJobRequest struct {
	TenantID  string `json:"tenant_id"`
	DataScope string `json:"data_scope"`
	Mode      string `json:"mode"`
}

func (h *Handler) handleCreateEmbeddingJob(c *gin.Context) {
	raw, ok := h.readBoundedBodyWithLimit(c, 8192)
	if !ok {
		return
	}
	var req createEmbeddingJobRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	actorFP := strings.TrimSpace(c.GetHeader("X-Actor-Subject-Fp"))
	if actorFP == "" {
		actorFP = "unknown"
	}
	job, err := h.embeddingJobs.StartJob(c.Request.Context(), req.TenantID, req.DataScope, req.Mode, actorFP)
	if err != nil {
		if err.Error() == "embedding_not_configured" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "embedding_not_configured"})
			return
		}
		if err.Error() == "queue_full" {
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "queue_full"})
			return
		}
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"job": job})
}

func (h *Handler) handleListEmbeddingJobs(c *gin.Context) {
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	limit := 30
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 100 {
			limit = n
		}
	}
	items, err := h.cpStore.ListEmbeddingJobs(c.Request.Context(), tenantID, limit)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *Handler) handleCancelEmbeddingJob(c *gin.Context) {
	jobID := strings.TrimSpace(c.Param("job_id"))
	requiredTenantID := strings.TrimSpace(c.Query("tenant_id"))
	if err := h.embeddingJobs.CancelJob(c.Request.Context(), jobID, requiredTenantID); err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"cancelled": true})
}

func (h *Handler) handleListAPIKeys(c *gin.Context) {
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	items, err := h.cpStore.ListAPIKeys(c.Request.Context(), tenantID)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

type createAPIKeyRequest struct {
	TenantID      string   `json:"tenant_id"`
	Name          string   `json:"name"`
	Permissions   []string `json:"permissions"`
	DataScopes    []string `json:"data_scopes"`
	ExpiresAt     *string  `json:"expires_at"`
	ChangeSummary string   `json:"change_summary"`
}

func parseOptionalRFC3339(raw *string) (*time.Time, error) {
	if raw == nil {
		return nil, nil
	}
	trimmed := strings.TrimSpace(*raw)
	if trimmed == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		return nil, errors.New("expires_at must be a valid RFC3339 timestamp")
	}
	utc := parsed.UTC()
	return &utc, nil
}

func (h *Handler) handleCreateAPIKey(c *gin.Context) {
	if !h.cfg.ControlPlane.APIKeyHMACEnabled() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "api_key_hmac_not_configured"})
		return
	}
	raw, ok := h.readBoundedBodyWithLimit(c, maxControlPlaneBodyBytes)
	if !ok {
		return
	}
	var req createAPIKeyRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	expiresAt, err := parseOptionalRFC3339(req.ExpiresAt)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_expires_at", "message": err.Error()})
		return
	}
	tid, name, perms, scopes, err := store.ValidateTenantAPIKeyInput(
		req.TenantID, req.Name, req.Permissions, req.DataScopes, expiresAt,
	)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	plaintext, prefix, keyHash, err := store.GenerateTenantAPIKey(h.cfg.ControlPlane.APIKeyHMACKey)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	actor := actorFromHeaders(c, req.ChangeSummary)
	saved, globalRev, err := h.cpStore.CreateAPIKey(c.Request.Context(), store.TenantAPIKeyRecord{
		TenantID:    tid,
		Name:        name,
		KeyPrefix:   prefix,
		KeyHash:     keyHash,
		Permissions: perms,
		DataScopes:  scopes,
		Status:      "active",
		ExpiresAt:   expiresAt,
		CreatedByFP: actor.SubjectFP,
	}, actor)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusCreated, gin.H{
		"api_key":         saved,
		"plaintext_key":   plaintext,
		"global_revision": globalRev,
	})
}

type rotateAPIKeyRequest struct {
	TenantID         string   `json:"tenant_id"`
	Name             string   `json:"name"`
	Permissions      []string `json:"permissions"`
	DataScopes       []string `json:"data_scopes"`
	ExpiresAt        *string  `json:"expires_at"`
	ExpectedRevision *int64   `json:"expected_revision"`
	ChangeSummary    string   `json:"change_summary"`
}

func (h *Handler) handleRotateAPIKey(c *gin.Context) {
	if !h.cfg.ControlPlane.APIKeyHMACEnabled() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "api_key_hmac_not_configured"})
		return
	}
	keyID := strings.TrimSpace(c.Param("key_id"))
	if keyID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing_key_id"})
		return
	}
	raw, ok := h.readBoundedBodyWithLimit(c, maxControlPlaneBodyBytes)
	if !ok {
		return
	}
	var req rotateAPIKeyRequest
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := decodeStrictJSON(raw, &req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
	}
	queryTenant := strings.TrimSpace(c.Query("tenant_id"))
	bodyTenant := strings.TrimSpace(req.TenantID)
	if queryTenant != "" && bodyTenant != "" && queryTenant != bodyTenant {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_mismatch"})
		return
	}
	requiredTenant := bodyTenant
	if requiredTenant == "" {
		requiredTenant = queryTenant
	}
	expiresAt, err := parseOptionalRFC3339(req.ExpiresAt)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_expires_at", "message": err.Error()})
		return
	}
	plaintext, prefix, keyHash, err := store.GenerateTenantAPIKey(h.cfg.ControlPlane.APIKeyHMACKey)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	actor := actorFromHeaders(c, req.ChangeSummary)
	revokedOld, createdNew, globalRev, err := h.cpStore.RotateAPIKey(
		c.Request.Context(),
		keyID,
		requiredTenant,
		store.TenantAPIKeyRecord{
			Name:        req.Name,
			KeyPrefix:   prefix,
			KeyHash:     keyHash,
			Permissions: req.Permissions,
			DataScopes:  req.DataScopes,
			ExpiresAt:   expiresAt,
			CreatedByFP: actor.SubjectFP,
		},
		req.ExpectedRevision,
		actor,
	)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"revoked_key":     revokedOld,
		"api_key":         createdNew,
		"plaintext_key":   plaintext,
		"global_revision": globalRev,
	})
}

type revokeAPIKeyRequest struct {
	TenantID         string `json:"tenant_id"`
	ExpectedRevision *int64 `json:"expected_revision"`
	ChangeSummary    string `json:"change_summary"`
}

func (h *Handler) handleRevokeAPIKey(c *gin.Context) {
	keyID := strings.TrimSpace(c.Param("key_id"))
	if keyID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing_key_id"})
		return
	}
	raw, ok := h.readBoundedBodyWithLimit(c, maxControlPlaneBodyBytes)
	if !ok {
		return
	}
	var req revokeAPIKeyRequest
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := decodeStrictJSON(raw, &req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
	}
	queryTenant := strings.TrimSpace(c.Query("tenant_id"))
	bodyTenant := strings.TrimSpace(req.TenantID)
	if queryTenant != "" && bodyTenant != "" && queryTenant != bodyTenant {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_mismatch"})
		return
	}
	requiredTenant := bodyTenant
	if requiredTenant == "" {
		requiredTenant = queryTenant
	}
	actor := actorFromHeaders(c, req.ChangeSummary)
	revoked, globalRev, err := h.cpStore.RevokeAPIKey(
		c.Request.Context(),
		keyID,
		requiredTenant,
		req.ExpectedRevision,
		actor,
	)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"api_key":         revoked,
		"global_revision": globalRev,
	})
}

func (h *Handler) handleGetObservabilitySettings(c *gin.Context) {
	settings, err := h.cpStore.GetObservabilitySettings(c.Request.Context())
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"observability": settings})
}

type upsertObservabilityRequest struct {
	TraceSampleRatio     float64 `json:"trace_sample_ratio"`
	SlowQueryThresholdMs int     `json:"slow_query_threshold_ms"`
	ExpectedRevision     *int64  `json:"expected_revision"`
	ChangeSummary        string  `json:"change_summary"`
}

func (h *Handler) handleUpsertObservabilitySettings(c *gin.Context) {
	raw, ok := h.readBoundedBodyWithLimit(c, maxControlPlaneBodyBytes)
	if !ok {
		return
	}
	var req upsertObservabilityRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	actor := actorFromHeaders(c, req.ChangeSummary)
	saved, rev, err := h.cpStore.UpsertObservabilitySettings(
		c.Request.Context(),
		store.RuntimeObservabilitySettings{
			TraceSampleRatio:     req.TraceSampleRatio,
			SlowQueryThresholdMs: req.SlowQueryThresholdMs,
		},
		req.ExpectedRevision,
		actor,
	)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"observability": saved, "global_revision": rev})
}

func (h *Handler) handleListDynamicModelProviders(c *gin.Context) {
	items, err := h.cpStore.ListDynamicModelProviders(c.Request.Context(), false)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"encryption_configured": h.cfg.ControlPlane.ProviderSecretsEnabled(),
		"items":                 items,
	})
}

type upsertDynamicModelProviderRequest struct {
	DisplayName      string   `json:"display_name"`
	Endpoint         string   `json:"endpoint"`
	AllowedHosts     []string `json:"allowed_hosts"`
	DefaultModel     string   `json:"default_model"`
	AllowedModels    []string `json:"allowed_models"`
	TimeoutSecs      int      `json:"timeout_secs"`
	APIKey           string   `json:"api_key"`
	Enabled          *bool    `json:"enabled"`
	ExpectedRevision *int64   `json:"expected_revision"`
	ChangeSummary    string   `json:"change_summary"`
}

func (h *Handler) handleUpsertDynamicModelProvider(c *gin.Context) {
	if !h.cfg.ControlPlane.ProviderSecretsEnabled() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "provider_secrets_key_not_configured"})
		return
	}
	pid := strings.TrimSpace(c.Param("provider_id"))
	raw, ok := h.readBoundedBodyWithLimit(c, maxControlPlaneBodyBytes)
	if !ok {
		return
	}
	var req upsertDynamicModelProviderRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	var cipherText string
	if strings.TrimSpace(req.APIKey) != "" {
		sealed, err := store.SealProviderSecret(h.cfg.ControlPlane.ProviderSecretsAESKey, "model_provider", pid, strings.TrimSpace(req.APIKey))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_secret"})
			return
		}
		cipherText = sealed
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	actor := actorFromHeaders(c, req.ChangeSummary)
	saved, globalRev, err := h.cpStore.UpsertDynamicModelProvider(
		c.Request.Context(),
		store.DynamicModelProviderRecord{
			ProviderID:       pid,
			DisplayName:      req.DisplayName,
			Endpoint:         req.Endpoint,
			AllowedHosts:     req.AllowedHosts,
			DefaultModel:     req.DefaultModel,
			AllowedModels:    req.AllowedModels,
			TimeoutSecs:      req.TimeoutSecs,
			APIKeyCiphertext: cipherText,
			Enabled:          enabled,
		},
		req.ExpectedRevision,
		actor,
	)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"provider": saved.RedactedCopy(), "global_revision": globalRev})
}

func (h *Handler) handleDeleteDynamicModelProvider(c *gin.Context) {
	if !h.cfg.ControlPlane.ProviderSecretsEnabled() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "provider_secrets_key_not_configured"})
		return
	}
	pid := strings.TrimSpace(c.Param("provider_id"))
	actor := actorFromHeaders(c, "delete dynamic model provider "+pid)
	globalRev, err := h.cpStore.DeleteDynamicModelProvider(c.Request.Context(), pid, actor)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true, "provider_id": pid, "global_revision": globalRev})
}

func (h *Handler) handleListDynamicOidcProviders(c *gin.Context) {
	items, err := h.cpStore.ListDynamicOidcProviders(c.Request.Context(), false)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"encryption_configured": h.cfg.ControlPlane.ProviderSecretsEnabled(),
		"items":                 items,
	})
}

type upsertDynamicOidcProviderRequest struct {
	DisplayName      string   `json:"display_name"`
	Issuer           string   `json:"issuer"`
	ClientID         string   `json:"client_id"`
	ClientSecret     string   `json:"client_secret"`
	RedirectURI      string   `json:"redirect_uri"`
	AllowedHosts     []string `json:"allowed_hosts"`
	Scopes           []string `json:"scopes"`
	GroupsClaim      string   `json:"groups_claim"`
	Enabled          *bool    `json:"enabled"`
	ExpectedRevision *int64   `json:"expected_revision"`
	ChangeSummary    string   `json:"change_summary"`
}

func (h *Handler) handleUpsertDynamicOidcProvider(c *gin.Context) {
	if !h.cfg.ControlPlane.ProviderSecretsEnabled() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "provider_secrets_key_not_configured"})
		return
	}
	pid := strings.TrimSpace(c.Param("provider_id"))
	raw, ok := h.readBoundedBodyWithLimit(c, maxControlPlaneBodyBytes)
	if !ok {
		return
	}
	var req upsertDynamicOidcProviderRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	var cipherText string
	if strings.TrimSpace(req.ClientSecret) != "" {
		sealed, err := store.SealProviderSecret(h.cfg.ControlPlane.ProviderSecretsAESKey, "oidc_provider", pid, strings.TrimSpace(req.ClientSecret))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_secret"})
			return
		}
		cipherText = sealed
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	actor := actorFromHeaders(c, req.ChangeSummary)
	saved, globalRev, err := h.cpStore.UpsertDynamicOidcProvider(
		c.Request.Context(),
		store.DynamicOidcProviderRecord{
			ProviderID:             pid,
			DisplayName:            req.DisplayName,
			Issuer:                 req.Issuer,
			ClientID:               req.ClientID,
			ClientSecretCiphertext: cipherText,
			RedirectURI:            req.RedirectURI,
			AllowedHosts:           req.AllowedHosts,
			Scopes:                 req.Scopes,
			GroupsClaim:            req.GroupsClaim,
			Enabled:                enabled,
		},
		req.ExpectedRevision,
		actor,
	)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"provider": saved.RedactedCopy(), "global_revision": globalRev})
}

func (h *Handler) handleDeleteDynamicOidcProvider(c *gin.Context) {
	if !h.cfg.ControlPlane.ProviderSecretsEnabled() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "provider_secrets_key_not_configured"})
		return
	}
	pid := strings.TrimSpace(c.Param("provider_id"))
	actor := actorFromHeaders(c, "delete dynamic oidc provider "+pid)
	globalRev, err := h.cpStore.DeleteDynamicOidcProvider(c.Request.Context(), pid, actor)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true, "provider_id": pid, "global_revision": globalRev})
}
