package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"aginix/web-console/internal/proxy"
)

const maxChatFallbackModels = 4

type chatFallbackModelPayload struct {
	ProviderID string `json:"provider_id"`
	Model      string `json:"model"`
}

type tenantPolicyModelPayload struct {
	ChatProviderID     *string                    `json:"chat_provider_id"`
	ChatModel          *string                    `json:"chat_model"`
	ChatFallbackModels []chatFallbackModelPayload `json:"chat_fallback_models"`
}

type adminModelProviderCatalogEntry struct {
	ProviderID    string   `json:"provider_id"`
	DefaultModel  string   `json:"default_model"`
	AllowedModels []string `json:"allowed_models"`
}

type adminModelsCatalogResponse struct {
	Providers []adminModelProviderCatalogEntry `json:"providers"`
}

func (h *Handler) requireIdentityAndAnyPermission(
	c *gin.Context,
	accepted []string,
) (string, proxy.IdentityProjection, bool) {
	token, proj, ok := h.requireIdentityAndPermission(c, "")
	if !ok {
		return "", proxy.IdentityProjection{}, false
	}
	for _, perm := range accepted {
		if hasPermission(proj.Permissions, perm) {
			return token, proj, true
		}
	}
	c.JSON(http.StatusForbidden, gin.H{
		"error":               "forbidden",
		"required_permission": strings.Join(accepted, "|"),
	})
	return "", proxy.IdentityProjection{}, false
}

func (h *Handler) controlPlaneClient(c *gin.Context) (proxy.ControlPlaneGatewayClient, bool) {
	if h.gateway == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "control_plane_not_configured"})
		return nil, false
	}
	cp, ok := h.gateway.(proxy.ControlPlaneGatewayClient)
	if !ok || !cp.ControlPlaneEnabled() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "control_plane_not_configured"})
		return nil, false
	}
	return cp, true
}

func actorHeaders(proj proxy.IdentityProjection, idempotencyKey string) map[string]string {
	return map[string]string{
		"X-Actor-Subject-Fp":     proj.SubjectFingerprint,
		"X-Actor-Tenant-Fp":      proj.TenantFingerprint,
		"X-Actor-Policy-Version": proj.PolicyVersion,
		"Idempotency-Key":        strings.TrimSpace(idempotencyKey),
	}
}

func (h *Handler) triggerSyncBestEffort(ctx context.Context, bearerToken, reqID, traceID string) {
	if client, ok := h.aginix.(proxy.ModelAdminAginixClient); ok {
		_, _ = client.TriggerControlPlaneSync(ctx, bearerToken, reqID, traceID)
	}
}

func (h *Handler) handleAdminListTenants(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:read", "ops:read"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/control-plane/tenants", "", nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminUpsertTenant(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"tenant:write", "policy:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	raw, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	var parsed struct {
		TenantID string `json:"tenant_id"`
		Status   string `json:"status"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	targetTenant := strings.TrimSpace(c.Param("tenant_id"))
	if targetTenant == "" {
		targetTenant = strings.TrimSpace(parsed.TenantID)
	}
	// Anti-lockout guard: administrator cannot suspend their own currently active tenant.
	if parsed.Status == "suspended" && targetTenant == proj.TenantID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "self_lockout_forbidden"})
		return
	}
	method := http.MethodPost
	path := "/internal/v1/control-plane/tenants"
	if paramTenant := strings.TrimSpace(c.Param("tenant_id")); paramTenant != "" {
		method = http.MethodPatch
		path = "/internal/v1/control-plane/tenants/" + url.PathEscape(paramTenant)
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), method, path, "", raw, actorHeaders(proj, c.GetHeader("Idempotency-Key")), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminListOrgMappings(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:read", "ops:read"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/control-plane/org-mappings", "", nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminReplaceOrgMappings(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"tenant:write", "policy:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	raw, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	// Anti-lockout guard: at least one enabled mapping for the caller's active tenant must retain admin write permission.
	var parsed struct {
		Items []struct {
			TenantID    string   `json:"tenant_id"`
			Permissions []string `json:"permissions"`
			Enabled     bool     `json:"enabled"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	retainsAdmin := false
	for _, item := range parsed.Items {
		if item.Enabled && item.TenantID == proj.TenantID &&
			(hasPermission(item.Permissions, "tenant:write") || hasPermission(item.Permissions, "policy:write")) {
			retainsAdmin = true
			break
		}
	}
	if len(parsed.Items) > 0 && !retainsAdmin {
		c.JSON(http.StatusBadRequest, gin.H{"error": "self_lockout_forbidden"})
		return
	}

	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodPut, "/internal/v1/control-plane/org-mappings", "", raw, actorHeaders(proj, c.GetHeader("Idempotency-Key")), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminGetTenantPolicy(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:read", "ops:read"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	tid := strings.TrimSpace(c.Param("tenant_id"))
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/control-plane/policies/"+url.PathEscape(tid), "", nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminUpsertTenantPolicy(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	raw, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	tid := strings.TrimSpace(c.Param("tenant_id"))
	reqID, traceID := correlationIDs(c)
	if !h.validateTenantPolicyModels(c, token, reqID, traceID, raw) {
		return
	}
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodPut, "/internal/v1/control-plane/policies/"+url.PathEscape(tid), "", raw, actorHeaders(proj, c.GetHeader("Idempotency-Key")), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	writeRawJSON(c, resp)
}

func (h *Handler) validateTenantPolicyModels(
	c *gin.Context,
	token string,
	reqID string,
	traceID string,
	raw []byte,
) bool {
	var payload tenantPolicyModelPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return false
	}

	primaryProvider := ""
	if payload.ChatProviderID != nil {
		primaryProvider = strings.TrimSpace(*payload.ChatProviderID)
	}
	primaryModel := ""
	if payload.ChatModel != nil {
		primaryModel = strings.TrimSpace(*payload.ChatModel)
	}

	if len(payload.ChatFallbackModels) > maxChatFallbackModels {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":   "invalid_fallback_model",
			"message": "chat_fallback_models supports at most 4 items",
		})
		return false
	}
	seenFallbacks := make(map[string]struct{}, len(payload.ChatFallbackModels))
	normalizedFallbacks := make([]chatFallbackModelPayload, 0, len(payload.ChatFallbackModels))
	for _, item := range payload.ChatFallbackModels {
		pid := strings.TrimSpace(item.ProviderID)
		model := strings.TrimSpace(item.Model)
		if pid == "" || len(pid) > 128 || model == "" || len(model) > 128 {
			c.JSON(http.StatusBadRequest, gin.H{
				"error":   "invalid_fallback_model",
				"message": "chat_fallback_models entries require non-empty provider_id and model (1..=128 chars)",
			})
			return false
		}
		pairKey := pid + "\x00" + model
		if _, dup := seenFallbacks[pairKey]; dup {
			c.JSON(http.StatusBadRequest, gin.H{
				"error":   "invalid_fallback_model",
				"message": "chat_fallback_models must not contain duplicate (provider_id, model) entries",
			})
			return false
		}
		seenFallbacks[pairKey] = struct{}{}
		normalizedFallbacks = append(normalizedFallbacks, chatFallbackModelPayload{
			ProviderID: pid,
			Model:      model,
		})
	}

	if primaryProvider == "" && len(normalizedFallbacks) == 0 {
		return true
	}

	ma, ok := h.aginix.(proxy.ModelAdminAginixClient)
	if !ok {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "model_catalog_unavailable"})
		return false
	}
	modelsResp, err := ma.AdminModels(c.Request.Context(), token, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return false
	}
	if modelsResp.Status == http.StatusForbidden {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return false
	}
	if modelsResp.Status != http.StatusOK {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "model_catalog_unavailable"})
		return false
	}
	var catalog adminModelsCatalogResponse
	if err := json.Unmarshal(modelsResp.Body, &catalog); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "invalid_upstream_response"})
		return false
	}

	allowedProviders := make(map[string]map[string]struct{}, len(catalog.Providers))
	for _, p := range catalog.Providers {
		pid := strings.TrimSpace(p.ProviderID)
		if pid == "" {
			continue
		}
		models := make(map[string]struct{}, len(p.AllowedModels))
		for _, m := range p.AllowedModels {
			if trimmed := strings.TrimSpace(m); trimmed != "" {
				models[trimmed] = struct{}{}
			}
		}
		allowedProviders[pid] = models
	}

	if primaryProvider != "" {
		allowedModels, exists := allowedProviders[primaryProvider]
		if !exists {
			c.JSON(http.StatusBadRequest, gin.H{
				"error":   "invalid_chat_model",
				"message": "chat_provider_id is not registered",
			})
			return false
		}
		if primaryModel != "" && len(allowedModels) > 0 {
			if _, allowed := allowedModels[primaryModel]; !allowed {
				c.JSON(http.StatusBadRequest, gin.H{
					"error":   "invalid_chat_model",
					"message": "chat_model is not in provider allowlist",
				})
				return false
			}
		}
	}

	for _, fb := range normalizedFallbacks {
		allowedModels, exists := allowedProviders[fb.ProviderID]
		if !exists {
			c.JSON(http.StatusBadRequest, gin.H{
				"error":   "invalid_fallback_model",
				"message": "chat_fallback_models references unregistered provider_id",
			})
			return false
		}
		if len(allowedModels) > 0 {
			if _, allowed := allowedModels[fb.Model]; !allowed {
				c.JSON(http.StatusBadRequest, gin.H{
					"error":   "invalid_fallback_model",
					"message": "chat_fallback_models model is not in provider allowlist",
				})
				return false
			}
		}
	}

	return true
}

func (h *Handler) handleAdminListRevisions(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:read", "ops:read"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/control-plane/revisions", c.Request.URL.RawQuery, nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminGetRevision(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:read", "ops:read"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	rev := strings.TrimSpace(c.Param("revision"))
	if rev == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_revision"})
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/control-plane/revisions/"+url.PathEscape(rev), "", nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminControlPlaneSync(c *gin.Context) {
	token, _, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:write"})
	if !ok {
		return
	}
	client, ok := h.aginix.(proxy.ModelAdminAginixClient)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "control_plane_sync_unavailable"})
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := client.TriggerControlPlaneSync(c.Request.Context(), token, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminRollbackRevision(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	raw, ok := h.readBoundedBody(c, 4096)
	if !ok {
		return
	}
	rev := strings.TrimSpace(c.Param("revision"))
	reqID, traceID := correlationIDs(c)

	// Anti-lockout guard: inspect target revision before rolling back so an administrator
	// cannot suspend their active tenant or revoke all admin write permissions for it.
	inspectResp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/control-plane/revisions/"+url.PathEscape(rev), "", nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if inspectResp.Status < 200 || inspectResp.Status >= 300 {
		writeRawJSON(c, inspectResp)
		return
	}
	var revEnvelope struct {
		Revision struct {
			Kind        string          `json:"kind"`
			TargetID    string          `json:"target_id"`
			PayloadJSON json.RawMessage `json:"payload_json"`
		} `json:"revision"`
	}
	if err := json.Unmarshal(inspectResp.Body, &revEnvelope); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "invalid_upstream_response"})
		return
	}
	switch revEnvelope.Revision.Kind {
	case "tenant":
		var tenantPayload struct {
			TenantID string `json:"tenant_id"`
			Status   string `json:"status"`
		}
		if json.Unmarshal(revEnvelope.Revision.PayloadJSON, &tenantPayload) == nil {
			tid := strings.TrimSpace(tenantPayload.TenantID)
			if tid == "" {
				tid = strings.TrimSpace(revEnvelope.Revision.TargetID)
			}
			if tenantPayload.Status == "suspended" && tid == proj.TenantID {
				c.JSON(http.StatusBadRequest, gin.H{"error": "self_lockout_forbidden"})
				return
			}
		}
	case "org_mapping":
		var mappingsPayload []struct {
			TenantID    string   `json:"tenant_id"`
			Permissions []string `json:"permissions"`
			Enabled     bool     `json:"enabled"`
		}
		if json.Unmarshal(revEnvelope.Revision.PayloadJSON, &mappingsPayload) == nil && len(mappingsPayload) > 0 {
			retainsAdmin := false
			for _, item := range mappingsPayload {
				if item.Enabled && item.TenantID == proj.TenantID &&
					(hasPermission(item.Permissions, "tenant:write") || hasPermission(item.Permissions, "policy:write")) {
					retainsAdmin = true
					break
				}
			}
			if !retainsAdmin {
				c.JSON(http.StatusBadRequest, gin.H{"error": "self_lockout_forbidden"})
				return
			}
		}
	}

	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodPost, "/internal/v1/control-plane/revisions/"+url.PathEscape(rev)+"/rollback", "", raw, actorHeaders(proj, c.GetHeader("Idempotency-Key")), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminModels(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"model:read", "policy:read", "ops:read", "search:read"})
	if !ok {
		return
	}
	hasAdminCatalogRead := hasPermission(proj.Permissions, "model:read") ||
		hasPermission(proj.Permissions, "policy:read") ||
		hasPermission(proj.Permissions, "ops:read")
	reqID, traceID := correlationIDs(c)
	result := gin.H{
		"chat_providers":      []any{},
		"active_tenant_model": nil,
		"synthesis_enabled":   false,
		"embedding": gin.H{
			"configured": false,
			"enabled":    false,
		},
		"control_plane_enabled": false,
	}
	if ma, ok := h.aginix.(proxy.ModelAdminAginixClient); ok {
		if resp, err := ma.AdminModels(c.Request.Context(), token, reqID, traceID); err == nil && resp.Status == http.StatusOK {
			var decoded map[string]any
			if json.Unmarshal(resp.Body, &decoded) == nil {
				if hasAdminCatalogRead {
					if providers, exists := decoded["providers"]; exists {
						result["chat_providers"] = providers
					}
					if reranker, exists := decoded["reranker"]; exists && reranker != nil {
						result["reranker"] = reranker
					}
				}
				if active, exists := decoded["active_tenant_model"]; exists {
					result["active_tenant_model"] = active
				}
				if synthEnabled, exists := decoded["synthesis_enabled"]; exists {
					result["synthesis_enabled"] = synthEnabled
				} else if active, exists := decoded["active_tenant_model"]; exists && active != nil {
					result["synthesis_enabled"] = true
				}
			}
		}
	}
	if hasAdminCatalogRead && h.gateway != nil {
		if cp, ok := h.gateway.(proxy.ControlPlaneGatewayClient); ok && cp.ControlPlaneEnabled() {
			result["control_plane_enabled"] = true
			if resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/embedding/status", "", nil, actorHeaders(proj, ""), reqID, traceID); err == nil && resp.Status == http.StatusOK {
				var embStatus any
				if json.Unmarshal(resp.Body, &embStatus) == nil {
					result["embedding"] = embStatus
				}
			}
		}
	}
	c.JSON(http.StatusOK, result)
}

func (h *Handler) handleAdminRerankerProbe(c *gin.Context) {
	token, _, ok := h.requireIdentityAndAnyPermission(c, []string{"model:read", "ops:read"})
	if !ok {
		return
	}
	client, ok := h.aginix.(proxy.GovernanceAginixClient)
	if !ok {
		c.JSON(http.StatusOK, gin.H{"configured": false, "reachable": false, "status_code": "not_configured"})
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := client.ProbeReranker(c.Request.Context(), token, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminGetObservability(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"ops:read", "policy:read"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/control-plane/observability", "", nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminUpsertObservability(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	raw, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodPut, "/internal/v1/control-plane/observability", "", raw, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleOpsListRevokeDeadLetters(c *gin.Context) {
	token, _, ok := h.requireIdentityAndAnyPermission(c, []string{"ops:read"})
	if !ok {
		return
	}
	client, ok := h.aginix.(proxy.GovernanceAginixClient)
	if !ok {
		c.JSON(http.StatusOK, gin.H{"configured": false, "items": []any{}})
		return
	}
	limit := 50
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 100 {
			limit = n
		}
	}
	reqID, traceID := correlationIDs(c)
	resp, err := client.ListRevokeDeadLetters(c.Request.Context(), token, limit, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleOpsReplayRevokeDeadLetter(c *gin.Context) {
	token, _, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:write"})
	if !ok {
		return
	}
	recordID := strings.TrimSpace(c.Param("record_id"))
	if recordID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_record_id"})
		return
	}
	client, ok := h.aginix.(proxy.GovernanceAginixClient)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "revoke_outbox_not_configured"})
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := client.ReplayRevokeDeadLetter(c.Request.Context(), token, recordID, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleOpsPurgeRevokeDeadLetter(c *gin.Context) {
	token, _, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:write"})
	if !ok {
		return
	}
	recordID := strings.TrimSpace(c.Param("record_id"))
	if recordID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_record_id"})
		return
	}
	client, ok := h.aginix.(proxy.GovernanceAginixClient)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "revoke_outbox_not_configured"})
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := client.PurgeRevokeDeadLetter(c.Request.Context(), token, recordID, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminListModelPricing(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"model:read", "policy:read", "ops:read"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.ListModelPricing(c.Request.Context(), actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminUpsertModelPricing(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"model:write", "policy:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	raw, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.UpsertModelPricing(c.Request.Context(), raw, actorHeaders(proj, c.GetHeader("Idempotency-Key")), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminChatModelProbe(c *gin.Context) {
	token, _, ok := h.requireIdentityAndAnyPermission(c, []string{"model:write", "policy:write"})
	if !ok {
		return
	}
	ma, ok := h.aginix.(proxy.ModelAdminAginixClient)
	if !ok {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "model_admin_unavailable"})
		return
	}
	raw, ok := h.readBoundedBody(c, 4096)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := ma.AdminModelProbe(c.Request.Context(), token, strings.TrimSpace(c.Param("provider_id")), raw, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminEmbeddingProbe(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"model:write", "policy:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodPost, "/internal/v1/embedding/probe", "", nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminListPromptProfiles(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:read", "model:read", "ops:read"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/control-plane/prompt-profiles", "", nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminUpsertPromptProfile(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:write", "model:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	raw, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	pid := strings.TrimSpace(c.Param("profile_id"))
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodPut, "/internal/v1/control-plane/prompt-profiles/"+url.PathEscape(pid), "", raw, actorHeaders(proj, c.GetHeader("Idempotency-Key")), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminDeletePromptProfile(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:write", "model:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	pid := strings.TrimSpace(c.Param("profile_id"))
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodDelete, "/internal/v1/control-plane/prompt-profiles/"+url.PathEscape(pid), "", nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminListEmbeddingJobs(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"documents:read", "model:read", "ops:read"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	q := url.Values{}
	// Non-ops users are strictly scoped to their own tenant's embedding jobs.
	if hasPermission(proj.Permissions, "ops:read") || hasPermission(proj.Permissions, "model:read") {
		if tid := strings.TrimSpace(c.Query("tenant_id")); tid != "" {
			q.Set("tenant_id", tid)
		}
	} else {
		q.Set("tenant_id", proj.TenantID)
	}
	if lim := strings.TrimSpace(c.Query("limit")); lim != "" {
		q.Set("limit", lim)
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/embedding/jobs", q.Encode(), nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminCreateEmbeddingJob(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"documents:write", "model:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	raw, ok := h.readBoundedBody(c, 8192)
	if !ok {
		return
	}
	var payload struct {
		TenantID  string `json:"tenant_id"`
		DataScope string `json:"data_scope"`
		Mode      string `json:"mode"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	isModelAdmin := hasPermission(proj.Permissions, "model:write")
	if strings.TrimSpace(payload.TenantID) == "" || !isModelAdmin {
		payload.TenantID = proj.TenantID
	}
	payload.DataScope = strings.TrimSpace(payload.DataScope)
	if !isModelAdmin {
		if payload.DataScope != "" {
			if !hasPermission(proj.DataScopes, payload.DataScope) {
				c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
				return
			}
		} else if len(proj.DataScopes) == 0 {
			c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
			return
		} else if len(proj.DataScopes) == 1 {
			payload.DataScope = proj.DataScopes[0]
		}
	}
	encoded, _ := json.Marshal(payload)
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodPost, "/internal/v1/embedding/jobs", "", encoded, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminCancelEmbeddingJob(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"documents:write", "model:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	jobID := strings.TrimSpace(c.Param("job_id"))
	rawQuery := ""
	if !hasPermission(proj.Permissions, "model:write") {
		q := url.Values{}
		q.Set("tenant_id", proj.TenantID)
		rawQuery = q.Encode()
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodPost, "/internal/v1/embedding/jobs/"+url.PathEscape(jobID)+"/cancel", rawQuery, nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminListAPIKeys(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:read", "tenant:read"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	// Callers without platform-wide policy:read are locked to their active tenant.
	if !hasPermission(proj.Permissions, "policy:read") {
		tenantID = proj.TenantID
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.ListAPIKeys(c.Request.Context(), tenantID, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func isValidAPIKeyID(id string) bool {
	return proxy.IsValidAPIKeyID(id)
}

func isForbiddenAPIKeyPermission(permission string) bool {
	lower := strings.ToLower(strings.TrimSpace(permission))
	return strings.HasPrefix(lower, "policy:") ||
		strings.HasPrefix(lower, "ops:") ||
		strings.HasPrefix(lower, "model:")
}

type strictJSONDecodeError struct {
	code string
}

func (e strictJSONDecodeError) Error() string {
	return e.code
}

func strictJSONErrorCode(err error) string {
	var sErr strictJSONDecodeError
	if errors.As(err, &sErr) && sErr.code != "" {
		return sErr.code
	}
	return "invalid_json"
}

var (
	apiKeyCreateAllowedKeys = map[string]struct{}{
		"tenant_id":      {},
		"name":           {},
		"permissions":    {},
		"data_scopes":    {},
		"expires_at":     {},
		"change_summary": {},
	}
	apiKeyRotateAllowedKeys = map[string]struct{}{
		"tenant_id":         {},
		"name":              {},
		"permissions":       {},
		"data_scopes":       {},
		"expires_at":        {},
		"expected_revision": {},
		"change_summary":    {},
	}
	apiKeyRevokeAllowedKeys = map[string]struct{}{
		"tenant_id":         {},
		"expected_revision": {},
		"change_summary":    {},
	}
)

type apiKeyCreatePayload struct {
	TenantID      string   `json:"tenant_id"`
	Name          string   `json:"name"`
	Permissions   []string `json:"permissions"`
	DataScopes    []string `json:"data_scopes"`
	ExpiresAt     *string  `json:"expires_at,omitempty"`
	ChangeSummary string   `json:"change_summary,omitempty"`
}

type apiKeyRotatePayload struct {
	TenantID         string   `json:"tenant_id,omitempty"`
	Name             string   `json:"name,omitempty"`
	Permissions      []string `json:"permissions,omitempty"`
	DataScopes       []string `json:"data_scopes,omitempty"`
	ExpiresAt        *string  `json:"expires_at,omitempty"`
	ExpectedRevision *int64   `json:"expected_revision,omitempty"`
	ChangeSummary    string   `json:"change_summary,omitempty"`
}

type apiKeyRevokePayload struct {
	TenantID         string `json:"tenant_id,omitempty"`
	ExpectedRevision *int64 `json:"expected_revision,omitempty"`
	ChangeSummary    string `json:"change_summary,omitempty"`
}

func decodeStrictCanonicalJSONObject(raw []byte, allowedKeys map[string]struct{}) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, strictJSONDecodeError{code: "invalid_json"}
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, strictJSONDecodeError{code: "invalid_json"}
	}

	fields := make(map[string]json.RawMessage, len(allowedKeys))
	seenKeys := make([]string, 0, len(allowedKeys))
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, strictJSONDecodeError{code: "invalid_json"}
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, strictJSONDecodeError{code: "invalid_json"}
		}
		for _, prev := range seenKeys {
			if prev == key || strings.EqualFold(prev, key) {
				return nil, strictJSONDecodeError{code: "invalid_json"}
			}
		}
		if _, allowed := allowedKeys[key]; !allowed {
			return nil, strictJSONDecodeError{code: "unknown_field"}
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, strictJSONDecodeError{code: "invalid_json"}
		}
		fields[key] = val
		seenKeys = append(seenKeys, key)
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, strictJSONDecodeError{code: "invalid_json"}
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, strictJSONDecodeError{code: "invalid_json"}
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, strictJSONDecodeError{code: "invalid_json"}
	}
	return fields, nil
}

func decodeStrictStringField(rawVal json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(rawVal)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

func decodeStrictOptionalStringField(rawVal json.RawMessage) (*string, bool) {
	trimmed := bytes.TrimSpace(rawVal)
	if len(trimmed) == 0 {
		return nil, false
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, true
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return nil, false
	}
	return &s, true
}

func decodeStrictOptionalInt64Field(rawVal json.RawMessage) (*int64, bool) {
	trimmed := bytes.TrimSpace(rawVal)
	if len(trimmed) == 0 {
		return nil, false
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, true
	}
	var v int64
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return nil, false
	}
	return &v, true
}

func decodeStrictStringSliceField(rawVal json.RawMessage) ([]string, bool) {
	trimmed := bytes.TrimSpace(rawVal)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, false
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawItems); err != nil {
		return nil, false
	}
	out := make([]string, 0, len(rawItems))
	for _, item := range rawItems {
		str, ok := decodeStrictStringField(item)
		if !ok {
			return nil, false
		}
		if trimmed := strings.TrimSpace(str); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

func trimNonEmptyStrings(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (h *Handler) handleAdminCreateAPIKey(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:write", "tenant:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	raw, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	isPlatformAdmin := hasPermission(proj.Permissions, "policy:write")
	if !isPlatformAdmin {
		for _, v := range c.Request.URL.Query()["tenant_id"] {
			if trimmed := strings.TrimSpace(v); trimmed != "" && trimmed != proj.TenantID {
				c.JSON(http.StatusForbidden, gin.H{"error": "tenant_forbidden"})
				return
			}
		}
	}
	fields, err := decodeStrictCanonicalJSONObject(raw, apiKeyCreateAllowedKeys)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": strictJSONErrorCode(err)})
		return
	}
	var payload apiKeyCreatePayload
	if rawTID, exists := fields["tenant_id"]; exists {
		tid, ok := decodeStrictStringField(rawTID)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_tenant_id"})
			return
		}
		trimmed := strings.TrimSpace(tid)
		if !isPlatformAdmin && trimmed != "" && trimmed != proj.TenantID {
			c.JSON(http.StatusForbidden, gin.H{"error": "tenant_forbidden"})
			return
		}
		if !isPlatformAdmin || trimmed == "" {
			payload.TenantID = proj.TenantID
		} else {
			payload.TenantID = trimmed
		}
	} else {
		payload.TenantID = proj.TenantID
	}
	if rawName, exists := fields["name"]; exists {
		name, ok := decodeStrictStringField(rawName)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		payload.Name = name
	}
	if rawExpiresAt, exists := fields["expires_at"]; exists {
		exp, ok := decodeStrictOptionalStringField(rawExpiresAt)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		payload.ExpiresAt = exp
	}
	if rawSummary, exists := fields["change_summary"]; exists {
		summary, ok := decodeStrictStringField(rawSummary)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		payload.ChangeSummary = summary
	}

	rawPerms, permsPresent := fields["permissions"]
	perms, permsOK := decodeStrictStringSliceField(rawPerms)
	if !permsPresent || !permsOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_permissions"})
		return
	}
	rawScopes, scopesPresent := fields["data_scopes"]
	scopes, scopesOK := decodeStrictStringSliceField(rawScopes)
	if !scopesPresent || !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	for _, perm := range perms {
		if isForbiddenAPIKeyPermission(perm) {
			c.JSON(http.StatusForbidden, gin.H{"error": "permission_forbidden"})
			return
		}
		if !isPlatformAdmin && !hasPermission(proj.Permissions, perm) {
			c.JSON(http.StatusForbidden, gin.H{"error": "permission_forbidden"})
			return
		}
	}
	if !isPlatformAdmin {
		for _, scope := range scopes {
			if !hasPermission(proj.DataScopes, scope) {
				c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
				return
			}
		}
	}
	payload.Permissions = perms
	payload.DataScopes = scopes
	encoded, err := json.Marshal(payload)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "encode_request_failed"})
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.CreateAPIKey(c.Request.Context(), encoded, actorHeaders(proj, c.GetHeader("Idempotency-Key")), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func extractAPIKeyRevokePayload(body []byte, field string) []byte {
	var outer map[string]json.RawMessage
	if json.Unmarshal(body, &outer) == nil {
		if rawField, exists := outer[field]; exists {
			var rec struct {
				ExpiresAt *string `json:"expires_at"`
			}
			if json.Unmarshal(rawField, &rec) == nil && rec.ExpiresAt != nil && strings.TrimSpace(*rec.ExpiresAt) != "" {
				if encoded, err := json.Marshal(map[string]string{"expires_at": strings.TrimSpace(*rec.ExpiresAt)}); err == nil {
					return encoded
				}
			}
		}
	}
	return []byte(`{}`)
}

func (h *Handler) revokeAPIKeyInstantSync(ctx context.Context, bearerToken, keyID string, revokeBody []byte, reqID, traceID string) {
	if h.aginix == nil || !isValidAPIKeyID(keyID) {
		return
	}
	resp, err := h.aginix.RevokeAPIKeyInstant(ctx, bearerToken, keyID, revokeBody, reqID, traceID)
	if err != nil || resp.Status < 200 || resp.Status >= 300 {
		h.logger.Warn(
			"api_key_instant_revoke_failed",
			"key_id", keyID,
			"request_id", reqID,
			"trace_id", traceID,
			"status", resp.Status,
		)
	}
}

func (h *Handler) handleAdminRotateAPIKey(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:write", "tenant:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	keyID := c.Param("key_id")
	if !isValidAPIKeyID(keyID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_key_id"})
		return
	}
	raw, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	isPlatformAdmin := hasPermission(proj.Permissions, "policy:write")
	q := c.Request.URL.Query()
	if !isPlatformAdmin {
		for _, v := range q["tenant_id"] {
			if trimmed := strings.TrimSpace(v); trimmed != "" && trimmed != proj.TenantID {
				c.JSON(http.StatusForbidden, gin.H{"error": "tenant_forbidden"})
				return
			}
		}
	}
	var fields map[string]json.RawMessage
	if len(bytes.TrimSpace(raw)) > 0 {
		var err error
		fields, err = decodeStrictCanonicalJSONObject(raw, apiKeyRotateAllowedKeys)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": strictJSONErrorCode(err)})
			return
		}
	}
	var payload apiKeyRotatePayload
	if rawTID, exists := fields["tenant_id"]; exists {
		tid, ok := decodeStrictStringField(rawTID)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_tenant_id"})
			return
		}
		trimmed := strings.TrimSpace(tid)
		if !isPlatformAdmin && trimmed != "" && trimmed != proj.TenantID {
			c.JSON(http.StatusForbidden, gin.H{"error": "tenant_forbidden"})
			return
		}
		payload.TenantID = trimmed
	}
	if rawName, exists := fields["name"]; exists {
		name, ok := decodeStrictStringField(rawName)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		payload.Name = name
	}
	if rawExpiresAt, exists := fields["expires_at"]; exists {
		exp, ok := decodeStrictOptionalStringField(rawExpiresAt)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		payload.ExpiresAt = exp
	}
	if rawRev, exists := fields["expected_revision"]; exists {
		rev, ok := decodeStrictOptionalInt64Field(rawRev)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		payload.ExpectedRevision = rev
	}
	if rawSummary, exists := fields["change_summary"]; exists {
		summary, ok := decodeStrictStringField(rawSummary)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		payload.ChangeSummary = summary
	}

	rawPerms, permsPresent := fields["permissions"]
	var perms []string
	if permsPresent {
		var permsOK bool
		perms, permsOK = decodeStrictStringSliceField(rawPerms)
		if !permsOK {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_permissions"})
			return
		}
	}
	rawScopes, scopesPresent := fields["data_scopes"]
	var scopes []string
	if scopesPresent {
		var scopesOK bool
		scopes, scopesOK = decodeStrictStringSliceField(rawScopes)
		if !scopesOK {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
			return
		}
	}
	for _, perm := range perms {
		if isForbiddenAPIKeyPermission(perm) {
			c.JSON(http.StatusForbidden, gin.H{"error": "permission_forbidden"})
			return
		}
		if !isPlatformAdmin && !hasPermission(proj.Permissions, perm) {
			c.JSON(http.StatusForbidden, gin.H{"error": "permission_forbidden"})
			return
		}
	}
	if !isPlatformAdmin {
		for _, scope := range scopes {
			if !hasPermission(proj.DataScopes, scope) {
				c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
				return
			}
		}
	}

	forwardedQuery := c.Request.URL.RawQuery
	listTenantID := payload.TenantID
	if !isPlatformAdmin {
		q.Set("tenant_id", proj.TenantID)
		forwardedQuery = q.Encode()
		payload.TenantID = proj.TenantID
		listTenantID = proj.TenantID
	} else {
		queryTenant := strings.TrimSpace(c.Query("tenant_id"))
		if queryTenant != "" && payload.TenantID != "" && queryTenant != payload.TenantID {
			c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_mismatch"})
			return
		}
		if listTenantID == "" {
			listTenantID = queryTenant
		}
	}

	reqID, traceID := correlationIDs(c)
	if !permsPresent || (!isPlatformAdmin && !scopesPresent) {
		listResp, err := cp.ListAPIKeys(c.Request.Context(), listTenantID, actorHeaders(proj, ""), reqID, traceID)
		if err != nil || listResp.Status != http.StatusOK {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
			return
		}
		var listed struct {
			Items []struct {
				KeyID       string   `json:"key_id"`
				TenantID    string   `json:"tenant_id"`
				Permissions []string `json:"permissions"`
				DataScopes  []string `json:"data_scopes"`
			} `json:"items"`
		}
		if err := json.Unmarshal(listResp.Body, &listed); err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
			return
		}
		var found *struct {
			KeyID       string   `json:"key_id"`
			TenantID    string   `json:"tenant_id"`
			Permissions []string `json:"permissions"`
			DataScopes  []string `json:"data_scopes"`
		}
		for i := range listed.Items {
			if listed.Items[i].KeyID == keyID {
				found = &listed.Items[i]
				break
			}
		}
		if found == nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
			return
		}
		foundTenantID := strings.TrimSpace(found.TenantID)
		if !isPlatformAdmin && foundTenantID != "" && foundTenantID != proj.TenantID {
			c.JSON(http.StatusForbidden, gin.H{"error": "tenant_forbidden"})
			return
		}
		if !permsPresent {
			existingPerms := trimNonEmptyStrings(found.Permissions)
			if len(existingPerms) == 0 {
				c.JSON(http.StatusForbidden, gin.H{"error": "permission_forbidden"})
				return
			}
			for _, perm := range existingPerms {
				if isForbiddenAPIKeyPermission(perm) {
					c.JSON(http.StatusForbidden, gin.H{"error": "permission_forbidden"})
					return
				}
				if !isPlatformAdmin && !hasPermission(proj.Permissions, perm) {
					c.JSON(http.StatusForbidden, gin.H{"error": "permission_forbidden"})
					return
				}
			}
			perms = existingPerms
		}
		if !isPlatformAdmin && !scopesPresent {
			existingScopes := trimNonEmptyStrings(found.DataScopes)
			if len(existingScopes) == 0 {
				c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
				return
			}
			for _, scope := range existingScopes {
				if !hasPermission(proj.DataScopes, scope) {
					c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
					return
				}
			}
			scopes = existingScopes
		}
	}
	if len(perms) > 0 {
		payload.Permissions = perms
	}
	if len(scopes) > 0 {
		payload.DataScopes = scopes
	}
	forwardedBody, err := json.Marshal(payload)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "encode_request_failed"})
		return
	}
	resp, err := cp.RotateAPIKey(c.Request.Context(), keyID, forwardedQuery, forwardedBody, actorHeaders(proj, c.GetHeader("Idempotency-Key")), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		revokeBody := extractAPIKeyRevokePayload(resp.Body, "revoked_key")
		h.revokeAPIKeyInstantSync(c.Request.Context(), token, keyID, revokeBody, reqID, traceID)
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminRevokeAPIKey(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:write", "tenant:write"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	keyID := c.Param("key_id")
	if !isValidAPIKeyID(keyID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_key_id"})
		return
	}
	raw, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	isPlatformAdmin := hasPermission(proj.Permissions, "policy:write")
	q := c.Request.URL.Query()
	if !isPlatformAdmin {
		for _, v := range q["tenant_id"] {
			if trimmed := strings.TrimSpace(v); trimmed != "" && trimmed != proj.TenantID {
				c.JSON(http.StatusForbidden, gin.H{"error": "tenant_forbidden"})
				return
			}
		}
	}
	var fields map[string]json.RawMessage
	if len(bytes.TrimSpace(raw)) > 0 {
		var err error
		fields, err = decodeStrictCanonicalJSONObject(raw, apiKeyRevokeAllowedKeys)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": strictJSONErrorCode(err)})
			return
		}
	}
	var payload apiKeyRevokePayload
	if rawTID, exists := fields["tenant_id"]; exists {
		tid, ok := decodeStrictStringField(rawTID)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_tenant_id"})
			return
		}
		trimmed := strings.TrimSpace(tid)
		if !isPlatformAdmin && trimmed != "" && trimmed != proj.TenantID {
			c.JSON(http.StatusForbidden, gin.H{"error": "tenant_forbidden"})
			return
		}
		payload.TenantID = trimmed
	}
	if rawRev, exists := fields["expected_revision"]; exists {
		rev, ok := decodeStrictOptionalInt64Field(rawRev)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		payload.ExpectedRevision = rev
	}
	if rawSummary, exists := fields["change_summary"]; exists {
		summary, ok := decodeStrictStringField(rawSummary)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		payload.ChangeSummary = summary
	}
	forwardedQuery := c.Request.URL.RawQuery
	if !isPlatformAdmin {
		q.Set("tenant_id", proj.TenantID)
		forwardedQuery = q.Encode()
		payload.TenantID = proj.TenantID
	} else {
		queryTenant := strings.TrimSpace(c.Query("tenant_id"))
		if queryTenant != "" && payload.TenantID != "" && queryTenant != payload.TenantID {
			c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_mismatch"})
			return
		}
	}
	forwardedBody, err := json.Marshal(payload)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "encode_request_failed"})
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.RevokeAPIKey(c.Request.Context(), keyID, forwardedQuery, forwardedBody, actorHeaders(proj, c.GetHeader("Idempotency-Key")), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		revokeBody := extractAPIKeyRevokePayload(resp.Body, "api_key")
		h.revokeAPIKeyInstantSync(c.Request.Context(), token, keyID, revokeBody, reqID, traceID)
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func isValidDynamicProviderIDParam(id string, forbidGitHub bool) bool {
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

func rejectAPIKeyAuth(c *gin.Context, proj proxy.IdentityProjection) bool {
	if strings.EqualFold(strings.TrimSpace(proj.AuthenticationSource), "api_key") {
		c.JSON(http.StatusForbidden, gin.H{"error": "api_key_not_allowed"})
		return true
	}
	return false
}

func (h *Handler) handleAdminListDynamicModelProviders(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"model:read", "policy:read", "ops:read"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/control-plane/model-providers", "", nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminUpsertDynamicModelProvider(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"model:write", "policy:write"})
	if !ok {
		return
	}
	if rejectAPIKeyAuth(c, proj) {
		return
	}
	providerID := strings.TrimSpace(c.Param("provider_id"))
	if !isValidDynamicProviderIDParam(providerID, false) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_provider_id"})
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	raw, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(
		c.Request.Context(),
		http.MethodPut,
		"/internal/v1/control-plane/model-providers/"+url.PathEscape(providerID),
		"",
		raw,
		actorHeaders(proj, c.GetHeader("Idempotency-Key")),
		reqID,
		traceID,
	)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminDeleteDynamicModelProvider(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"model:write", "policy:write"})
	if !ok {
		return
	}
	if rejectAPIKeyAuth(c, proj) {
		return
	}
	providerID := strings.TrimSpace(c.Param("provider_id"))
	if !isValidDynamicProviderIDParam(providerID, false) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_provider_id"})
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(
		c.Request.Context(),
		http.MethodDelete,
		"/internal/v1/control-plane/model-providers/"+url.PathEscape(providerID),
		"",
		nil,
		actorHeaders(proj, c.GetHeader("Idempotency-Key")),
		reqID,
		traceID,
	)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminListDynamicOidcProviders(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:read", "ops:read"})
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/control-plane/oidc-providers", "", nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminUpsertDynamicOidcProvider(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:write"})
	if !ok {
		return
	}
	if rejectAPIKeyAuth(c, proj) {
		return
	}
	providerID := strings.TrimSpace(c.Param("provider_id"))
	if !isValidDynamicProviderIDParam(providerID, true) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_provider_id"})
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	raw, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(
		c.Request.Context(),
		http.MethodPut,
		"/internal/v1/control-plane/oidc-providers/"+url.PathEscape(providerID),
		"",
		raw,
		actorHeaders(proj, c.GetHeader("Idempotency-Key")),
		reqID,
		traceID,
	)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func (h *Handler) handleAdminDeleteDynamicOidcProvider(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"policy:write"})
	if !ok {
		return
	}
	if rejectAPIKeyAuth(c, proj) {
		return
	}
	providerID := strings.TrimSpace(c.Param("provider_id"))
	if !isValidDynamicProviderIDParam(providerID, true) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_provider_id"})
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(
		c.Request.Context(),
		http.MethodDelete,
		"/internal/v1/control-plane/oidc-providers/"+url.PathEscape(providerID),
		"",
		nil,
		actorHeaders(proj, c.GetHeader("Idempotency-Key")),
		reqID,
		traceID,
	)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status >= 200 && resp.Status < 300 {
		h.triggerSyncBestEffort(c.Request.Context(), token, reqID, traceID)
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}
