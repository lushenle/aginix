package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"aginix/web-console/internal/proxy"
	"aginix/web-console/internal/telemetry"
)

func (h *Handler) traceGatewayClient(c *gin.Context) (proxy.TraceGatewayClient, bool) {
	if h.gateway == nil {
		c.Header("Cache-Control", "no-store")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "trace_store_not_configured"})
		return nil, false
	}
	tc, ok := h.gateway.(proxy.TraceGatewayClient)
	if !ok || !tc.TracesEnabled() {
		c.Header("Cache-Control", "no-store")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "trace_store_not_configured"})
		return nil, false
	}
	return tc, true
}

func (h *Handler) handleListTraces(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"audit:read", "ops:read"})
	if !ok {
		return
	}
	tc, ok := h.traceGatewayClient(c)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	isOps := hasPermission(proj.Permissions, "ops:read")

	q := url.Values{}
	for _, key := range []string{"from", "to", "trace_id", "request_id", "service", "status", "min_duration_ms", "limit", "offset"} {
		if val := strings.TrimSpace(c.Query(key)); val != "" {
			q.Set(key, val)
		}
	}
	if isOps {
		if tfp := strings.TrimSpace(c.Query("tenant_fp")); tfp != "" {
			q.Set("tenant_fp", tfp)
		}
	} else {
		// Strict multi-tenant isolation: non-ops users can only query their own tenant's traces.
		tenantFP := strings.TrimSpace(proj.TenantFingerprint)
		if tenantFP == "" {
			c.Header("Cache-Control", "no-store")
			c.JSON(http.StatusForbidden, gin.H{"error": "tenant_fingerprint_missing"})
			return
		}
		q.Set("tenant_fp", tenantFP)
	}

	resp, err := tc.ListTraces(c.Request.Context(), q.Encode(), reqID, traceID)
	if err != nil {
		c.Header("Cache-Control", "no-store")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleGetTrace(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndAnyPermission(c, []string{"audit:read", "ops:read"})
	if !ok {
		return
	}
	tc, ok := h.traceGatewayClient(c)
	if !ok {
		return
	}
	targetTraceID := strings.ToLower(strings.TrimSpace(c.Param("trace_id")))
	if !telemetry.IsValidW3CHexID(targetTraceID, 32) {
		c.Header("Cache-Control", "no-store")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_trace_id"})
		return
	}
	reqID, reqTraceID := correlationIDs(c)
	isOps := hasPermission(proj.Permissions, "ops:read")
	lockedTenantFP := ""
	if !isOps {
		lockedTenantFP = strings.TrimSpace(proj.TenantFingerprint)
		if lockedTenantFP == "" {
			c.Header("Cache-Control", "no-store")
			c.JSON(http.StatusForbidden, gin.H{"error": "tenant_fingerprint_missing"})
			return
		}
	}

	resp, err := tc.GetTrace(c.Request.Context(), targetTraceID, lockedTenantFP, reqID, reqTraceID)
	if err != nil {
		c.Header("Cache-Control", "no-store")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if resp.Status != http.StatusOK {
		writeRawJSON(c, resp)
		return
	}

	var detail map[string]any
	if err := json.Unmarshal(resp.Body, &detail); err != nil {
		writeRawJSON(c, resp)
		return
	}

	// Best-effort correlated audit events when caller has audit:read and audit store is enabled.
	auditItems := []any{}
	if hasPermission(proj.Permissions, "audit:read") && h.gateway != nil && h.gateway.AuditEnabled() {
		aq := url.Values{}
		aq.Set("trace_id", targetTraceID)
		aq.Set("limit", "20")
		if !isOps {
			aq.Set("tenant_fingerprint", lockedTenantFP)
		}
		if auditResp, aErr := h.gateway.ListAuditEvents(c.Request.Context(), aq.Encode(), reqID, reqTraceID); aErr == nil && auditResp.Status == http.StatusOK {
			var parsed struct {
				Items []any `json:"items"`
			}
			if json.Unmarshal(auditResp.Body, &parsed) == nil && parsed.Items != nil {
				auditItems = parsed.Items
			}
		}
	}
	detail["audit_events"] = auditItems
	detail["source"] = "internal"

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, detail)
}
