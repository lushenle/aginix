package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"aginix/web-console/internal/proxy"
)

const maxEvalProxyBodyBytes = 1024 * 1024

func isValidEvalIDParam(id string) bool {
	if id == "" || len(id) > 64 {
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

func injectTenantIDIntoJSON(raw []byte, tenantID string) ([]byte, bool) {
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, false
	}
	obj["tenant_id"] = tenantID
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, false
	}
	return out, true
}

func (h *Handler) handleEvalCompare(c *gin.Context) {
	token, proj, ok := h.requireIdentityAndPermission(c, "eval:run")
	if !ok {
		return
	}
	if !hasPermission(proj.Permissions, "search:read") {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "required_permission": "search:read"})
		return
	}
	client, ok := h.aginix.(proxy.EvalCompareAginixClient)
	if !ok {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "eval_compare_unavailable"})
		return
	}
	raw, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := client.EvalCompare(c.Request.Context(), token, raw, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func (h *Handler) handleListEvalDatasets(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndPermission(c, "eval:run")
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	q := url.Values{}
	q.Set("tenant_id", proj.TenantID)
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		q.Set("limit", v)
	}
	if v := strings.TrimSpace(c.Query("offset")); v != "" {
		q.Set("offset", v)
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/eval/datasets", q.Encode(), nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func (h *Handler) handleUpsertEvalDataset(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndPermission(c, "eval:run")
	if !ok {
		return
	}
	datasetID := strings.TrimSpace(c.Param("dataset_id"))
	if !isValidEvalIDParam(datasetID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_dataset_id"})
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	raw, ok := h.readBoundedBody(c, maxEvalProxyBodyBytes)
	if !ok {
		return
	}
	scopedBody, valid := injectTenantIDIntoJSON(raw, proj.TenantID)
	if !valid {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(
		c.Request.Context(),
		http.MethodPut,
		"/internal/v1/eval/datasets/"+url.PathEscape(datasetID),
		"",
		scopedBody,
		actorHeaders(proj, c.GetHeader("Idempotency-Key")),
		reqID,
		traceID,
	)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func (h *Handler) handleDeleteEvalDataset(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndPermission(c, "eval:run")
	if !ok {
		return
	}
	datasetID := strings.TrimSpace(c.Param("dataset_id"))
	if !isValidEvalIDParam(datasetID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_dataset_id"})
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	q := url.Values{}
	q.Set("tenant_id", proj.TenantID)
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(
		c.Request.Context(),
		http.MethodDelete,
		"/internal/v1/eval/datasets/"+url.PathEscape(datasetID),
		q.Encode(),
		nil,
		actorHeaders(proj, c.GetHeader("Idempotency-Key")),
		reqID,
		traceID,
	)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func (h *Handler) handleListEvalRuns(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndPermission(c, "eval:run")
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	q := url.Values{}
	q.Set("tenant_id", proj.TenantID)
	if v := strings.TrimSpace(c.Query("dataset_id")); v != "" {
		if !isValidEvalIDParam(v) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_dataset_id"})
			return
		}
		q.Set("dataset_id", v)
	}
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		q.Set("limit", v)
	}
	if v := strings.TrimSpace(c.Query("offset")); v != "" {
		q.Set("offset", v)
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/eval/runs", q.Encode(), nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func (h *Handler) handleGetEvalRun(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndPermission(c, "eval:run")
	if !ok {
		return
	}
	runID := strings.TrimSpace(c.Param("run_id"))
	if !isValidEvalIDParam(runID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_run_id"})
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	q := url.Values{}
	q.Set("tenant_id", proj.TenantID)
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(c.Request.Context(), http.MethodGet, "/internal/v1/eval/runs/"+url.PathEscape(runID), q.Encode(), nil, actorHeaders(proj, ""), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func (h *Handler) handleCreateEvalRun(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndPermission(c, "eval:run")
	if !ok {
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	raw, ok := h.readBoundedBody(c, maxEvalProxyBodyBytes)
	if !ok {
		return
	}
	scopedBody, valid := injectTenantIDIntoJSON(raw, proj.TenantID)
	if !valid {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(
		c.Request.Context(),
		http.MethodPost,
		"/internal/v1/eval/runs",
		"",
		scopedBody,
		actorHeaders(proj, c.GetHeader("Idempotency-Key")),
		reqID,
		traceID,
	)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}

func (h *Handler) handleDeleteEvalRun(c *gin.Context) {
	_, proj, ok := h.requireIdentityAndPermission(c, "eval:run")
	if !ok {
		return
	}
	runID := strings.TrimSpace(c.Param("run_id"))
	if !isValidEvalIDParam(runID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_run_id"})
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	q := url.Values{}
	q.Set("tenant_id", proj.TenantID)
	reqID, traceID := correlationIDs(c)
	resp, err := cp.DoControlPlane(
		c.Request.Context(),
		http.MethodDelete,
		"/internal/v1/eval/runs/"+url.PathEscape(runID),
		q.Encode(),
		nil,
		actorHeaders(proj, c.GetHeader("Idempotency-Key")),
		reqID,
		traceID,
	)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	writeRawJSON(c, resp)
}
