package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"aginix/search-gateway/internal/store"
)

type traceBatchRequest struct {
	Spans []store.TraceSpanRecord `json:"spans"`
}

func (h *Handler) handleIngestTraceBatch(c *gin.Context) {
	if h.traceStore == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "trace_store_disabled"})
		return
	}
	raw, ok := h.readBoundedBodyWithLimit(c, maxControlPlaneBodyBytes)
	if !ok {
		return
	}
	var req traceBatchRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	inserted, err := h.traceStore.InsertTraceSpans(c.Request.Context(), req.Spans)
	if err != nil {
		if errors.Is(err, store.ErrInvalidControlPlaneInput) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database_unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"accepted": inserted})
}

func (h *Handler) handleListTraces(c *gin.Context) {
	if h.traceStore == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "trace_store_disabled"})
		return
	}
	var filter store.TraceListFilter
	if raw := strings.TrimSpace(c.Query("from")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_from"})
			return
		}
		filter.From = t
	}
	if raw := strings.TrimSpace(c.Query("to")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_to"})
			return
		}
		filter.To = t
	}
	filter.TraceID = strings.TrimSpace(c.Query("trace_id"))
	filter.RequestID = strings.TrimSpace(c.Query("request_id"))
	filter.ServiceName = strings.TrimSpace(c.Query("service"))
	filter.StatusCode = strings.TrimSpace(c.Query("status"))
	filter.TenantFP = strings.TrimSpace(c.Query("tenant_fp"))
	if raw := strings.TrimSpace(c.Query("min_duration_ms")); raw != "" {
		ms, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || ms < 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_min_duration_ms"})
			return
		}
		filter.MinDurationMs = ms
	}
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		lim, err := strconv.Atoi(raw)
		if err != nil || lim <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_limit"})
			return
		}
		filter.Limit = lim
	}
	if raw := strings.TrimSpace(c.Query("offset")); raw != "" {
		off, err := strconv.Atoi(raw)
		if err != nil || off < 0 || off > maxListOffset {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_offset"})
			return
		}
		filter.Offset = off
	}

	page, err := h.traceStore.ListTraces(c.Request.Context(), filter)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database_unavailable"})
		return
	}
	c.JSON(http.StatusOK, page)
}

func (h *Handler) handleGetTrace(c *gin.Context) {
	if h.traceStore == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "trace_store_disabled"})
		return
	}
	traceID := strings.TrimSpace(c.Param("trace_id"))
	lockedTenantFP := strings.TrimSpace(c.Query("tenant_fp"))
	detail, err := h.traceStore.GetTrace(c.Request.Context(), traceID, lockedTenantFP)
	if err != nil {
		if errors.Is(err, store.ErrTraceNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "trace_not_found"})
			return
		}
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database_unavailable"})
		return
	}
	c.JSON(http.StatusOK, detail)
}
