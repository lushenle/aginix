package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"aginix/search-gateway/internal/store"
)

type ingestUsageBatchRequest struct {
	Records []store.TokenUsageRecord `json:"records"`
}

func (h *Handler) handleIngestUsageBatch(c *gin.Context) {
	raw, ok := h.readBoundedBodyWithLimit(c, maxControlPlaneBodyBytes)
	if !ok {
		return
	}
	var req ingestUsageBatchRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	if len(req.Records) > store.MaxUsageBatchSize {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":   "batch_too_large",
			"message": "usage batch exceeds maximum of 256 records",
		})
		return
	}
	inserted, err := h.usageStore.InsertTokenUsageBatch(c.Request.Context(), req.Records)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"accepted": len(req.Records),
		"inserted": inserted,
	})
}

func (h *Handler) handleGetUsageSummary(c *gin.Context) {
	rawTenantID := c.Query("tenant_id")
	tenantID := ""
	if strings.Trim(rawTenantID, " ") != "" {
		var err error
		tenantID, err = store.ValidateBoundedUsageIdentifier("tenant_id", rawTenantID)
		if err != nil {
			writeControlPlaneError(c, err)
			return
		}
	}
	fromDate, toDate, err := store.ValidateUsageSummaryWindow(
		c.Query("from"),
		c.Query("to"),
		time.Now().UTC(),
	)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	summary, err := h.usageStore.QueryTokenUsageSummary(c.Request.Context(), store.TokenUsageSummaryFilter{
		TenantID: tenantID,
		From:     fromDate,
		To:       toDate,
	})
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.JSON(http.StatusOK, summary)
}
