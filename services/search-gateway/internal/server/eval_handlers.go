package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"aginix/search-gateway/internal/store"
)

const maxEvalBodyBytes = 1024 * 1024 // 1 MiB cap for eval datasets & runs

func generateEvalRunID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "run-" + hex.EncodeToString(b[:])
}

func parseEvalPagination(c *gin.Context) (int, int) {
	limit := 50
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			if v > 100 {
				v = 100
			}
			limit = v
		}
	}
	offset := 0
	if raw := strings.TrimSpace(c.Query("offset")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			offset = v
		}
	}
	return limit, offset
}

func (h *Handler) handleListEvalDatasets(c *gin.Context) {
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	limit, offset := parseEvalPagination(c)
	items, total, err := h.evalStore.ListEvalDatasets(c.Request.Context(), tenantID, limit, offset)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"items": items, "total": total, "limit": limit, "offset": offset})
}

type upsertEvalDatasetRequest struct {
	TenantID         string                `json:"tenant_id"`
	Name             string                `json:"name"`
	Description      string                `json:"description"`
	Cases            []store.EvalCaseInput `json:"cases"`
	ExpectedRevision *int64                `json:"expected_revision"`
}

func (h *Handler) handleUpsertEvalDataset(c *gin.Context) {
	datasetID := strings.TrimSpace(c.Param("dataset_id"))
	raw, ok := h.readBoundedBodyWithLimit(c, maxEvalBodyBytes)
	if !ok {
		return
	}
	var req upsertEvalDatasetRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	saved, err := h.evalStore.UpsertEvalDataset(c.Request.Context(), store.EvalDatasetRecord{
		DatasetID:   datasetID,
		TenantID:    req.TenantID,
		Name:        req.Name,
		Description: req.Description,
		Cases:       req.Cases,
		CreatedByFP: strings.TrimSpace(c.GetHeader("X-Actor-Subject-Fp")),
	}, req.ExpectedRevision)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"dataset": saved})
}

func (h *Handler) handleDeleteEvalDataset(c *gin.Context) {
	datasetID := strings.TrimSpace(c.Param("dataset_id"))
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	if err := h.evalStore.DeleteEvalDataset(c.Request.Context(), tenantID, datasetID); err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"deleted": true, "dataset_id": datasetID})
}

func (h *Handler) handleListEvalRuns(c *gin.Context) {
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	datasetID := strings.TrimSpace(c.Query("dataset_id"))
	limit, offset := parseEvalPagination(c)
	items, total, err := h.evalStore.ListEvalRuns(c.Request.Context(), tenantID, datasetID, limit, offset)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"items": items, "total": total, "limit": limit, "offset": offset})
}

func (h *Handler) handleGetEvalRun(c *gin.Context) {
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	runID := strings.TrimSpace(c.Param("run_id"))
	item, err := h.evalStore.GetEvalRun(c.Request.Context(), tenantID, runID)
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"run": item})
}

type createEvalRunRequest struct {
	RunID            string                  `json:"run_id"`
	DatasetID        string                  `json:"dataset_id"`
	TenantID         string                  `json:"tenant_id"`
	Label            string                  `json:"label"`
	ExperimentConfig json.RawMessage         `json:"experiment_config"`
	Summary          store.EvalRunSummary    `json:"summary"`
	CaseOutcomes     []store.EvalCaseOutcome `json:"case_outcomes"`
	Status           string                  `json:"status"`
}

func (h *Handler) handleCreateEvalRun(c *gin.Context) {
	raw, ok := h.readBoundedBodyWithLimit(c, maxEvalBodyBytes)
	if !ok {
		return
	}
	var req createEvalRunRequest
	if err := decodeStrictJSON(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	runID := strings.TrimSpace(req.RunID)
	if runID == "" {
		runID = generateEvalRunID()
	}
	saved, err := h.evalStore.CreateEvalRun(c.Request.Context(), store.EvalRunRecord{
		RunID:            runID,
		DatasetID:        req.DatasetID,
		TenantID:         req.TenantID,
		Label:            req.Label,
		ExperimentConfig: req.ExperimentConfig,
		Summary:          req.Summary,
		CaseOutcomes:     req.CaseOutcomes,
		Status:           req.Status,
		CreatedByFP:      strings.TrimSpace(c.GetHeader("X-Actor-Subject-Fp")),
	})
	if err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"run": saved})
}

func (h *Handler) handleDeleteEvalRun(c *gin.Context) {
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	runID := strings.TrimSpace(c.Param("run_id"))
	if err := h.evalStore.DeleteEvalRun(c.Request.Context(), tenantID, runID); err != nil {
		writeControlPlaneError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"deleted": true, "run_id": runID})
}
