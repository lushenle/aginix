package server

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"aginix/web-console/internal/proxy"
)

const maxBatchUploadBodyBytes = 55 * 1024 * 1024

func (h *Handler) forwardIngestAgentJSON(
	c *gin.Context,
	permission, method, agentPath string,
	extraQuery map[string]string,
	hasBody bool,
) {
	_, identity, ok := h.requireIdentityAndPermission(c, permission)
	if !ok {
		return
	}
	if h.ingestAgent == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ingest_agent_not_configured"})
		return
	}
	if len(identity.DataScopes) == 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}

	q := url.Values{}
	q.Set("tenant_id", identity.TenantID)
	q.Set("data_scopes", strings.Join(identity.DataScopes, ","))
	for k, v := range extraQuery {
		if v != "" {
			q.Set(k, v)
		}
	}

	var forwardBody []byte
	if hasBody {
		raw, bodyOK := h.readBoundedBody(c, 1*1024*1024)
		if !bodyOK {
			return
		}
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		if ds, ok := payload["data_scope"].(string); ok && strings.TrimSpace(ds) != "" {
			if !scopeAllowed(identity.DataScopes, strings.TrimSpace(ds)) {
				c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
				return
			}
		}
		payload["tenant_id"] = identity.TenantID
		encoded, err := json.Marshal(payload)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "encode_failed"})
			return
		}
		forwardBody = encoded
	}

	reqID, traceID := correlationIDs(c)
	resp, err := h.ingestAgent.DoJSON(c.Request.Context(), method, agentPath, q.Encode(), forwardBody, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ingest_agent_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleKBListSources(c *gin.Context) {
	h.forwardIngestAgentJSON(c, "documents:read", http.MethodGet, "/v1/sources", nil, false)
}

func (h *Handler) handleKBCreateSource(c *gin.Context) {
	h.forwardIngestAgentJSON(c, "documents:write", http.MethodPost, "/v1/sources", nil, true)
}

func (h *Handler) handleKBUpdateSource(c *gin.Context) {
	sid := strings.TrimSpace(c.Param("source_id"))
	if !proxy.IsValidAPIKeyID(sid) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_source_id"})
		return
	}
	h.forwardIngestAgentJSON(c, "documents:write", http.MethodPatch, "/v1/sources/"+url.PathEscape(sid), nil, true)
}

func (h *Handler) handleKBDeleteSource(c *gin.Context) {
	sid := strings.TrimSpace(c.Param("source_id"))
	if !proxy.IsValidAPIKeyID(sid) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_source_id"})
		return
	}
	h.forwardIngestAgentJSON(c, "documents:write", http.MethodDelete, "/v1/sources/"+url.PathEscape(sid), nil, false)
}

func (h *Handler) handleKBProbeSource(c *gin.Context) {
	sid := strings.TrimSpace(c.Param("source_id"))
	if !proxy.IsValidAPIKeyID(sid) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_source_id"})
		return
	}
	h.forwardIngestAgentJSON(c, "documents:write", http.MethodPost, "/v1/sources/"+url.PathEscape(sid)+"/probe", nil, false)
}

func (h *Handler) handleKBTriggerSourceSync(c *gin.Context) {
	sid := strings.TrimSpace(c.Param("source_id"))
	if !proxy.IsValidAPIKeyID(sid) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_source_id"})
		return
	}
	h.forwardIngestAgentJSON(c, "documents:write", http.MethodPost, "/v1/sources/"+url.PathEscape(sid)+"/sync", nil, false)
}

func (h *Handler) handleKBListSyncJobs(c *gin.Context) {
	extra := map[string]string{}
	if sid := strings.TrimSpace(c.Query("source_id")); sid != "" {
		extra["source_id"] = sid
	}
	if lim := strings.TrimSpace(c.Query("limit")); lim != "" {
		extra["limit"] = lim
	}
	h.forwardIngestAgentJSON(c, "documents:read", http.MethodGet, "/v1/sync-jobs", extra, false)
}

func (h *Handler) handleKBCancelSyncJob(c *gin.Context) {
	jid := strings.TrimSpace(c.Param("job_id"))
	if !proxy.IsValidAPIKeyID(jid) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_job_id"})
		return
	}
	h.forwardIngestAgentJSON(c, "documents:write", http.MethodPost, "/v1/sync-jobs/"+url.PathEscape(jid)+"/cancel", nil, false)
}

func (h *Handler) handleKBUploadBatch(c *gin.Context) {
	_, identity, ok := h.requireIdentityAndPermission(c, "documents:write")
	if !ok {
		return
	}
	if h.ingestAgent == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ingest_agent_not_configured"})
		return
	}
	if len(identity.DataScopes) == 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}
	// Allow batch/ZIP uploads up to 65s instead of being cut off by the default 15s HTTP write timeout.
	_ = http.NewResponseController(c.Writer).SetWriteDeadline(time.Now().Add(65 * time.Second))
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBatchUploadBodyBytes)
	mr, err := c.Request.MultipartReader()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_multipart"})
		return
	}
	var (
		dataScope string
		spaceID   string
		folderID  string
		buf       bytes.Buffer
		fileCount int
	)
	mw := multipart.NewWriter(&buf)
	for {
		part, nextErr := mr.NextPart()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_multipart"})
			return
		}
		name := part.FormName()
		if name == "files" || name == "file" {
			fileCount++
			if fileCount > 50 {
				_ = part.Close()
				c.JSON(http.StatusBadRequest, gin.H{"error": "too_many_files"})
				return
			}
			fname := filepath.Base(strings.TrimSpace(part.FileName()))
			fw, err := mw.CreateFormFile("files", fname)
			if err != nil {
				_ = part.Close()
				c.JSON(http.StatusInternalServerError, gin.H{"error": "multipart_encode_failed"})
				return
			}
			if _, err := io.Copy(fw, io.LimitReader(part, 10*1024*1024+1)); err != nil {
				_ = part.Close()
				c.JSON(http.StatusBadRequest, gin.H{"error": "file_read_failed"})
				return
			}
			_ = part.Close()
			continue
		}
		valBytes, _ := io.ReadAll(io.LimitReader(part, 16*1024))
		_ = part.Close()
		val := strings.TrimSpace(string(valBytes))
		switch name {
		case "data_scope":
			dataScope = val
		case "space_id":
			spaceID = val
		case "folder_id":
			folderID = val
		}
	}
	if fileCount == 0 || dataScope == "" || spaceID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "files_data_scope_and_space_id_required"})
		return
	}
	if !scopeAllowed(identity.DataScopes, dataScope) {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}
	_ = mw.WriteField("tenant_id", identity.TenantID)
	_ = mw.WriteField("data_scope", dataScope)
	_ = mw.WriteField("space_id", spaceID)
	if folderID != "" {
		_ = mw.WriteField("folder_id", folderID)
	}
	_ = mw.WriteField("allowed_data_scopes", strings.Join(identity.DataScopes, ","))
	_ = mw.Close()

	reqID, traceID := correlationIDs(c)
	resp, err := h.ingestAgent.UploadBatch(c.Request.Context(), buf.Bytes(), mw.FormDataContentType(), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ingest_agent_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}
