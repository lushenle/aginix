package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"aginix/web-console/internal/proxy"
)

const (
	maxKBBatchDocs        = 100
	maxKBUploadParts      = 32
	maxKBUploadFieldBytes = 64 * 1024
	kbUploadBodyOverhead  = 512 * 1024
)

func (h *Handler) requireIdentityAndPermission(
	c *gin.Context,
	requiredPermission string,
) (string, proxy.IdentityProjection, bool) {
	c.Header("Cache-Control", "no-store")
	token, _, ok := h.openSessionCookie(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return "", proxy.IdentityProjection{}, false
	}
	reqID, traceID := correlationIDs(c)
	proj, status, err := h.aginix.AuthMe(c.Request.Context(), token, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return "", proxy.IdentityProjection{}, false
	}
	if status == http.StatusUnauthorized {
		h.clearCookie(c, h.cfg.Auth.CookieName, "/", true)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return "", proxy.IdentityProjection{}, false
	}
	if status != http.StatusOK {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return "", proxy.IdentityProjection{}, false
	}
	if proj.TenantFingerprint != "" {
		c.Set("tenant_fp", proj.TenantFingerprint)
	}
	if requiredPermission != "" && !hasPermission(proj.Permissions, requiredPermission) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden", "required_permission": requiredPermission})
		return "", proxy.IdentityProjection{}, false
	}
	return token, proj, true
}

func hasPermission(perms []string, target string) bool {
	for _, p := range perms {
		if p == target {
			return true
		}
	}
	return false
}

func scopeAllowed(scopes []string, scope string) bool {
	for _, s := range scopes {
		if s == scope {
			return true
		}
	}
	return false
}

func randomAuditEventID() string {
	buf := make([]byte, 16)
	_, _ = io.ReadFull(rand.Reader, buf)
	return "evt-" + hex.EncodeToString(buf)
}

func (h *Handler) emitAdminAudit(
	ctx context.Context,
	identity proxy.IdentityProjection,
	kind, outcome, operation, reason, requestID, traceID string,
) bool {
	if h.gateway == nil || !h.gateway.AuditEnabled() {
		return true
	}
	var tenantFP, subjectFP, policyVer *string
	if identity.TenantFingerprint != "" {
		v := identity.TenantFingerprint
		tenantFP = &v
	}
	if identity.SubjectFingerprint != "" {
		v := identity.SubjectFingerprint
		subjectFP = &v
	}
	if identity.PolicyVersion != "" {
		v := identity.PolicyVersion
		policyVer = &v
	}
	auditCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	status, err := h.gateway.InsertAuditEvent(auditCtx, proxy.AuditEventPayload{
		EventID:            randomAuditEventID(),
		Kind:               kind,
		Outcome:            outcome,
		RequestID:          requestID,
		TraceID:            traceID,
		TenantFingerprint:  tenantFP,
		SubjectFingerprint: subjectFP,
		PolicyVersion:      policyVer,
		Operation:          operation,
		Reason:             reason,
	}, requestID, traceID)
	if err != nil || status != http.StatusOK {
		h.logger.Error(
			"admin_audit_emit_failed",
			"operation", operation,
			"request_id", requestID,
			"trace_id", traceID,
			"status", status,
		)
		return false
	}
	return true
}

func (h *Handler) handleKBListDocuments(c *gin.Context) {
	_, identity, ok := h.requireIdentityAndPermission(c, "documents:read")
	if !ok {
		return
	}
	if h.gateway == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_not_configured"})
		return
	}
	if len(identity.DataScopes) == 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}
	dataScope := strings.TrimSpace(c.Query("data_scope"))
	if dataScope != "" && !scopeAllowed(identity.DataScopes, dataScope) {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}
	q := url.Values{}
	q.Set("tenant_id", identity.TenantID)
	q.Set("data_scopes", strings.Join(identity.DataScopes, ","))
	if dataScope != "" {
		q.Set("data_scope", dataScope)
	}
	for _, key := range []string{"space_id", "folder_id", "include_subfolders", "source_id", "sensitivity", "q", "cursor", "offset", "limit"} {
		if val := strings.TrimSpace(c.Query(key)); val != "" {
			q.Set(key, val)
		}
	}
	reqID, traceID := correlationIDs(c)
	resp, err := h.gateway.ListDocuments(c.Request.Context(), q.Encode(), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleKBGetDocument(c *gin.Context) {
	_, identity, ok := h.requireIdentityAndPermission(c, "documents:read")
	if !ok {
		return
	}
	if h.gateway == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_not_configured"})
		return
	}
	if len(identity.DataScopes) == 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}
	docID := strings.TrimSpace(c.Param("id"))
	if docID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_document_id"})
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := h.gateway.GetDocument(c.Request.Context(), docID, identity.TenantID, identity.DataScopes, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_unavailable"})
		return
	}
	if resp.Status == http.StatusOK {
		var envelope struct {
			DataScope string `json:"data_scope"`
		}
		if json.Unmarshal(resp.Body, &envelope) == nil &&
			envelope.DataScope != "" &&
			!scopeAllowed(identity.DataScopes, envelope.DataScope) {
			c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
			return
		}
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleKBListDocumentChunks(c *gin.Context) {
	_, identity, ok := h.requireIdentityAndPermission(c, "documents:read")
	if !ok {
		return
	}
	if h.gateway == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_not_configured"})
		return
	}
	if len(identity.DataScopes) == 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}
	docID := strings.TrimSpace(c.Param("id"))
	if docID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_document_id"})
		return
	}
	limit := 20
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_limit"})
			return
		}
		limit = parsed
	}
	offset := 0
	if raw := strings.TrimSpace(c.Query("offset")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_offset"})
			return
		}
		offset = parsed
	}
	reqID, traceID := correlationIDs(c)
	resp, err := h.gateway.ListDocumentChunks(c.Request.Context(), docID, identity.TenantID, identity.DataScopes, limit, offset, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleKBStats(c *gin.Context) {
	_, identity, ok := h.requireIdentityAndPermission(c, "documents:read")
	if !ok {
		return
	}
	if h.gateway == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_not_configured"})
		return
	}
	if len(identity.DataScopes) == 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := h.gateway.DocumentStats(c.Request.Context(), identity.TenantID, identity.DataScopes, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

type kbDocumentInput struct {
	ID           string         `json:"id"`
	TenantID     string         `json:"tenant_id,omitempty"`
	DataScope    string         `json:"data_scope"`
	SpaceID      string         `json:"space_id,omitempty"`
	FolderID     *string        `json:"folder_id,omitempty"`
	SourceID     *string        `json:"source_id,omitempty"`
	ExternalID   *string        `json:"external_id,omitempty"`
	SourceURL    *string        `json:"source_url,omitempty"`
	Title        string         `json:"title"`
	Content      string         `json:"content"`
	Sensitivity  string         `json:"sensitivity,omitempty"`
	Metadata     map[string]any `json:"metadata,omitempty"`
	IndexVersion string         `json:"index_version,omitempty"`
}

func parseKBDocuments(raw []byte) ([]kbDocumentInput, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty_body")
	}
	if trimmed[0] == '[' {
		var docs []kbDocumentInput
		if err := json.Unmarshal(trimmed, &docs); err != nil {
			return nil, errors.New("invalid_json")
		}
		return docs, nil
	}
	var wrapper struct {
		Documents []kbDocumentInput `json:"documents"`
	}
	if err := json.Unmarshal(trimmed, &wrapper); err == nil && wrapper.Documents != nil {
		return wrapper.Documents, nil
	}
	var single kbDocumentInput
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, errors.New("invalid_json")
	}
	return []kbDocumentInput{single}, nil
}

func (h *Handler) handleKBUpsertDocuments(c *gin.Context) {
	_, identity, ok := h.requireIdentityAndPermission(c, "documents:write")
	if !ok {
		return
	}
	if h.gateway == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_not_configured"})
		return
	}
	if len(identity.DataScopes) == 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}
	raw, ok := h.readBoundedBody(c, h.gateway.MaxKBBodyBytes())
	if !ok {
		return
	}
	docs, err := parseKBDocuments(raw)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if len(docs) == 0 || len(docs) > maxKBBatchDocs {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_batch_size"})
		return
	}
	for i := range docs {
		// Reject explicit cross-tenant spoofing and force tenant_id to the verified identity.
		if provided := strings.TrimSpace(docs[i].TenantID); provided != "" && provided != identity.TenantID {
			c.JSON(http.StatusForbidden, gin.H{"error": "cross_tenant_write_forbidden"})
			return
		}
		docs[i].TenantID = identity.TenantID
		scope := strings.TrimSpace(docs[i].DataScope)
		if scope == "" || !scopeAllowed(identity.DataScopes, scope) {
			c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
			return
		}
		docs[i].DataScope = scope
	}

	// Pre-flight audit availability check before mutating PostgreSQL when audit is configured.
	if h.gateway.AuditEnabled() && !h.gateway.Readyz(c.Request.Context()) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "audit_unavailable"})
		return
	}

	sanitized, err := json.Marshal(gin.H{
		"documents":           docs,
		"allowed_data_scopes": identity.DataScopes,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "marshal_failed"})
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := h.gateway.UpsertDocuments(c.Request.Context(), sanitized, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_unavailable"})
		return
	}
	if resp.Status == http.StatusConflict {
		_ = h.emitAdminAudit(c.Request.Context(), identity, "denial", "denied", "kb.documents.upsert", "document_id_conflict", reqID, traceID)
		writeRawJSON(c, resp)
		return
	}
	if resp.Status != http.StatusOK {
		writeRawJSON(c, resp)
		return
	}
	auditOK := h.emitAdminAudit(c.Request.Context(), identity, "mutation", "succeeded", "kb.documents.upsert", "documents_upserted", reqID, traceID)
	if !auditOK {
		var payload map[string]any
		if json.Unmarshal(resp.Body, &payload) == nil {
			payload["audit_warning"] = true
			c.JSON(http.StatusOK, payload)
			return
		}
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleKBUploadDocument(c *gin.Context) {
	_, identity, ok := h.requireIdentityAndPermission(c, "documents:write")
	if !ok {
		return
	}
	if h.gateway == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_not_configured"})
		return
	}
	if len(identity.DataScopes) == 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}

	maxUploadBytes := h.gateway.MaxKBUploadBytes()
	if maxUploadBytes <= 0 {
		maxUploadBytes = 12 * 1024 * 1024
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxUploadBytes+kbUploadBodyOverhead)
	mr, err := c.Request.MultipartReader()
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file_too_large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_multipart"})
		return
	}

	var (
		filename        string
		fileBytes       []byte
		hasFile         bool
		providedTenant  string
		dataScope       string
		spaceID         string
		folderID        string
		sourceURL       string
		docID           string
		title           string
		sensitivity     string
		metadataRaw     string
		indexVersion    string
		chunkMaxRaw     string
		chunkOverlapRaw string
		partsCount      int
	)

	for {
		part, nextErr := mr.NextPart()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(nextErr, &maxErr) {
				c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file_too_large"})
				return
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_multipart"})
			return
		}
		partsCount++
		if partsCount > maxKBUploadParts {
			_ = part.Close()
			c.JSON(http.StatusBadRequest, gin.H{"error": "too_many_form_parts"})
			return
		}

		fieldName := part.FormName()
		if fieldName == "file" {
			if hasFile {
				_ = part.Close()
				c.JSON(http.StatusBadRequest, gin.H{"error": "multiple_files_not_supported"})
				return
			}
			filename = filepath.Base(strings.TrimSpace(part.FileName()))
			raw, readErr := io.ReadAll(io.LimitReader(part, maxUploadBytes+1))
			_ = part.Close()
			if readErr != nil {
				var maxErr *http.MaxBytesError
				if errors.As(readErr, &maxErr) {
					c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file_too_large"})
					return
				}
				c.JSON(http.StatusBadRequest, gin.H{"error": "file_read_failed"})
				return
			}
			if int64(len(raw)) > maxUploadBytes {
				c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file_too_large"})
				return
			}
			fileBytes = raw
			hasFile = true
			continue
		}

		valBytes, readErr := io.ReadAll(io.LimitReader(part, maxKBUploadFieldBytes+1))
		_ = part.Close()
		if readErr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(readErr, &maxErr) {
				c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file_too_large"})
				return
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_multipart"})
			return
		}
		if int64(len(valBytes)) > maxKBUploadFieldBytes {
			c.JSON(http.StatusBadRequest, gin.H{"error": "form_field_too_large"})
			return
		}
		val := strings.TrimSpace(string(valBytes))
		switch fieldName {
		case "tenant_id":
			providedTenant = val
		case "data_scope":
			dataScope = val
		case "space_id":
			spaceID = val
		case "folder_id":
			folderID = val
		case "source_url":
			sourceURL = val
		case "id":
			docID = val
		case "title":
			title = val
		case "sensitivity":
			sensitivity = val
		case "metadata":
			metadataRaw = val
		case "index_version":
			indexVersion = val
		case "chunk_max_chars":
			chunkMaxRaw = val
		case "chunk_overlap_chars":
			chunkOverlapRaw = val
		}
	}

	if !hasFile || filename == "" || filename == "." || filename == "/" || len(fileBytes) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "file_required"})
		return
	}
	if providedTenant != "" && providedTenant != identity.TenantID {
		c.JSON(http.StatusForbidden, gin.H{"error": "cross_tenant_write_forbidden"})
		return
	}
	if dataScope == "" || !scopeAllowed(identity.DataScopes, dataScope) {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}

	var parsedChunkMax, parsedChunkOverlap int
	hasChunkMax := chunkMaxRaw != ""
	hasChunkOverlap := chunkOverlapRaw != ""
	if hasChunkMax {
		n, err := strconv.Atoi(chunkMaxRaw)
		if err != nil || n < 100 || n > 4000 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_chunk_max_chars"})
			return
		}
		parsedChunkMax = n
	}
	if hasChunkOverlap {
		n, err := strconv.Atoi(chunkOverlapRaw)
		if err != nil || n < 0 || n > 1000 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_chunk_overlap_chars"})
			return
		}
		parsedChunkOverlap = n
	}
	if hasChunkMax && hasChunkOverlap && parsedChunkOverlap >= parsedChunkMax {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_chunk_overlap_chars"})
		return
	}

	reqID, traceID := correlationIDs(c)
	// Fail-closed pre-write audit before forwarding file upload to search-gateway.
	if h.gateway.AuditEnabled() {
		if !h.emitAdminAudit(c.Request.Context(), identity, "mutation", "allowed", "kb.documents.upload", "upload_attempt", reqID, traceID) {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "audit_unavailable"})
			return
		}
	}

	var sanitized bytes.Buffer
	mw := multipart.NewWriter(&sanitized)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "multipart_encode_failed"})
		return
	}
	if _, err := fw.Write(fileBytes); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "multipart_encode_failed"})
		return
	}
	fields := map[string]string{
		"tenant_id":           identity.TenantID,
		"data_scope":          dataScope,
		"allowed_data_scopes": strings.Join(identity.DataScopes, ","),
	}
	if docID != "" {
		fields["id"] = docID
	}
	if spaceID != "" {
		fields["space_id"] = spaceID
	}
	if folderID != "" {
		fields["folder_id"] = folderID
	}
	if sourceURL != "" {
		fields["source_url"] = sourceURL
	}
	if title != "" {
		fields["title"] = title
	}
	if sensitivity != "" {
		fields["sensitivity"] = sensitivity
	}
	if metadataRaw != "" {
		fields["metadata"] = metadataRaw
	}
	if indexVersion != "" {
		fields["index_version"] = indexVersion
	}
	if chunkMaxRaw != "" {
		fields["chunk_max_chars"] = chunkMaxRaw
	}
	if chunkOverlapRaw != "" {
		fields["chunk_overlap_chars"] = chunkOverlapRaw
	}
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "multipart_encode_failed"})
			return
		}
	}
	if err := mw.Close(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "multipart_encode_failed"})
		return
	}

	resp, err := h.gateway.UploadDocument(c.Request.Context(), sanitized.Bytes(), mw.FormDataContentType(), identity.DataScopes, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_unavailable"})
		return
	}
	if resp.Status == http.StatusConflict {
		_ = h.emitAdminAudit(c.Request.Context(), identity, "denial", "denied", "kb.documents.upload", "document_id_conflict", reqID, traceID)
		writeRawJSON(c, resp)
		return
	}
	if resp.Status != http.StatusOK {
		writeRawJSON(c, resp)
		return
	}
	auditOK := h.emitAdminAudit(c.Request.Context(), identity, "mutation", "succeeded", "kb.documents.upload", "document_uploaded", reqID, traceID)
	if !auditOK {
		var payload map[string]any
		if json.Unmarshal(resp.Body, &payload) == nil {
			payload["audit_warning"] = true
			c.JSON(http.StatusOK, payload)
			return
		}
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleKBDeleteDocument(c *gin.Context) {
	_, identity, ok := h.requireIdentityAndPermission(c, "documents:delete")
	if !ok {
		return
	}
	if h.gateway == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_not_configured"})
		return
	}
	if len(identity.DataScopes) == 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}
	docID := strings.TrimSpace(c.Param("id"))
	if docID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_document_id"})
		return
	}
	if h.gateway.AuditEnabled() && !h.gateway.Readyz(c.Request.Context()) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "audit_unavailable"})
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := h.gateway.DeleteDocument(c.Request.Context(), docID, identity.TenantID, identity.DataScopes, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_unavailable"})
		return
	}
	if resp.Status != http.StatusOK {
		writeRawJSON(c, resp)
		return
	}
	auditOK := h.emitAdminAudit(c.Request.Context(), identity, "mutation", "succeeded", "kb.documents.delete", "document_deleted", reqID, traceID)
	if !auditOK {
		var payload map[string]any
		if json.Unmarshal(resp.Body, &payload) == nil {
			payload["audit_warning"] = true
			c.JSON(http.StatusOK, payload)
			return
		}
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleAuditEvents(c *gin.Context) {
	_, identity, ok := h.requireIdentityAndPermission(c, "audit:read")
	if !ok {
		return
	}
	if h.gateway == nil || !h.gateway.AuditEnabled() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "audit_not_configured"})
		return
	}
	q := url.Values{}
	// Tenant admins without ops:read are strictly locked to their authoritative tenant_fingerprint.
	if hasPermission(identity.Permissions, "ops:read") {
		if fp := strings.TrimSpace(c.Query("tenant_fingerprint")); fp != "" {
			q.Set("tenant_fingerprint", fp)
		}
	} else {
		if identity.TenantFingerprint == "" {
			c.JSON(http.StatusForbidden, gin.H{"error": "tenant_fingerprint_missing"})
			return
		}
		q.Set("tenant_fingerprint", identity.TenantFingerprint)
	}
	for _, key := range []string{"from", "to", "request_id", "trace_id", "kind", "outcome", "cursor", "offset", "limit"} {
		if val := strings.TrimSpace(c.Query(key)); val != "" {
			q.Set(key, val)
		}
	}
	reqID, traceID := correlationIDs(c)
	resp, err := h.gateway.ListAuditEvents(c.Request.Context(), q.Encode(), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleQuotaStatus(c *gin.Context) {
	token, _, ok := h.requireIdentityAndPermission(c, "quota:read")
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := h.aginix.AdminQuota(c.Request.Context(), token, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleQuotaUsage(c *gin.Context) {
	_, identity, ok := h.requireIdentityAndPermission(c, "quota:read")
	if !ok {
		return
	}
	tenantID := strings.TrimSpace(identity.TenantID)
	if tenantID == "" {
		c.JSON(http.StatusForbidden, gin.H{"error": "tenant_required"})
		return
	}
	cp, ok := h.controlPlaneClient(c)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	// Security invariant: always force tenant_id from the verified session identity,
	// never trusting client-supplied tenant_id query parameters.
	resp, err := cp.UsageSummary(
		c.Request.Context(),
		tenantID,
		strings.TrimSpace(c.Query("from")),
		strings.TrimSpace(c.Query("to")),
		reqID,
		traceID,
	)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func writeRawJSON(c *gin.Context, resp proxy.RawResponse) {
	ct := resp.ContentType
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	c.Data(resp.Status, ct, resp.Body)
}
