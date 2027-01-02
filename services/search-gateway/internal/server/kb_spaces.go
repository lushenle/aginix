package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"aginix/search-gateway/internal/store"
)

func writeKnowledgeSpaceError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, store.ErrInvalidControlPlaneInput):
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_input"})
	case errors.Is(err, store.ErrControlPlaneForbidden):
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
	case errors.Is(err, store.ErrSpaceNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "space_not_found"})
	case errors.Is(err, store.ErrFolderNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "folder_not_found"})
	case errors.Is(err, store.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "document_not_found"})
	case errors.Is(err, store.ErrSpaceNotEmpty):
		c.JSON(http.StatusConflict, gin.H{"error": "space_not_empty"})
	case errors.Is(err, store.ErrDefaultSpaceProtected):
		c.JSON(http.StatusConflict, gin.H{"error": "default_space_protected"})
	case errors.Is(err, store.ErrFolderNotEmpty):
		c.JSON(http.StatusConflict, gin.H{"error": "folder_not_empty"})
	case errors.Is(err, store.ErrDuplicateName):
		c.JSON(http.StatusConflict, gin.H{"error": "duplicate_name"})
	case errors.Is(err, store.ErrSourceExternalIDConflict):
		c.JSON(http.StatusConflict, gin.H{"error": "source_external_id_conflict"})
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database_unavailable"})
	}
}

func (h *Handler) handleListKnowledgeSpaces(c *gin.Context) {
	if h.spaceStore == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "knowledge_spaces_not_supported"})
		return
	}
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	dataScope := strings.TrimSpace(c.Query("data_scope"))
	if dataScope != "" && allowedScopes != nil && !containsScope(allowedScopes, dataScope) {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}
	items, err := h.spaceStore.ListKnowledgeSpaces(c.Request.Context(), tenantID, dataScope, allowedScopes)
	if err != nil {
		writeKnowledgeSpaceError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

type createSpaceRequest struct {
	TenantID                 string `json:"tenant_id"`
	DataScope                string `json:"data_scope"`
	Name                     string `json:"name"`
	Description              string `json:"description"`
	DefaultSensitivity       string `json:"default_sensitivity"`
	DefaultChunkMaxChars     *int   `json:"default_chunk_max_chars"`
	DefaultChunkOverlapChars *int   `json:"default_chunk_overlap_chars"`
}

func (h *Handler) handleCreateKnowledgeSpace(c *gin.Context) {
	if h.spaceStore == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "knowledge_spaces_not_supported"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	raw, ok := h.readBoundedBody(c)
	if !ok {
		return
	}
	var req createSpaceRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	created, err := h.spaceStore.CreateKnowledgeSpace(c.Request.Context(), store.KnowledgeSpaceRecord{
		TenantID:                 req.TenantID,
		DataScope:                req.DataScope,
		Name:                     req.Name,
		Description:              req.Description,
		DefaultSensitivity:       req.DefaultSensitivity,
		DefaultChunkMaxChars:     req.DefaultChunkMaxChars,
		DefaultChunkOverlapChars: req.DefaultChunkOverlapChars,
	}, allowedScopes)
	if err != nil {
		writeKnowledgeSpaceError(c, err)
		return
	}
	c.JSON(http.StatusCreated, created)
}

type optionalInt struct {
	Set   bool
	Value *int
}

func (o *optionalInt) UnmarshalJSON(data []byte) error {
	o.Set = true
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		o.Value = nil
		return nil
	}
	var v int
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	o.Value = &v
	return nil
}

type updateSpaceRequest struct {
	TenantID                 string      `json:"tenant_id"`
	Name                     string      `json:"name"`
	Description              string      `json:"description"`
	DefaultSensitivity       string      `json:"default_sensitivity"`
	DefaultChunkMaxChars     optionalInt `json:"default_chunk_max_chars"`
	DefaultChunkOverlapChars optionalInt `json:"default_chunk_overlap_chars"`
}

func (h *Handler) handleUpdateKnowledgeSpace(c *gin.Context) {
	if h.spaceStore == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "knowledge_spaces_not_supported"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	raw, ok := h.readBoundedBody(c)
	if !ok {
		return
	}
	var req updateSpaceRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	tenantID := strings.TrimSpace(req.TenantID)
	if tenantID == "" {
		tenantID = strings.TrimSpace(c.Query("tenant_id"))
	}
	updated, err := h.spaceStore.UpdateKnowledgeSpace(c.Request.Context(), store.KnowledgeSpaceRecord{
		SpaceID:                  strings.TrimSpace(c.Param("space_id")),
		TenantID:                 tenantID,
		Name:                     req.Name,
		Description:              req.Description,
		DefaultSensitivity:       req.DefaultSensitivity,
		DefaultChunkMaxChars:     req.DefaultChunkMaxChars.Value,
		DefaultChunkOverlapChars: req.DefaultChunkOverlapChars.Value,
		ClearDefaultChunkMax:     req.DefaultChunkMaxChars.Set && req.DefaultChunkMaxChars.Value == nil,
		ClearDefaultChunkOverlap: req.DefaultChunkOverlapChars.Set && req.DefaultChunkOverlapChars.Value == nil,
	}, allowedScopes)
	if err != nil {
		writeKnowledgeSpaceError(c, err)
		return
	}
	c.JSON(http.StatusOK, updated)
}

func (h *Handler) handleDeleteKnowledgeSpace(c *gin.Context) {
	if h.spaceStore == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "knowledge_spaces_not_supported"})
		return
	}
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	spaceID := strings.TrimSpace(c.Param("space_id"))
	if err := h.spaceStore.DeleteKnowledgeSpace(c.Request.Context(), tenantID, spaceID, allowedScopes); err != nil {
		writeKnowledgeSpaceError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "deleted", "space_id": spaceID})
}

func (h *Handler) handleListKnowledgeFolders(c *gin.Context) {
	if h.spaceStore == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "knowledge_spaces_not_supported"})
		return
	}
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	items, err := h.spaceStore.ListKnowledgeFolders(c.Request.Context(), tenantID, strings.TrimSpace(c.Param("space_id")), allowedScopes)
	if err != nil {
		writeKnowledgeSpaceError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

type createFolderRequest struct {
	TenantID string  `json:"tenant_id"`
	ParentID *string `json:"parent_id"`
	Name     string  `json:"name"`
}

func (h *Handler) handleCreateKnowledgeFolder(c *gin.Context) {
	if h.spaceStore == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "knowledge_spaces_not_supported"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	raw, ok := h.readBoundedBody(c)
	if !ok {
		return
	}
	var req createFolderRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	tenantID := strings.TrimSpace(req.TenantID)
	if tenantID == "" {
		tenantID = strings.TrimSpace(c.Query("tenant_id"))
	}
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	created, err := h.spaceStore.CreateKnowledgeFolder(c.Request.Context(), tenantID, strings.TrimSpace(c.Param("space_id")), req.ParentID, req.Name, allowedScopes)
	if err != nil {
		writeKnowledgeSpaceError(c, err)
		return
	}
	c.JSON(http.StatusCreated, created)
}

type renameFolderRequest struct {
	TenantID string `json:"tenant_id"`
	Name     string `json:"name"`
}

func (h *Handler) handleRenameKnowledgeFolder(c *gin.Context) {
	if h.spaceStore == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "knowledge_spaces_not_supported"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	raw, ok := h.readBoundedBody(c)
	if !ok {
		return
	}
	var req renameFolderRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	tenantID := strings.TrimSpace(req.TenantID)
	if tenantID == "" {
		tenantID = strings.TrimSpace(c.Query("tenant_id"))
	}
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	updated, err := h.spaceStore.RenameKnowledgeFolder(c.Request.Context(), tenantID, strings.TrimSpace(c.Param("space_id")), strings.TrimSpace(c.Param("folder_id")), req.Name, allowedScopes)
	if err != nil {
		writeKnowledgeSpaceError(c, err)
		return
	}
	c.JSON(http.StatusOK, updated)
}

func (h *Handler) handleDeleteKnowledgeFolder(c *gin.Context) {
	if h.spaceStore == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "knowledge_spaces_not_supported"})
		return
	}
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	folderID := strings.TrimSpace(c.Param("folder_id"))
	if err := h.spaceStore.DeleteKnowledgeFolder(c.Request.Context(), tenantID, strings.TrimSpace(c.Param("space_id")), folderID, allowedScopes); err != nil {
		writeKnowledgeSpaceError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "deleted", "folder_id": folderID})
}

type ensureFolderPathRequest struct {
	TenantID string `json:"tenant_id"`
	Path     string `json:"path"`
}

func (h *Handler) handleEnsureKnowledgeFolderPath(c *gin.Context) {
	if h.spaceStore == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "knowledge_spaces_not_supported"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	raw, ok := h.readBoundedBody(c)
	if !ok {
		return
	}
	var req ensureFolderPathRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	tenantID := strings.TrimSpace(req.TenantID)
	if tenantID == "" {
		tenantID = strings.TrimSpace(c.Query("tenant_id"))
	}
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	leaf, err := h.spaceStore.EnsureFolderPath(c.Request.Context(), tenantID, strings.TrimSpace(c.Param("space_id")), req.Path, allowedScopes)
	if err != nil {
		writeKnowledgeSpaceError(c, err)
		return
	}
	c.JSON(http.StatusOK, leaf)
}

type moveDocumentLocationRequest struct {
	TenantID string  `json:"tenant_id"`
	SpaceID  string  `json:"space_id"`
	FolderID *string `json:"folder_id"`
}

func (h *Handler) handleMoveDocumentLocation(c *gin.Context) {
	if h.spaceStore == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "knowledge_spaces_not_supported"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	raw, ok := h.readBoundedBody(c)
	if !ok {
		return
	}
	var req moveDocumentLocationRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	tenantID := strings.TrimSpace(req.TenantID)
	if tenantID == "" {
		tenantID = strings.TrimSpace(c.Query("tenant_id"))
	}
	if tenantID == "" || strings.TrimSpace(req.SpaceID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_and_space_id_required"})
		return
	}
	docID := strings.TrimSpace(c.Param("id"))
	if err := h.spaceStore.MoveDocumentLocation(c.Request.Context(), docID, tenantID, req.SpaceID, req.FolderID, allowedScopes); err != nil {
		writeKnowledgeSpaceError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "moved", "id": docID, "space_id": strings.TrimSpace(req.SpaceID), "folder_id": req.FolderID})
}
