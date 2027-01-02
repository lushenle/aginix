package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"aginix/web-console/internal/proxy"
)

func (h *Handler) requireKnowledgeSpaceGateway(c *gin.Context) (proxy.KnowledgeSpaceGatewayClient, bool) {
	if h.gateway == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_not_configured"})
		return nil, false
	}
	ks, ok := h.gateway.(proxy.KnowledgeSpaceGatewayClient)
	if !ok {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "knowledge_spaces_not_supported"})
		return nil, false
	}
	return ks, true
}

func (h *Handler) forwardKnowledgeSpaceJSON(
	c *gin.Context,
	permission, method, gatewayPath string,
	extraQuery map[string]string,
	hasBody bool,
) {
	_, identity, ok := h.requireIdentityAndPermission(c, permission)
	if !ok {
		return
	}
	ks, ok := h.requireKnowledgeSpaceGateway(c)
	if !ok {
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
		raw, bodyOK := h.readBoundedBody(c, h.gateway.MaxKBBodyBytes())
		if !bodyOK {
			return
		}
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
			return
		}
		if providedScope, ok := payload["data_scope"].(string); ok && strings.TrimSpace(providedScope) != "" {
			if !scopeAllowed(identity.DataScopes, strings.TrimSpace(providedScope)) {
				c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
				return
			}
		}
		// Always bind tenant_id from the verified session identity.
		payload["tenant_id"] = identity.TenantID
		encoded, err := json.Marshal(payload)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "encode_failed"})
			return
		}
		forwardBody = encoded
	}

	reqID, traceID := correlationIDs(c)
	resp, err := ks.DoKnowledgeSpace(c.Request.Context(), method, gatewayPath, q.Encode(), forwardBody, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gateway_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleKBListSpaces(c *gin.Context) {
	extra := map[string]string{}
	if ds := strings.TrimSpace(c.Query("data_scope")); ds != "" {
		extra["data_scope"] = ds
	}
	h.forwardKnowledgeSpaceJSON(c, "documents:read", http.MethodGet, "/v1/spaces", extra, false)
}

func (h *Handler) handleKBCreateSpace(c *gin.Context) {
	h.forwardKnowledgeSpaceJSON(c, "documents:write", http.MethodPost, "/v1/spaces", nil, true)
}

func (h *Handler) handleKBUpdateSpace(c *gin.Context) {
	spaceID := strings.TrimSpace(c.Param("space_id"))
	if !proxy.IsValidAPIKeyID(spaceID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_space_id"})
		return
	}
	h.forwardKnowledgeSpaceJSON(c, "documents:write", http.MethodPatch, "/v1/spaces/"+url.PathEscape(spaceID), nil, true)
}

func (h *Handler) handleKBDeleteSpace(c *gin.Context) {
	spaceID := strings.TrimSpace(c.Param("space_id"))
	if !proxy.IsValidAPIKeyID(spaceID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_space_id"})
		return
	}
	h.forwardKnowledgeSpaceJSON(c, "documents:write", http.MethodDelete, "/v1/spaces/"+url.PathEscape(spaceID), nil, false)
}

func (h *Handler) handleKBListFolders(c *gin.Context) {
	spaceID := strings.TrimSpace(c.Param("space_id"))
	if !proxy.IsValidAPIKeyID(spaceID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_space_id"})
		return
	}
	h.forwardKnowledgeSpaceJSON(c, "documents:read", http.MethodGet, "/v1/spaces/"+url.PathEscape(spaceID)+"/folders", nil, false)
}

func (h *Handler) handleKBCreateFolder(c *gin.Context) {
	spaceID := strings.TrimSpace(c.Param("space_id"))
	if !proxy.IsValidAPIKeyID(spaceID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_space_id"})
		return
	}
	h.forwardKnowledgeSpaceJSON(c, "documents:write", http.MethodPost, "/v1/spaces/"+url.PathEscape(spaceID)+"/folders", nil, true)
}

func (h *Handler) handleKBRenameFolder(c *gin.Context) {
	spaceID := strings.TrimSpace(c.Param("space_id"))
	folderID := strings.TrimSpace(c.Param("folder_id"))
	if !proxy.IsValidAPIKeyID(spaceID) || !proxy.IsValidAPIKeyID(folderID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_identifier"})
		return
	}
	h.forwardKnowledgeSpaceJSON(c, "documents:write", http.MethodPatch, "/v1/spaces/"+url.PathEscape(spaceID)+"/folders/"+url.PathEscape(folderID), nil, true)
}

func (h *Handler) handleKBDeleteFolder(c *gin.Context) {
	spaceID := strings.TrimSpace(c.Param("space_id"))
	folderID := strings.TrimSpace(c.Param("folder_id"))
	if !proxy.IsValidAPIKeyID(spaceID) || !proxy.IsValidAPIKeyID(folderID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_identifier"})
		return
	}
	h.forwardKnowledgeSpaceJSON(c, "documents:write", http.MethodDelete, "/v1/spaces/"+url.PathEscape(spaceID)+"/folders/"+url.PathEscape(folderID), nil, false)
}

func (h *Handler) handleKBEnsureFolderPath(c *gin.Context) {
	spaceID := strings.TrimSpace(c.Param("space_id"))
	if !proxy.IsValidAPIKeyID(spaceID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_space_id"})
		return
	}
	h.forwardKnowledgeSpaceJSON(c, "documents:write", http.MethodPost, "/v1/spaces/"+url.PathEscape(spaceID)+"/folders/ensure-path", nil, true)
}

func (h *Handler) handleKBMoveDocumentLocation(c *gin.Context) {
	docID := strings.TrimSpace(c.Param("id"))
	if docID == "" || strings.ContainsAny(docID, "/\\") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_document_id"})
		return
	}
	h.forwardKnowledgeSpaceJSON(c, "documents:write", http.MethodPatch, "/v1/documents/"+url.PathEscape(docID)+"/location", nil, true)
}
