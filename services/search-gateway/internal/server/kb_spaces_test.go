package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"aginix/search-gateway/internal/server"
	"aginix/search-gateway/internal/store"
)

type fakeSpaceEnabledStore struct {
	*fakeStore
	mu           sync.Mutex
	spaces       map[string]store.KnowledgeSpaceRecord
	folders      map[string]store.KnowledgeFolderRecord
	docs         map[string]store.UpsertDocument
	lastQuery    store.QueryParams
	lastList     store.DocumentListParams
	movedHistory []string
}

func newFakeSpaceEnabledStore() *fakeSpaceEnabledStore {
	return &fakeSpaceEnabledStore{
		fakeStore: &fakeStore{healthy: true},
		spaces: map[string]store.KnowledgeSpaceRecord{
			"sp_def_t1_docs": {
				SpaceID:            "sp_def_t1_docs",
				TenantID:           "t1",
				DataScope:          "docs",
				Name:               "Default",
				IsDefault:          true,
				DefaultSensitivity: "internal",
				Revision:           1,
			},
		},
		folders: map[string]store.KnowledgeFolderRecord{},
		docs:    map[string]store.UpsertDocument{},
	}
}

func (f *fakeSpaceEnabledStore) Query(_ context.Context, params store.QueryParams) (store.RetrievalPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if params.FolderPathPrefix != "" {
		if _, _, err := store.NormalizeFolderPath(params.FolderPathPrefix); err != nil {
			return store.RetrievalPage{}, err
		}
	}
	f.lastQuery = params
	srcURL := "https://github.com/lushenle/aginix/blob/master/README.md"
	fldID := "fld_1"
	return store.RetrievalPage{
		Backend:      "pgvector-search",
		IndexVersion: "pgvector-v1",
		Hits: []store.SearchHit{
			{
				Document: store.DocumentRecord{
					ID:          "doc-1",
					Title:       "Backend Guide",
					Content:     "Postgres tuning",
					Sensitivity: "internal",
					SpaceID:     "sp_def_t1_docs",
					FolderID:    &fldID,
					SourceURL:   &srcURL,
					Metadata:    map[string]string{"source": "github"},
				},
				Score:        0.95,
				MatchedQuery: params.Query,
				Provenance:   store.HitProvenance{Backend: "pgvector-search", IndexVersion: "pgvector-v1"},
			},
		},
	}, nil
}

func (f *fakeSpaceEnabledStore) ListDocuments(_ context.Context, params store.DocumentListParams) (store.DocumentPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastList = params
	return store.DocumentPage{Items: []store.DocumentSummary{}}, nil
}

func (f *fakeSpaceEnabledStore) UpsertBatch(_ context.Context, docs []store.UpsertDocument, _ []string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := make([]string, 0, len(docs))
	for _, d := range docs {
		if d.SourceID != nil && d.ExternalID != nil {
			for existingID, existing := range f.docs {
				if existing.TenantID == d.TenantID &&
					existing.SourceID != nil && *existing.SourceID == *d.SourceID &&
					existing.ExternalID != nil && *existing.ExternalID == *d.ExternalID {
					if d.ID != "" && d.ID != existingID {
						return nil, store.ErrSourceExternalIDConflict
					}
					d.ID = existingID
					break
				}
			}
		}
		if d.ID == "" {
			d.ID = fmt.Sprintf("doc_auto_%d", len(f.docs)+1)
		}
		if d.SpaceID == "" {
			d.SpaceID = "sp_def_t1_docs"
		}
		f.docs[d.ID] = d
		ids = append(ids, d.ID)
	}
	return ids, nil
}

func (f *fakeSpaceEnabledStore) ListKnowledgeSpaces(_ context.Context, tenantID, dataScope string, allowedScopes []string) ([]store.KnowledgeSpaceRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []store.KnowledgeSpaceRecord{}
	for _, sp := range f.spaces {
		if sp.TenantID != tenantID {
			continue
		}
		if dataScope != "" && sp.DataScope != dataScope {
			continue
		}
		if allowedScopes != nil && !sliceContains(allowedScopes, sp.DataScope) {
			continue
		}
		out = append(out, sp)
	}
	return out, nil
}

func (f *fakeSpaceEnabledStore) GetKnowledgeSpace(_ context.Context, tenantID, spaceID string, allowedScopes []string) (store.KnowledgeSpaceRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sp, ok := f.spaces[spaceID]
	if !ok || sp.TenantID != tenantID {
		return store.KnowledgeSpaceRecord{}, store.ErrSpaceNotFound
	}
	if allowedScopes != nil && !sliceContains(allowedScopes, sp.DataScope) {
		return store.KnowledgeSpaceRecord{}, store.ErrSpaceNotFound
	}
	return sp, nil
}

func (f *fakeSpaceEnabledStore) CreateKnowledgeSpace(_ context.Context, rec store.KnowledgeSpaceRecord, allowedScopes []string) (store.KnowledgeSpaceRecord, error) {
	validated, err := store.ValidateKnowledgeSpaceInput(rec)
	if err != nil {
		return store.KnowledgeSpaceRecord{}, err
	}
	if allowedScopes != nil && !sliceContains(allowedScopes, validated.DataScope) {
		return store.KnowledgeSpaceRecord{}, store.ErrControlPlaneForbidden
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, sp := range f.spaces {
		if sp.TenantID == validated.TenantID && sp.DataScope == validated.DataScope && sp.Name == validated.Name {
			return store.KnowledgeSpaceRecord{}, store.ErrDuplicateName
		}
	}
	validated.SpaceID = fmt.Sprintf("sp_%d", len(f.spaces)+1)
	validated.Revision = 1
	f.spaces[validated.SpaceID] = validated
	return validated, nil
}

func (f *fakeSpaceEnabledStore) UpdateKnowledgeSpace(_ context.Context, rec store.KnowledgeSpaceRecord, allowedScopes []string) (store.KnowledgeSpaceRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	existing, ok := f.spaces[rec.SpaceID]
	if !ok || existing.TenantID != rec.TenantID {
		return store.KnowledgeSpaceRecord{}, store.ErrSpaceNotFound
	}
	if allowedScopes != nil && !sliceContains(allowedScopes, existing.DataScope) {
		return store.KnowledgeSpaceRecord{}, store.ErrControlPlaneForbidden
	}
	rec.DataScope = existing.DataScope
	validated, err := store.ValidateKnowledgeSpaceInput(rec)
	if err != nil {
		return store.KnowledgeSpaceRecord{}, err
	}
	validated.SpaceID = existing.SpaceID
	validated.IsDefault = existing.IsDefault
	validated.Revision = existing.Revision + 1
	f.spaces[existing.SpaceID] = validated
	return validated, nil
}

func (f *fakeSpaceEnabledStore) DeleteKnowledgeSpace(_ context.Context, tenantID, spaceID string, allowedScopes []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	sp, ok := f.spaces[spaceID]
	if !ok || sp.TenantID != tenantID {
		return store.ErrSpaceNotFound
	}
	if allowedScopes != nil && !sliceContains(allowedScopes, sp.DataScope) {
		return store.ErrControlPlaneForbidden
	}
	if sp.IsDefault {
		return store.ErrDefaultSpaceProtected
	}
	for _, d := range f.docs {
		if d.TenantID == tenantID && d.SpaceID == spaceID {
			return store.ErrSpaceNotEmpty
		}
	}
	for _, fld := range f.folders {
		if fld.TenantID == tenantID && fld.SpaceID == spaceID {
			return store.ErrSpaceNotEmpty
		}
	}
	delete(f.spaces, spaceID)
	return nil
}

func (f *fakeSpaceEnabledStore) ListKnowledgeFolders(_ context.Context, tenantID, spaceID string, allowedScopes []string) ([]store.KnowledgeFolderRecord, error) {
	if _, err := f.GetKnowledgeSpace(context.Background(), tenantID, spaceID, allowedScopes); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []store.KnowledgeFolderRecord{}
	for _, fld := range f.folders {
		if fld.TenantID == tenantID && fld.SpaceID == spaceID {
			out = append(out, fld)
		}
	}
	return out, nil
}

func (f *fakeSpaceEnabledStore) CreateKnowledgeFolder(_ context.Context, tenantID, spaceID string, parentID *string, name string, allowedScopes []string) (store.KnowledgeFolderRecord, error) {
	cleanName, err := store.ValidateFolderName(name)
	if err != nil {
		return store.KnowledgeFolderRecord{}, err
	}
	if _, err := f.GetKnowledgeSpace(context.Background(), tenantID, spaceID, allowedScopes); err != nil {
		return store.KnowledgeFolderRecord{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	depth := 1
	fullPath := "/" + cleanName
	if parentID != nil && *parentID != "" {
		parent, ok := f.folders[*parentID]
		if !ok || parent.TenantID != tenantID || parent.SpaceID != spaceID {
			return store.KnowledgeFolderRecord{}, store.ErrFolderNotFound
		}
		depth = parent.Depth + 1
		if depth > 5 {
			return store.KnowledgeFolderRecord{}, store.ErrInvalidControlPlaneInput
		}
		fullPath = parent.Path + "/" + cleanName
	}
	rec := store.KnowledgeFolderRecord{
		FolderID: fmt.Sprintf("fld_%d", len(f.folders)+1),
		TenantID: tenantID,
		SpaceID:  spaceID,
		ParentID: parentID,
		Name:     cleanName,
		Path:     fullPath,
		Depth:    depth,
	}
	f.folders[rec.FolderID] = rec
	return rec, nil
}

func (f *fakeSpaceEnabledStore) RenameKnowledgeFolder(_ context.Context, tenantID, spaceID, folderID, newName string, allowedScopes []string) (store.KnowledgeFolderRecord, error) {
	cleanName, err := store.ValidateFolderName(newName)
	if err != nil {
		return store.KnowledgeFolderRecord{}, err
	}
	if _, err := f.GetKnowledgeSpace(context.Background(), tenantID, spaceID, allowedScopes); err != nil {
		return store.KnowledgeFolderRecord{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.folders[folderID]
	if !ok || cur.TenantID != tenantID || cur.SpaceID != spaceID {
		return store.KnowledgeFolderRecord{}, store.ErrFolderNotFound
	}
	oldPrefix := cur.Path
	parentPrefix := ""
	if idx := strings.LastIndex(oldPrefix, "/"); idx > 0 {
		parentPrefix = oldPrefix[:idx]
	}
	newPath := parentPrefix + "/" + cleanName
	cur.Name = cleanName
	cur.Path = newPath
	f.folders[folderID] = cur
	for id, child := range f.folders {
		if child.TenantID == tenantID && child.SpaceID == spaceID && strings.HasPrefix(child.Path, oldPrefix+"/") {
			child.Path = newPath + child.Path[len(oldPrefix):]
			f.folders[id] = child
		}
	}
	return cur, nil
}

func (f *fakeSpaceEnabledStore) DeleteKnowledgeFolder(_ context.Context, tenantID, spaceID, folderID string, allowedScopes []string) error {
	if _, err := f.GetKnowledgeSpace(context.Background(), tenantID, spaceID, allowedScopes); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.folders[folderID]; !ok {
		return store.ErrFolderNotFound
	}
	for _, child := range f.folders {
		if child.ParentID != nil && *child.ParentID == folderID {
			return store.ErrFolderNotEmpty
		}
	}
	for _, d := range f.docs {
		if d.FolderID != nil && *d.FolderID == folderID {
			return store.ErrFolderNotEmpty
		}
	}
	delete(f.folders, folderID)
	return nil
}

func (f *fakeSpaceEnabledStore) EnsureFolderPath(_ context.Context, tenantID, spaceID, rawPath string, allowedScopes []string) (store.KnowledgeFolderRecord, error) {
	segs, _, err := store.NormalizeFolderPath(rawPath)
	if err != nil {
		return store.KnowledgeFolderRecord{}, err
	}
	if _, err := f.GetKnowledgeSpace(context.Background(), tenantID, spaceID, allowedScopes); err != nil {
		return store.KnowledgeFolderRecord{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var parentID *string
	curPath := ""
	var last store.KnowledgeFolderRecord
	for i, seg := range segs {
		curPath += "/" + seg
		found := false
		for _, existing := range f.folders {
			if existing.TenantID == tenantID && existing.SpaceID == spaceID && existing.Path == curPath {
				last = existing
				found = true
				break
			}
		}
		if !found {
			last = store.KnowledgeFolderRecord{
				FolderID: fmt.Sprintf("fld_%d", len(f.folders)+1),
				TenantID: tenantID,
				SpaceID:  spaceID,
				ParentID: parentID,
				Name:     seg,
				Path:     curPath,
				Depth:    i + 1,
			}
			f.folders[last.FolderID] = last
		}
		pid := last.FolderID
		parentID = &pid
	}
	return last, nil
}

func (f *fakeSpaceEnabledStore) MoveDocumentLocation(_ context.Context, docID, tenantID, targetSpaceID string, targetFolderID *string, allowedScopes []string) error {
	sp, err := f.GetKnowledgeSpace(context.Background(), tenantID, targetSpaceID, allowedScopes)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.docs[docID]
	if !ok || d.TenantID != tenantID {
		return store.ErrNotFound
	}
	d.SpaceID = sp.SpaceID
	d.DataScope = sp.DataScope
	d.FolderID = targetFolderID
	f.docs[docID] = d
	f.movedHistory = append(f.movedHistory, docID+"->"+sp.SpaceID)
	return nil
}

func sliceContains(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}

func TestKnowledgeSpaceTenantAndScopeIsolation(t *testing.T) {
	st := newFakeSpaceEnabledStore()
	cfg := testConfig()
	router := server.NewRouter(cfg, st, &fakeEmbedder{}, discardLogger())

	// Allowed scope succeeds.
	req := httptest.NewRequest(http.MethodPost, "/v1/spaces?data_scopes=docs", strings.NewReader(`{"tenant_id":"t1","data_scope":"docs","name":"Backend"}`))
	req.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	// Disallowed scope rejected with 403.
	reqForbidden := httptest.NewRequest(http.MethodPost, "/v1/spaces?data_scopes=docs", strings.NewReader(`{"tenant_id":"t1","data_scope":"finance","name":"Secrets"}`))
	reqForbidden.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	wForbidden := httptest.NewRecorder()
	router.ServeHTTP(wForbidden, reqForbidden)
	if wForbidden.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed scope, got %d: %s", wForbidden.Code, wForbidden.Body.String())
	}

	// Cross-tenant folder listing returns 404 (no existence leak).
	reqCross := httptest.NewRequest(http.MethodGet, "/v1/spaces/sp_def_t1_docs/folders?tenant_id=t2", nil)
	reqCross.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	wCross := httptest.NewRecorder()
	router.ServeHTTP(wCross, reqCross)
	if wCross.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant space access, got %d", wCross.Code)
	}
}

func TestDeleteNonEmptyOrDefaultKnowledgeSpaceRejected(t *testing.T) {
	st := newFakeSpaceEnabledStore()
	cfg := testConfig()
	router := server.NewRouter(cfg, st, &fakeEmbedder{}, discardLogger())

	// Default space cannot be deleted.
	reqDef := httptest.NewRequest(http.MethodDelete, "/v1/spaces/sp_def_t1_docs?tenant_id=t1", nil)
	reqDef.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	wDef := httptest.NewRecorder()
	router.ServeHTTP(wDef, reqDef)
	if wDef.Code != http.StatusConflict || !strings.Contains(wDef.Body.String(), "default_space_protected") {
		t.Fatalf("expected 409 default_space_protected, got %d: %s", wDef.Code, wDef.Body.String())
	}

	// Non-empty custom space cannot be deleted.
	sp, err := st.CreateKnowledgeSpace(context.Background(), store.KnowledgeSpaceRecord{TenantID: "t1", DataScope: "docs", Name: "Ops"}, nil)
	if err != nil {
		t.Fatalf("create space: %v", err)
	}
	st.docs["d1"] = store.UpsertDocument{ID: "d1", TenantID: "t1", DataScope: "docs", SpaceID: sp.SpaceID}
	reqNonEmpty := httptest.NewRequest(http.MethodDelete, "/v1/spaces/"+sp.SpaceID+"?tenant_id=t1", nil)
	reqNonEmpty.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	wNonEmpty := httptest.NewRecorder()
	router.ServeHTTP(wNonEmpty, reqNonEmpty)
	if wNonEmpty.Code != http.StatusConflict || !strings.Contains(wNonEmpty.Body.String(), "space_not_empty") {
		t.Fatalf("expected 409 space_not_empty, got %d: %s", wNonEmpty.Code, wNonEmpty.Body.String())
	}
}

func TestRenameFolderCascadesPathAndDeleteNonEmptyRejected(t *testing.T) {
	st := newFakeSpaceEnabledStore()
	cfg := testConfig()
	router := server.NewRouter(cfg, st, &fakeEmbedder{}, discardLogger())

	parent, _ := st.CreateKnowledgeFolder(context.Background(), "t1", "sp_def_t1_docs", nil, "backend", nil)
	child, _ := st.CreateKnowledgeFolder(context.Background(), "t1", "sp_def_t1_docs", &parent.FolderID, "postgres", nil)

	// Delete parent with child fails with 409 folder_not_empty.
	reqDel := httptest.NewRequest(http.MethodDelete, "/v1/spaces/sp_def_t1_docs/folders/"+parent.FolderID+"?tenant_id=t1", nil)
	reqDel.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	wDel := httptest.NewRecorder()
	router.ServeHTTP(wDel, reqDel)
	if wDel.Code != http.StatusConflict || !strings.Contains(wDel.Body.String(), "folder_not_empty") {
		t.Fatalf("expected 409 folder_not_empty, got %d: %s", wDel.Code, wDel.Body.String())
	}

	// Rename parent cascades child path.
	reqRen := httptest.NewRequest(http.MethodPatch, "/v1/spaces/sp_def_t1_docs/folders/"+parent.FolderID, strings.NewReader(`{"tenant_id":"t1","name":"platform"}`))
	reqRen.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	wRen := httptest.NewRecorder()
	router.ServeHTTP(wRen, reqRen)
	if wRen.Code != http.StatusOK {
		t.Fatalf("expected 200 rename, got %d: %s", wRen.Code, wRen.Body.String())
	}
	if got := st.folders[child.FolderID].Path; got != "/platform/postgres" {
		t.Fatalf("expected cascaded child path /platform/postgres, got %q", got)
	}
}

func TestEnsureFolderPathIdempotentAndDepthBounded(t *testing.T) {
	st := newFakeSpaceEnabledStore()
	cfg := testConfig()
	router := server.NewRouter(cfg, st, &fakeEmbedder{}, discardLogger())

	call := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/spaces/sp_def_t1_docs/folders/ensure-path", strings.NewReader(`{"tenant_id":"t1","path":"`+path+`"}`))
		req.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	w1 := call("docs/backend/postgres")
	w2 := call("/docs/backend/postgres/")
	if w1.Code != http.StatusOK || w2.Code != http.StatusOK {
		t.Fatalf("expected 200 idempotent ensure-path, got %d and %d", w1.Code, w2.Code)
	}
	var f1, f2 store.KnowledgeFolderRecord
	_ = json.Unmarshal(w1.Body.Bytes(), &f1)
	_ = json.Unmarshal(w2.Body.Bytes(), &f2)
	if f1.FolderID == "" || f1.FolderID != f2.FolderID || f1.Path != "/docs/backend/postgres" {
		t.Fatalf("expected identical leaf folder, got f1=%+v f2=%+v", f1, f2)
	}

	wTooDeep := call("a/b/c/d/e/f")
	if wTooDeep.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for depth > 5, got %d", wTooDeep.Code)
	}
}

func TestDocumentUpsertSpaceFolderAndSourceProvenance(t *testing.T) {
	st := newFakeSpaceEnabledStore()
	cfg := testConfig()
	router := server.NewRouter(cfg, st, &fakeEmbedder{}, discardLogger())

	// Non-https source_url rejected.
	reqBadURL := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(`[{"id":"d1","tenant_id":"t1","data_scope":"docs","title":"T","content":"C","source_url":"http://insecure.example.com"}]`))
	reqBadURL.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	wBadURL := httptest.NewRecorder()
	router.ServeHTTP(wBadURL, reqBadURL)
	if wBadURL.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for http:// source_url, got %d", wBadURL.Code)
	}

	// Idempotent upsert without explicit id using (source_id, external_id).
	body := `[{"tenant_id":"t1","data_scope":"docs","title":"README","content":"v1","source_id":"src_gh_1","external_id":"README.md","source_url":"https://github.com/lushenle/aginix/blob/master/README.md"}]`
	req1 := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(body))
	req1.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	w1 := httptest.NewRecorder()
	router.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("expected 200 first upsert, got %d: %s", w1.Code, w1.Body.String())
	}
	req2 := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(body))
	req2.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	w2 := httptest.NewRecorder()
	router.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK || len(st.docs) != 1 {
		t.Fatalf("expected idempotent update keeping 1 doc, got code=%d docs=%d", w2.Code, len(st.docs))
	}

	// Conflicting explicit id for same (source_id, external_id) returns 409.
	conflictBody := `[{"id":"different-id","tenant_id":"t1","data_scope":"docs","title":"README","content":"v2","source_id":"src_gh_1","external_id":"README.md"}]`
	reqConflict := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(conflictBody))
	reqConflict.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	wConflict := httptest.NewRecorder()
	router.ServeHTTP(wConflict, reqConflict)
	if wConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 source_external_id_conflict, got %d: %s", wConflict.Code, wConflict.Body.String())
	}
}

func TestListDocumentsBySpaceFolderAndMoveLocation(t *testing.T) {
	st := newFakeSpaceEnabledStore()
	cfg := testConfig()
	router := server.NewRouter(cfg, st, &fakeEmbedder{}, discardLogger())

	reqList := httptest.NewRequest(http.MethodGet, "/v1/documents?tenant_id=t1&space_id=sp_def_t1_docs&folder_id=fld_1&include_subfolders=true&source_id=src_gh_1", nil)
	reqList.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	wList := httptest.NewRecorder()
	router.ServeHTTP(wList, reqList)
	if wList.Code != http.StatusOK {
		t.Fatalf("expected 200 list, got %d", wList.Code)
	}
	if st.lastList.SpaceID != "sp_def_t1_docs" || st.lastList.FolderID != "fld_1" || !st.lastList.IncludeSubfolders || st.lastList.SourceID != "src_gh_1" {
		t.Fatalf("unexpected list params forwarded: %+v", st.lastList)
	}

	sp2, _ := st.CreateKnowledgeSpace(context.Background(), store.KnowledgeSpaceRecord{TenantID: "t1", DataScope: "docs", Name: "SRE"}, nil)
	st.docs["d1"] = store.UpsertDocument{ID: "d1", TenantID: "t1", DataScope: "docs", SpaceID: "sp_def_t1_docs"}
	reqMove := httptest.NewRequest(http.MethodPatch, "/v1/documents/d1/location", strings.NewReader(`{"tenant_id":"t1","space_id":"`+sp2.SpaceID+`"}`))
	reqMove.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	wMove := httptest.NewRecorder()
	router.ServeHTTP(wMove, reqMove)
	if wMove.Code != http.StatusOK || st.docs["d1"].SpaceID != sp2.SpaceID {
		t.Fatalf("expected 200 move to %s, got code=%d doc=%+v", sp2.SpaceID, wMove.Code, st.docs["d1"])
	}
}

func TestQueryFilterBySpaceAndFolderPrefix(t *testing.T) {
	st := newFakeSpaceEnabledStore()
	cfg := testConfig()
	router := server.NewRouter(cfg, st, &fakeEmbedder{}, discardLogger())

	req := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(`{"query":"postgres","tenant_id":"t1","data_scopes":["docs"],"space_id":"sp_def_t1_docs","folder_path_prefix":"/backend/postgres"}`))
	req.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 query, got %d: %s", w.Code, w.Body.String())
	}
	if st.lastQuery.SpaceID != "sp_def_t1_docs" || st.lastQuery.FolderPathPrefix != "/backend/postgres" {
		t.Fatalf("unexpected query params: %+v", st.lastQuery)
	}
	if !strings.Contains(w.Body.String(), `"source_url":"https://github.com/lushenle/aginix/blob/master/README.md"`) ||
		!strings.Contains(w.Body.String(), `"space_id":"sp_def_t1_docs"`) {
		t.Fatalf("expected space_id and source_url in query response, got: %s", w.Body.String())
	}
}
