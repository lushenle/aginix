package store

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"aginix/search-gateway/internal/store/db"
)

const (
	maxSpaceNameRunes        = 80
	maxSpaceDescriptionRunes = 500
	maxFolderNameRunes       = 80
	maxFolderDepth           = 5
	maxSourceURLBytes        = 2048
	maxSourceIDBytes         = 128
	maxExternalIDBytes       = 512
)

var (
	ErrSpaceNotFound            = errors.New("knowledge space not found")
	ErrFolderNotFound           = errors.New("knowledge folder not found")
	ErrSpaceNotEmpty            = errors.New("knowledge space is not empty")
	ErrDefaultSpaceProtected    = errors.New("default knowledge space cannot be deleted")
	ErrFolderNotEmpty           = errors.New("knowledge folder is not empty")
	ErrDuplicateName            = errors.New("duplicate name in target container")
	ErrSourceExternalIDConflict = errors.New("source_id and external_id already bound to a different document id")
)

// KnowledgeSpaceRecord represents a business-domain knowledge space within a tenant data_scope.
type KnowledgeSpaceRecord struct {
	SpaceID                  string    `json:"space_id"`
	TenantID                 string    `json:"tenant_id"`
	DataScope                string    `json:"data_scope"`
	Name                     string    `json:"name"`
	Description              string    `json:"description"`
	IsDefault                bool      `json:"is_default"`
	DefaultSensitivity       string    `json:"default_sensitivity"`
	DefaultChunkMaxChars     *int      `json:"default_chunk_max_chars,omitempty"`
	DefaultChunkOverlapChars *int      `json:"default_chunk_overlap_chars,omitempty"`
	ClearDefaultChunkMax     bool      `json:"-"`
	ClearDefaultChunkOverlap bool      `json:"-"`
	Revision                 int64     `json:"revision"`
	DocumentCount            int64     `json:"document_count"`
	FolderCount              int64     `json:"folder_count"`
	CreatedAt                time.Time `json:"created_at"`
	UpdatedAt                time.Time `json:"updated_at"`
}

// KnowledgeFolderRecord represents a hierarchical folder node inside a KnowledgeSpace.
type KnowledgeFolderRecord struct {
	FolderID      string    `json:"folder_id"`
	TenantID      string    `json:"tenant_id"`
	SpaceID       string    `json:"space_id"`
	ParentID      *string   `json:"parent_id,omitempty"`
	Name          string    `json:"name"`
	Path          string    `json:"path"`
	Depth         int       `json:"depth"`
	DocumentCount int64     `json:"document_count"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// KnowledgeSpaceStore abstracts business-domain spaces, materialized-path folders, and document location moves.
type KnowledgeSpaceStore interface {
	ListKnowledgeSpaces(ctx context.Context, tenantID, dataScope string, allowedScopes []string) ([]KnowledgeSpaceRecord, error)
	GetKnowledgeSpace(ctx context.Context, tenantID, spaceID string, allowedScopes []string) (KnowledgeSpaceRecord, error)
	CreateKnowledgeSpace(ctx context.Context, rec KnowledgeSpaceRecord, allowedScopes []string) (KnowledgeSpaceRecord, error)
	UpdateKnowledgeSpace(ctx context.Context, rec KnowledgeSpaceRecord, allowedScopes []string) (KnowledgeSpaceRecord, error)
	DeleteKnowledgeSpace(ctx context.Context, tenantID, spaceID string, allowedScopes []string) error

	ListKnowledgeFolders(ctx context.Context, tenantID, spaceID string, allowedScopes []string) ([]KnowledgeFolderRecord, error)
	CreateKnowledgeFolder(ctx context.Context, tenantID, spaceID string, parentID *string, name string, allowedScopes []string) (KnowledgeFolderRecord, error)
	RenameKnowledgeFolder(ctx context.Context, tenantID, spaceID, folderID, newName string, allowedScopes []string) (KnowledgeFolderRecord, error)
	DeleteKnowledgeFolder(ctx context.Context, tenantID, spaceID, folderID string, allowedScopes []string) error
	EnsureFolderPath(ctx context.Context, tenantID, spaceID, rawPath string, allowedScopes []string) (KnowledgeFolderRecord, error)

	MoveDocumentLocation(ctx context.Context, docID, tenantID, targetSpaceID string, targetFolderID *string, allowedScopes []string) error
}

// ValidateKnowledgeSpaceInput validates and normalizes fields for creating or updating a KnowledgeSpaceRecord.
func ValidateKnowledgeSpaceInput(rec KnowledgeSpaceRecord) (KnowledgeSpaceRecord, error) {
	rec.TenantID = strings.TrimSpace(rec.TenantID)
	rec.DataScope = strings.TrimSpace(rec.DataScope)
	rec.Name = strings.TrimSpace(rec.Name)
	rec.Description = strings.TrimSpace(rec.Description)
	rec.DefaultSensitivity = strings.ToLower(strings.TrimSpace(rec.DefaultSensitivity))

	if rec.TenantID == "" {
		return KnowledgeSpaceRecord{}, fmt.Errorf("%w: tenant_id is required", ErrInvalidControlPlaneInput)
	}
	if rec.DataScope == "" {
		return KnowledgeSpaceRecord{}, fmt.Errorf("%w: data_scope is required", ErrInvalidControlPlaneInput)
	}
	if rec.Name == "" || utf8.RuneCountInString(rec.Name) > maxSpaceNameRunes {
		return KnowledgeSpaceRecord{}, fmt.Errorf("%w: name must be 1..=%d characters", ErrInvalidControlPlaneInput, maxSpaceNameRunes)
	}
	if hasControlChars(rec.Name) || hasControlChars(rec.Description) {
		return KnowledgeSpaceRecord{}, fmt.Errorf("%w: name/description must not contain control characters", ErrInvalidControlPlaneInput)
	}
	if utf8.RuneCountInString(rec.Description) > maxSpaceDescriptionRunes {
		return KnowledgeSpaceRecord{}, fmt.Errorf("%w: description exceeds %d characters", ErrInvalidControlPlaneInput, maxSpaceDescriptionRunes)
	}
	if rec.DefaultSensitivity == "" {
		rec.DefaultSensitivity = "internal"
	}
	if rec.DefaultSensitivity != "public" && rec.DefaultSensitivity != "internal" && rec.DefaultSensitivity != "confidential" && rec.DefaultSensitivity != "restricted" {
		return KnowledgeSpaceRecord{}, fmt.Errorf("%w: invalid default_sensitivity", ErrInvalidControlPlaneInput)
	}
	if rec.DefaultChunkMaxChars != nil {
		v := *rec.DefaultChunkMaxChars
		if v < 200 || v > 8000 {
			return KnowledgeSpaceRecord{}, fmt.Errorf("%w: default_chunk_max_chars must be in 200..=8000", ErrInvalidControlPlaneInput)
		}
	}
	if rec.DefaultChunkOverlapChars != nil {
		v := *rec.DefaultChunkOverlapChars
		if v < 0 || v > 4000 {
			return KnowledgeSpaceRecord{}, fmt.Errorf("%w: default_chunk_overlap_chars must be in 0..=4000", ErrInvalidControlPlaneInput)
		}
	}
	if rec.DefaultChunkMaxChars != nil && rec.DefaultChunkOverlapChars != nil && *rec.DefaultChunkOverlapChars >= *rec.DefaultChunkMaxChars {
		return KnowledgeSpaceRecord{}, fmt.Errorf("%w: default_chunk_overlap_chars must be < default_chunk_max_chars", ErrInvalidControlPlaneInput)
	}
	return rec, nil
}

// ValidateFolderName validates a single folder segment name.
func ValidateFolderName(name string) (string, error) {
	clean := strings.TrimSpace(name)
	if clean == "" || utf8.RuneCountInString(clean) > maxFolderNameRunes {
		return "", fmt.Errorf("%w: folder name must be 1..=%d characters", ErrInvalidControlPlaneInput, maxFolderNameRunes)
	}
	if clean == "." || clean == ".." || strings.ContainsAny(clean, "/\\") || hasControlChars(clean) {
		return "", fmt.Errorf("%w: invalid folder name %q", ErrInvalidControlPlaneInput, name)
	}
	return clean, nil
}

// NormalizeFolderPath validates and normalizes a folder path into segments and canonical "/a/b/c" form.
func NormalizeFolderPath(raw string) ([]string, string, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.Trim(trimmed, "/")
	if trimmed == "" {
		return nil, "", fmt.Errorf("%w: folder path must not be empty", ErrInvalidControlPlaneInput)
	}
	rawSegs := strings.Split(trimmed, "/")
	if len(rawSegs) > maxFolderDepth {
		return nil, "", fmt.Errorf("%w: folder depth exceeds max %d", ErrInvalidControlPlaneInput, maxFolderDepth)
	}
	segs := make([]string, 0, len(rawSegs))
	for _, seg := range rawSegs {
		clean, err := ValidateFolderName(seg)
		if err != nil {
			return nil, "", err
		}
		segs = append(segs, clean)
	}
	return segs, "/" + strings.Join(segs, "/"), nil
}

// ValidateSourceURL validates an optional document source_url, requiring an https:// URL <= 2048 bytes.
func ValidateSourceURL(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	clean := strings.TrimSpace(*raw)
	if clean == "" {
		return nil, nil
	}
	if len(clean) > maxSourceURLBytes || hasControlChars(clean) {
		return nil, fmt.Errorf("%w: source_url exceeds %d bytes or contains control characters", ErrInvalidControlPlaneInput, maxSourceURLBytes)
	}
	u, err := url.Parse(clean)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Host) == "" {
		return nil, fmt.Errorf("%w: source_url must be a valid https:// URL", ErrInvalidControlPlaneInput)
	}
	return &clean, nil
}

// ValidateOptionalBoundedID validates optional source_id / external_id provenance identifiers.
func ValidateOptionalBoundedID(field string, raw *string, maxBytes int) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	clean := strings.TrimSpace(*raw)
	if clean == "" {
		return nil, nil
	}
	if len(clean) > maxBytes || hasControlChars(clean) {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes or contains control characters", ErrInvalidControlPlaneInput, field, maxBytes)
	}
	return &clean, nil
}

// EscapeLikePattern escapes PostgreSQL LIKE wildcards (\, %, _) for use with ESCAPE '\'.
func EscapeLikePattern(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func deterministicDefaultSpaceID(tenantID, dataScope string) string {
	sum := md5.Sum([]byte(tenantID + "\x00" + dataScope))
	return "sp_def_" + hex.EncodeToString(sum[:])
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func spaceFromDB(r db.KnowledgeSpace, docCount, folderCount int64) KnowledgeSpaceRecord {
	return KnowledgeSpaceRecord{
		SpaceID:                  r.SpaceID,
		TenantID:                 r.TenantID,
		DataScope:                r.DataScope,
		Name:                     r.Name,
		Description:              r.Description,
		IsDefault:                r.IsDefault,
		DefaultSensitivity:       r.DefaultSensitivity,
		DefaultChunkMaxChars:     intPtrFromPgInt4(r.DefaultChunkMaxChars),
		DefaultChunkOverlapChars: intPtrFromPgInt4(r.DefaultChunkOverlapChars),
		Revision:                 r.Revision,
		DocumentCount:            docCount,
		FolderCount:              folderCount,
		CreatedAt:                r.CreatedAt.UTC(),
		UpdatedAt:                r.UpdatedAt.UTC(),
	}
}

func folderFromDB(r db.KnowledgeFolder, docCount int64) KnowledgeFolderRecord {
	return KnowledgeFolderRecord{
		FolderID:      r.FolderID,
		TenantID:      r.TenantID,
		SpaceID:       r.SpaceID,
		ParentID:      strPtrFromPgText(r.ParentID),
		Name:          r.Name,
		Path:          r.Path,
		Depth:         int(r.Depth),
		DocumentCount: docCount,
		CreatedAt:     r.CreatedAt.UTC(),
		UpdatedAt:     r.UpdatedAt.UTC(),
	}
}

func ensureDefaultSpaceTx(ctx context.Context, qtx *db.Queries, tenantID, dataScope string) (db.KnowledgeSpace, error) {
	existing, err := qtx.GetDefaultKnowledgeSpace(ctx, db.GetDefaultKnowledgeSpaceParams{
		TenantID:  tenantID,
		DataScope: dataScope,
	})
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return db.KnowledgeSpace{}, err
	}
	if err := qtx.InsertDefaultKnowledgeSpaceIgnoreConflict(ctx, db.InsertDefaultKnowledgeSpaceIgnoreConflictParams{
		SpaceID:     deterministicDefaultSpaceID(tenantID, dataScope),
		TenantID:    tenantID,
		DataScope:   dataScope,
		Name:        "Default",
		Description: "Auto-created default knowledge space",
	}); err != nil {
		return db.KnowledgeSpace{}, err
	}
	return qtx.GetDefaultKnowledgeSpace(ctx, db.GetDefaultKnowledgeSpaceParams{
		TenantID:  tenantID,
		DataScope: dataScope,
	})
}

// ListKnowledgeSpaces returns all authorized knowledge spaces for a tenant, optionally filtered by data_scope.
func (s *PostgresStore) ListKnowledgeSpaces(ctx context.Context, tenantID, dataScope string, allowedScopes []string) ([]KnowledgeSpaceRecord, error) {
	tenantID = strings.TrimSpace(tenantID)
	dataScope = strings.TrimSpace(dataScope)
	var scopeParam pgtype.Text
	if dataScope != "" {
		scopeParam = pgtype.Text{String: dataScope, Valid: true}
	}
	rows, err := s.queries.ListKnowledgeSpaces(ctx, db.ListKnowledgeSpacesParams{
		TenantID:      tenantID,
		AllowedScopes: allowedScopes,
		DataScope:     scopeParam,
	})
	if err != nil {
		return nil, err
	}
	out := make([]KnowledgeSpaceRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, KnowledgeSpaceRecord{
			SpaceID:                  r.SpaceID,
			TenantID:                 r.TenantID,
			DataScope:                r.DataScope,
			Name:                     r.Name,
			Description:              r.Description,
			IsDefault:                r.IsDefault,
			DefaultSensitivity:       r.DefaultSensitivity,
			DefaultChunkMaxChars:     intPtrFromPgInt4(r.DefaultChunkMaxChars),
			DefaultChunkOverlapChars: intPtrFromPgInt4(r.DefaultChunkOverlapChars),
			Revision:                 r.Revision,
			DocumentCount:            r.DocumentCount,
			FolderCount:              r.FolderCount,
			CreatedAt:                r.CreatedAt.UTC(),
			UpdatedAt:                r.UpdatedAt.UTC(),
		})
	}
	return out, nil
}

// GetKnowledgeSpace loads one knowledge space authorized for the caller's tenant and allowedScopes.
func (s *PostgresStore) GetKnowledgeSpace(ctx context.Context, tenantID, spaceID string, allowedScopes []string) (KnowledgeSpaceRecord, error) {
	r, err := s.queries.GetKnowledgeSpace(ctx, db.GetKnowledgeSpaceParams{
		SpaceID:       strings.TrimSpace(spaceID),
		TenantID:      strings.TrimSpace(tenantID),
		AllowedScopes: allowedScopes,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return KnowledgeSpaceRecord{}, ErrSpaceNotFound
	}
	if err != nil {
		return KnowledgeSpaceRecord{}, err
	}
	return KnowledgeSpaceRecord{
		SpaceID:                  r.SpaceID,
		TenantID:                 r.TenantID,
		DataScope:                r.DataScope,
		Name:                     r.Name,
		Description:              r.Description,
		IsDefault:                r.IsDefault,
		DefaultSensitivity:       r.DefaultSensitivity,
		DefaultChunkMaxChars:     intPtrFromPgInt4(r.DefaultChunkMaxChars),
		DefaultChunkOverlapChars: intPtrFromPgInt4(r.DefaultChunkOverlapChars),
		Revision:                 r.Revision,
		DocumentCount:            r.DocumentCount,
		FolderCount:              r.FolderCount,
		CreatedAt:                r.CreatedAt.UTC(),
		UpdatedAt:                r.UpdatedAt.UTC(),
	}, nil
}

// CreateKnowledgeSpace creates a new knowledge space inside an authorized data_scope.
func (s *PostgresStore) CreateKnowledgeSpace(ctx context.Context, rec KnowledgeSpaceRecord, allowedScopes []string) (KnowledgeSpaceRecord, error) {
	validated, err := ValidateKnowledgeSpaceInput(rec)
	if err != nil {
		return KnowledgeSpaceRecord{}, err
	}
	if allowedScopes != nil && !containsString(allowedScopes, validated.DataScope) {
		return KnowledgeSpaceRecord{}, ErrControlPlaneForbidden
	}
	spaceID := strings.TrimSpace(validated.SpaceID)
	if spaceID == "" {
		spaceID = randomHexID("sp")
	}
	row, err := s.queries.InsertKnowledgeSpace(ctx, db.InsertKnowledgeSpaceParams{
		SpaceID:                  spaceID,
		TenantID:                 validated.TenantID,
		DataScope:                validated.DataScope,
		Name:                     validated.Name,
		Description:              validated.Description,
		IsDefault:                false,
		DefaultSensitivity:       validated.DefaultSensitivity,
		DefaultChunkMaxChars:     pgInt4FromPtr(validated.DefaultChunkMaxChars),
		DefaultChunkOverlapChars: pgInt4FromPtr(validated.DefaultChunkOverlapChars),
	})
	if err != nil {
		if isUniqueViolation(err) {
			return KnowledgeSpaceRecord{}, ErrDuplicateName
		}
		return KnowledgeSpaceRecord{}, err
	}
	return spaceFromDB(row, 0, 0), nil
}

// UpdateKnowledgeSpace updates metadata and default chunking/sensitivity settings of a knowledge space.
func (s *PostgresStore) UpdateKnowledgeSpace(ctx context.Context, rec KnowledgeSpaceRecord, allowedScopes []string) (KnowledgeSpaceRecord, error) {
	spaceID := strings.TrimSpace(rec.SpaceID)
	tenantID := strings.TrimSpace(rec.TenantID)
	if spaceID == "" || tenantID == "" {
		return KnowledgeSpaceRecord{}, fmt.Errorf("%w: tenant_id and space_id are required", ErrInvalidControlPlaneInput)
	}
	var updated KnowledgeSpaceRecord
	err := s.execTx(ctx, func(qtx *db.Queries) error {
		existing, err := qtx.LockKnowledgeSpaceForUpdate(ctx, db.LockKnowledgeSpaceForUpdateParams{
			SpaceID:  spaceID,
			TenantID: tenantID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSpaceNotFound
		}
		if err != nil {
			return err
		}
		if allowedScopes != nil && !containsString(allowedScopes, existing.DataScope) {
			return ErrControlPlaneForbidden
		}
		rec.DataScope = existing.DataScope
		if strings.TrimSpace(rec.DefaultSensitivity) == "" {
			rec.DefaultSensitivity = existing.DefaultSensitivity
		}
		if !rec.ClearDefaultChunkMax && rec.DefaultChunkMaxChars == nil && existing.DefaultChunkMaxChars.Valid {
			v := int(existing.DefaultChunkMaxChars.Int32)
			rec.DefaultChunkMaxChars = &v
		}
		if !rec.ClearDefaultChunkOverlap && rec.DefaultChunkOverlapChars == nil && existing.DefaultChunkOverlapChars.Valid {
			v := int(existing.DefaultChunkOverlapChars.Int32)
			rec.DefaultChunkOverlapChars = &v
		}
		validated, err := ValidateKnowledgeSpaceInput(rec)
		if err != nil {
			return err
		}
		row, err := qtx.UpdateKnowledgeSpace(ctx, db.UpdateKnowledgeSpaceParams{
			SpaceID:                  spaceID,
			TenantID:                 tenantID,
			Name:                     validated.Name,
			Description:              validated.Description,
			DefaultSensitivity:       validated.DefaultSensitivity,
			DefaultChunkMaxChars:     pgInt4FromPtr(validated.DefaultChunkMaxChars),
			DefaultChunkOverlapChars: pgInt4FromPtr(validated.DefaultChunkOverlapChars),
		})
		if err != nil {
			if isUniqueViolation(err) {
				return ErrDuplicateName
			}
			return err
		}
		docCnt, _ := qtx.CountDocumentsInSpace(ctx, db.CountDocumentsInSpaceParams{TenantID: tenantID, SpaceID: spaceID})
		fldCnt, _ := qtx.CountFoldersInSpace(ctx, db.CountFoldersInSpaceParams{TenantID: tenantID, SpaceID: spaceID})
		updated = spaceFromDB(row, docCnt, fldCnt)
		return nil
	})
	if err != nil {
		return KnowledgeSpaceRecord{}, err
	}
	return updated, nil
}

// DeleteKnowledgeSpace deletes an empty, non-default knowledge space.
func (s *PostgresStore) DeleteKnowledgeSpace(ctx context.Context, tenantID, spaceID string, allowedScopes []string) error {
	tenantID = strings.TrimSpace(tenantID)
	spaceID = strings.TrimSpace(spaceID)
	return s.execTx(ctx, func(qtx *db.Queries) error {
		existing, err := qtx.LockKnowledgeSpaceForUpdate(ctx, db.LockKnowledgeSpaceForUpdateParams{
			SpaceID:  spaceID,
			TenantID: tenantID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSpaceNotFound
		}
		if err != nil {
			return err
		}
		if allowedScopes != nil && !containsString(allowedScopes, existing.DataScope) {
			return ErrControlPlaneForbidden
		}
		if existing.IsDefault {
			return ErrDefaultSpaceProtected
		}
		docCnt, err := qtx.CountDocumentsInSpace(ctx, db.CountDocumentsInSpaceParams{TenantID: tenantID, SpaceID: spaceID})
		if err != nil {
			return err
		}
		if docCnt > 0 {
			return ErrSpaceNotEmpty
		}
		fldCnt, err := qtx.CountFoldersInSpace(ctx, db.CountFoldersInSpaceParams{TenantID: tenantID, SpaceID: spaceID})
		if err != nil {
			return err
		}
		if fldCnt > 0 {
			return ErrSpaceNotEmpty
		}
		affected, err := qtx.DeleteKnowledgeSpace(ctx, db.DeleteKnowledgeSpaceParams{
			SpaceID:  spaceID,
			TenantID: tenantID,
		})
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrSpaceNotFound
		}
		return nil
	})
}

// ListKnowledgeFolders lists all folders in an authorized knowledge space ordered by materialized path.
func (s *PostgresStore) ListKnowledgeFolders(ctx context.Context, tenantID, spaceID string, allowedScopes []string) ([]KnowledgeFolderRecord, error) {
	if _, err := s.GetKnowledgeSpace(ctx, tenantID, spaceID, allowedScopes); err != nil {
		return nil, err
	}
	rows, err := s.queries.ListKnowledgeFoldersBySpace(ctx, db.ListKnowledgeFoldersBySpaceParams{
		TenantID: strings.TrimSpace(tenantID),
		SpaceID:  strings.TrimSpace(spaceID),
	})
	if err != nil {
		return nil, err
	}
	out := make([]KnowledgeFolderRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, KnowledgeFolderRecord{
			FolderID:      r.FolderID,
			TenantID:      r.TenantID,
			SpaceID:       r.SpaceID,
			ParentID:      strPtrFromPgText(r.ParentID),
			Name:          r.Name,
			Path:          r.Path,
			Depth:         int(r.Depth),
			DocumentCount: r.DocumentCount,
			CreatedAt:     r.CreatedAt.UTC(),
			UpdatedAt:     r.UpdatedAt.UTC(),
		})
	}
	return out, nil
}

// CreateKnowledgeFolder creates a root or child folder in an authorized space while enforcing max depth 5.
func (s *PostgresStore) CreateKnowledgeFolder(ctx context.Context, tenantID, spaceID string, parentID *string, name string, allowedScopes []string) (KnowledgeFolderRecord, error) {
	cleanName, err := ValidateFolderName(name)
	if err != nil {
		return KnowledgeFolderRecord{}, err
	}
	tenantID = strings.TrimSpace(tenantID)
	spaceID = strings.TrimSpace(spaceID)
	var created KnowledgeFolderRecord
	err = s.execTx(ctx, func(qtx *db.Queries) error {
		space, err := qtx.LockKnowledgeSpaceForUpdate(ctx, db.LockKnowledgeSpaceForUpdateParams{
			SpaceID:  spaceID,
			TenantID: tenantID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSpaceNotFound
		}
		if err != nil {
			return err
		}
		if allowedScopes != nil && !containsString(allowedScopes, space.DataScope) {
			return ErrControlPlaneForbidden
		}
		depth := 1
		fullPath := "/" + cleanName
		var parentParam pgtype.Text
		if parentID != nil && strings.TrimSpace(*parentID) != "" {
			pid := strings.TrimSpace(*parentID)
			parent, err := qtx.GetKnowledgeFolder(ctx, db.GetKnowledgeFolderParams{
				FolderID: pid,
				TenantID: tenantID,
				SpaceID:  spaceID,
			})
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrFolderNotFound
			}
			if err != nil {
				return err
			}
			depth = int(parent.Depth) + 1
			if depth > maxFolderDepth {
				return fmt.Errorf("%w: folder depth exceeds max %d", ErrInvalidControlPlaneInput, maxFolderDepth)
			}
			fullPath = parent.Path + "/" + cleanName
			parentParam = pgtype.Text{String: pid, Valid: true}
		}
		row, err := qtx.InsertKnowledgeFolder(ctx, db.InsertKnowledgeFolderParams{
			FolderID: randomHexID("fld"),
			TenantID: tenantID,
			SpaceID:  spaceID,
			ParentID: parentParam,
			Name:     cleanName,
			Path:     fullPath,
			Depth:    int32(depth),
		})
		if err != nil {
			if isUniqueViolation(err) {
				return ErrDuplicateName
			}
			return err
		}
		created = folderFromDB(row, 0)
		return nil
	})
	if err != nil {
		return KnowledgeFolderRecord{}, err
	}
	return created, nil
}

// RenameKnowledgeFolder atomically renames a folder and cascades materialized path updates to all descendants.
func (s *PostgresStore) RenameKnowledgeFolder(ctx context.Context, tenantID, spaceID, folderID, newName string, allowedScopes []string) (KnowledgeFolderRecord, error) {
	cleanName, err := ValidateFolderName(newName)
	if err != nil {
		return KnowledgeFolderRecord{}, err
	}
	tenantID = strings.TrimSpace(tenantID)
	spaceID = strings.TrimSpace(spaceID)
	folderID = strings.TrimSpace(folderID)
	var updated KnowledgeFolderRecord
	err = s.execTx(ctx, func(qtx *db.Queries) error {
		space, err := qtx.LockKnowledgeSpaceForUpdate(ctx, db.LockKnowledgeSpaceForUpdateParams{
			SpaceID:  spaceID,
			TenantID: tenantID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSpaceNotFound
		}
		if err != nil {
			return err
		}
		if allowedScopes != nil && !containsString(allowedScopes, space.DataScope) {
			return ErrControlPlaneForbidden
		}
		existing, err := qtx.LockKnowledgeFolderForUpdate(ctx, db.LockKnowledgeFolderForUpdateParams{
			FolderID: folderID,
			TenantID: tenantID,
			SpaceID:  spaceID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrFolderNotFound
		}
		if err != nil {
			return err
		}
		parentPrefix := ""
		if idx := strings.LastIndex(existing.Path, "/"); idx > 0 {
			parentPrefix = existing.Path[:idx]
		}
		newPath := parentPrefix + "/" + cleanName
		if newPath == existing.Path {
			docCnt, _ := qtx.CountDocumentsInFolder(ctx, db.CountDocumentsInFolderParams{TenantID: tenantID, FolderID: folderID})
			updated = folderFromDB(existing, docCnt)
			return nil
		}
		row, err := qtx.RenameKnowledgeFolder(ctx, db.RenameKnowledgeFolderParams{
			FolderID: folderID,
			TenantID: tenantID,
			SpaceID:  spaceID,
			NewName:  cleanName,
			NewPath:  newPath,
		})
		if err != nil {
			if isUniqueViolation(err) {
				return ErrDuplicateName
			}
			return err
		}
		if err := qtx.CascadeRenameChildFolderPaths(ctx, db.CascadeRenameChildFolderPathsParams{
			TenantID:      tenantID,
			SpaceID:       spaceID,
			OldPrefix:     existing.Path,
			NewPrefix:     newPath,
			OldPrefixLike: EscapeLikePattern(existing.Path),
		}); err != nil {
			return err
		}
		docCnt, _ := qtx.CountDocumentsInFolder(ctx, db.CountDocumentsInFolderParams{TenantID: tenantID, FolderID: folderID})
		updated = folderFromDB(row, docCnt)
		return nil
	})
	if err != nil {
		return KnowledgeFolderRecord{}, err
	}
	return updated, nil
}

// DeleteKnowledgeFolder deletes an empty folder (no child folders and no documents).
func (s *PostgresStore) DeleteKnowledgeFolder(ctx context.Context, tenantID, spaceID, folderID string, allowedScopes []string) error {
	tenantID = strings.TrimSpace(tenantID)
	spaceID = strings.TrimSpace(spaceID)
	folderID = strings.TrimSpace(folderID)
	return s.execTx(ctx, func(qtx *db.Queries) error {
		space, err := qtx.LockKnowledgeSpaceForUpdate(ctx, db.LockKnowledgeSpaceForUpdateParams{
			SpaceID:  spaceID,
			TenantID: tenantID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSpaceNotFound
		}
		if err != nil {
			return err
		}
		if allowedScopes != nil && !containsString(allowedScopes, space.DataScope) {
			return ErrControlPlaneForbidden
		}
		if _, err := qtx.LockKnowledgeFolderForUpdate(ctx, db.LockKnowledgeFolderForUpdateParams{
			FolderID: folderID,
			TenantID: tenantID,
			SpaceID:  spaceID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrFolderNotFound
			}
			return err
		}
		childCnt, err := qtx.CountChildFolders(ctx, db.CountChildFoldersParams{
			TenantID: tenantID,
			SpaceID:  spaceID,
			FolderID: folderID,
		})
		if err != nil {
			return err
		}
		if childCnt > 0 {
			return ErrFolderNotEmpty
		}
		docCnt, err := qtx.CountDocumentsInFolder(ctx, db.CountDocumentsInFolderParams{
			TenantID: tenantID,
			FolderID: folderID,
		})
		if err != nil {
			return err
		}
		if docCnt > 0 {
			return ErrFolderNotEmpty
		}
		affected, err := qtx.DeleteKnowledgeFolder(ctx, db.DeleteKnowledgeFolderParams{
			FolderID: folderID,
			TenantID: tenantID,
			SpaceID:  spaceID,
		})
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrFolderNotFound
		}
		return nil
	})
}

// EnsureFolderPath idempotently creates all missing segments of rawPath inside an authorized space.
func (s *PostgresStore) EnsureFolderPath(ctx context.Context, tenantID, spaceID, rawPath string, allowedScopes []string) (KnowledgeFolderRecord, error) {
	segs, _, err := NormalizeFolderPath(rawPath)
	if err != nil {
		return KnowledgeFolderRecord{}, err
	}
	tenantID = strings.TrimSpace(tenantID)
	spaceID = strings.TrimSpace(spaceID)
	var leaf KnowledgeFolderRecord
	err = s.execTx(ctx, func(qtx *db.Queries) error {
		space, err := qtx.GetKnowledgeSpace(ctx, db.GetKnowledgeSpaceParams{
			SpaceID:       spaceID,
			TenantID:      tenantID,
			AllowedScopes: allowedScopes,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSpaceNotFound
		}
		if err != nil {
			return err
		}
		_ = space
		var parentID pgtype.Text
		curPath := ""
		var lastRow db.KnowledgeFolder
		for i, seg := range segs {
			curPath += "/" + seg
			if err := qtx.InsertKnowledgeFolderIgnoreConflict(ctx, db.InsertKnowledgeFolderIgnoreConflictParams{
				FolderID: randomHexID("fld"),
				TenantID: tenantID,
				SpaceID:  spaceID,
				ParentID: parentID,
				Name:     seg,
				Path:     curPath,
				Depth:    int32(i + 1),
			}); err != nil {
				return err
			}
			row, err := qtx.GetKnowledgeFolderByPath(ctx, db.GetKnowledgeFolderByPathParams{
				TenantID: tenantID,
				SpaceID:  spaceID,
				Path:     curPath,
			})
			if err != nil {
				return err
			}
			parentID = pgtype.Text{String: row.FolderID, Valid: true}
			lastRow = row
		}
		docCnt, _ := qtx.CountDocumentsInFolder(ctx, db.CountDocumentsInFolderParams{TenantID: tenantID, FolderID: lastRow.FolderID})
		leaf = folderFromDB(lastRow, docCnt)
		return nil
	})
	if err != nil {
		return KnowledgeFolderRecord{}, err
	}
	return leaf, nil
}

// MoveDocumentLocation moves a document to another authorized space/folder, updating chunk data_scope if changed.
func (s *PostgresStore) MoveDocumentLocation(ctx context.Context, docID, tenantID, targetSpaceID string, targetFolderID *string, allowedScopes []string) error {
	docID = strings.TrimSpace(docID)
	tenantID = strings.TrimSpace(tenantID)
	targetSpaceID = strings.TrimSpace(targetSpaceID)
	if docID == "" || tenantID == "" || targetSpaceID == "" {
		return fmt.Errorf("%w: document_id, tenant_id, and space_id are required", ErrInvalidControlPlaneInput)
	}
	return s.execTx(ctx, func(qtx *db.Queries) error {
		targetSpace, err := qtx.GetKnowledgeSpace(ctx, db.GetKnowledgeSpaceParams{
			SpaceID:       targetSpaceID,
			TenantID:      tenantID,
			AllowedScopes: allowedScopes,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSpaceNotFound
		}
		if err != nil {
			return err
		}
		var folderParam pgtype.Text
		if targetFolderID != nil && strings.TrimSpace(*targetFolderID) != "" {
			fid := strings.TrimSpace(*targetFolderID)
			if _, err := qtx.GetKnowledgeFolder(ctx, db.GetKnowledgeFolderParams{
				FolderID: fid,
				TenantID: tenantID,
				SpaceID:  targetSpaceID,
			}); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrFolderNotFound
				}
				return err
			}
			folderParam = pgtype.Text{String: fid, Valid: true}
		}
		existing, err := qtx.SelectDocumentForUpdate(ctx, docID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if existing.TenantID != tenantID {
			return ErrNotFound
		}
		if allowedScopes != nil && !containsString(allowedScopes, existing.DataScope) {
			return ErrNotFound
		}
		affected, err := qtx.MoveDocumentLocation(ctx, db.MoveDocumentLocationParams{
			ID:            docID,
			TenantID:      tenantID,
			DataScope:     targetSpace.DataScope,
			SpaceID:       targetSpace.SpaceID,
			FolderID:      folderParam,
			AllowedScopes: allowedScopes,
		})
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrNotFound
		}
		if existing.DataScope != targetSpace.DataScope {
			if err := qtx.UpdateDocumentChunksDataScope(ctx, db.UpdateDocumentChunksDataScopeParams{
				DocumentID: docID,
				TenantID:   tenantID,
				DataScope:  targetSpace.DataScope,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}
