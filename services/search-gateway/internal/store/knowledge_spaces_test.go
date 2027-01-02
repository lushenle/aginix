package store

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateKnowledgeSpace(t *testing.T) {
	maxChars := 1000
	overlap := 150
	got, err := ValidateKnowledgeSpaceInput(KnowledgeSpaceRecord{
		TenantID:                 "t1",
		DataScope:                "docs",
		Name:                     "  Backend Engineering  ",
		Description:              "Core backend playbooks",
		DefaultSensitivity:       "INTERNAL",
		DefaultChunkMaxChars:     &maxChars,
		DefaultChunkOverlapChars: &overlap,
	})
	if err != nil {
		t.Fatalf("expected valid space, got %v", err)
	}
	if got.Name != "Backend Engineering" || got.DefaultSensitivity != "internal" {
		t.Fatalf("unexpected normalized space: %+v", got)
	}

	badOverlap := 1000
	if _, err := ValidateKnowledgeSpaceInput(KnowledgeSpaceRecord{
		TenantID:                 "t1",
		DataScope:                "docs",
		Name:                     "Bad Overlap",
		DefaultChunkMaxChars:     &maxChars,
		DefaultChunkOverlapChars: &badOverlap,
	}); !errors.Is(err, ErrInvalidControlPlaneInput) {
		t.Fatalf("expected overlap >= max_chars rejected, got %v", err)
	}

	longName := strings.Repeat("a", 81)
	if _, err := ValidateKnowledgeSpaceInput(KnowledgeSpaceRecord{
		TenantID:  "t1",
		DataScope: "docs",
		Name:      longName,
	}); !errors.Is(err, ErrInvalidControlPlaneInput) {
		t.Fatalf("expected >80 rune name rejected, got %v", err)
	}
}

func TestKnowledgeFolderPathValidationAndDepthLimit(t *testing.T) {
	segs, norm, err := NormalizeFolderPath("/backend/postgres/tuning/")
	if err != nil || norm != "/backend/postgres/tuning" || len(segs) != 3 {
		t.Fatalf("unexpected normalize result: segs=%v norm=%q err=%v", segs, norm, err)
	}
	if _, _, err := NormalizeFolderPath("a/b/c/d/e"); err != nil {
		t.Fatalf("expected depth 5 allowed, got %v", err)
	}
	if _, _, err := NormalizeFolderPath("a/b/c/d/e/f"); !errors.Is(err, ErrInvalidControlPlaneInput) {
		t.Fatalf("expected depth 6 rejected, got %v", err)
	}
	for _, bad := range []string{"", "/", "a/../b", "a/./b", "a//b", "a/b\x00c"} {
		if _, _, err := NormalizeFolderPath(bad); !errors.Is(err, ErrInvalidControlPlaneInput) {
			t.Fatalf("expected %q rejected, got %v", bad, err)
		}
	}
}

func TestEscapeLikePrefixAndSourceURL(t *testing.T) {
	if got := EscapeLikePattern(`/team_a/100%\docs`); got != `/team\_a/100\%\\docs` {
		t.Fatalf("unexpected escaped LIKE pattern: %q", got)
	}
	okURL := "https://github.com/lushenle/aginix/blob/master/README.md"
	got, err := ValidateSourceURL(&okURL)
	if err != nil || got == nil || *got != okURL {
		t.Fatalf("expected https URL valid, got=%v err=%v", got, err)
	}
	for _, bad := range []string{"http://example.com/a", "javascript:alert(1)", "ftp://example.com/x", "https://"} {
		v := bad
		if _, err := ValidateSourceURL(&v); !errors.Is(err, ErrInvalidControlPlaneInput) {
			t.Fatalf("expected %q rejected, got %v", bad, err)
		}
	}
}
