package ingest_test

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"aginix/search-gateway/internal/ingest"
)

func TestParseMarkdownAndHeadingAwareChunking(t *testing.T) {
	md := strings.Join([]string{
		"# 支付对账手册",
		"",
		"概述段落说明对账流程。",
		"",
		"## 退款排查",
		"",
		"```bash",
		"# not a markdown heading inside code block",
		"echo ok",
		"```",
		"",
		"### 异常码处理",
		"",
		"遇到超时先检查回调日志，再核对账单状态。",
	}, "\n")

	p := ingest.NewParser(ingest.DefaultLimits())
	doc, err := p.Parse("guide.md", []byte(md))
	if err != nil {
		t.Fatalf("Parse markdown failed: %v", err)
	}
	if doc.SourceFormat != "md" {
		t.Fatalf("SourceFormat = %q, want md", doc.SourceFormat)
	}
	if doc.Title != "支付对账手册" {
		t.Fatalf("Title = %q, want 支付对账手册", doc.Title)
	}
	if len(doc.Sections) < 3 {
		t.Fatalf("expected >= 3 sections, got %+v", doc.Sections)
	}
	last := doc.Sections[len(doc.Sections)-1]
	if last.HeadingPath != "支付对账手册 > 退款排查 > 异常码处理" {
		t.Fatalf("unexpected last HeadingPath: %q", last.HeadingPath)
	}
	if !strings.Contains(last.Text, "核对账单状态") {
		t.Fatalf("unexpected last section text: %q", last.Text)
	}

	chunks, err := ingest.ChunkSections(doc.Sections, 120, 20, 100)
	if err != nil {
		t.Fatalf("ChunkSections failed: %v", err)
	}
	if len(chunks) < 3 {
		t.Fatalf("expected >= 3 chunks, got %d", len(chunks))
	}
	for i, ch := range chunks {
		if ch.ChunkIndex != i {
			t.Fatalf("chunk[%d].ChunkIndex = %d, want %d", i, ch.ChunkIndex, i)
		}
	}
	if chunks[len(chunks)-1].HeadingPath != "支付对账手册 > 退款排查 > 异常码处理" {
		t.Fatalf("unexpected chunk heading path: %q", chunks[len(chunks)-1].HeadingPath)
	}
}

func TestParseTXTWithAndWithoutHeadings(t *testing.T) {
	p := ingest.NewParser(ingest.DefaultLimits())
	doc, err := p.Parse("notes.txt", []byte("# Intro\nHello plain text.\n## Details\nSecond section body."))
	if err != nil {
		t.Fatalf("Parse txt failed: %v", err)
	}
	if doc.SourceFormat != "txt" || len(doc.Sections) != 2 {
		t.Fatalf("unexpected txt parse result: %+v", doc)
	}
	if doc.Sections[1].HeadingPath != "Intro > Details" {
		t.Fatalf("unexpected txt heading path: %q", doc.Sections[1].HeadingPath)
	}
}

func TestParseHTMLStripsScriptsStylesAndExtractsHeadings(t *testing.T) {
	raw := `<!doctype html>
<html>
<head>
  <title>Gateway Architecture</title>
  <style>body { color: red; } .secret-css { display: none; }</style>
  <script>alert("xss_payload_must_not_appear");</script>
</head>
<body>
  <h1>Overview</h1>
  <p>Aginix enforces strict tenant isolation.</p>
  <h2>Storage Layer</h2>
  <p>PostgreSQL stores document chunks and GIN indexes.</p>
  <noscript>hidden noscript text</noscript>
</body>
</html>`

	p := ingest.NewParser(ingest.DefaultLimits())
	doc, err := p.Parse("arch.html", []byte(raw))
	if err != nil {
		t.Fatalf("Parse html failed: %v", err)
	}
	if doc.SourceFormat != "html" {
		t.Fatalf("SourceFormat = %q, want html", doc.SourceFormat)
	}
	if strings.Contains(doc.RawContent, "xss_payload_must_not_appear") ||
		strings.Contains(doc.RawContent, "secret-css") ||
		strings.Contains(doc.RawContent, "hidden noscript") {
		t.Fatalf("HTML parser leaked script/style/noscript content: %q", doc.RawContent)
	}
	if len(doc.Sections) < 2 {
		t.Fatalf("expected >= 2 HTML sections, got %+v", doc.Sections)
	}
	if doc.Sections[len(doc.Sections)-1].HeadingPath != "Overview > Storage Layer" {
		t.Fatalf("unexpected HTML HeadingPath: %q", doc.Sections[len(doc.Sections)-1].HeadingPath)
	}
}

func TestParseValidDOCXExtractsHeadingsAndParagraphs(t *testing.T) {
	docXML := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
      <w:r><w:t>安全规范</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>所有密钥必须通过 env 或 file 引用加载。</w:t></w:r>
    </w:p>
    <w:p>
      <w:pPr><w:pStyle w:val="Heading2"/></w:pPr>
      <w:r><w:t>审计要求</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>写操作必须记录防篡改审计事件。</w:t></w:r>
    </w:p>
  </w:body>
</w:document>`
	docxBytes := buildMinimalDOCX(t, map[string]string{
		"word/document.xml": docXML,
	})

	p := ingest.NewParser(ingest.DefaultLimits())
	doc, err := p.Parse("security.docx", docxBytes)
	if err != nil {
		t.Fatalf("Parse docx failed: %v", err)
	}
	if doc.SourceFormat != "docx" {
		t.Fatalf("SourceFormat = %q, want docx", doc.SourceFormat)
	}
	if doc.Title != "安全规范" {
		t.Fatalf("Title = %q, want 安全规范", doc.Title)
	}
	if len(doc.Sections) != 2 {
		t.Fatalf("expected 2 sections, got %+v", doc.Sections)
	}
	if doc.Sections[1].HeadingPath != "安全规范 > 审计要求" {
		t.Fatalf("unexpected docx HeadingPath: %q", doc.Sections[1].HeadingPath)
	}
	if !strings.Contains(doc.Sections[1].Text, "防篡改审计事件") {
		t.Fatalf("missing docx body text: %q", doc.Sections[1].Text)
	}
}

func TestParseDOCXRejectsZipBombAndMalformedArchive(t *testing.T) {
	limits := ingest.DefaultLimits()
	limits.MaxZipExpandRatio = 20
	limits.MaxZipUncompressedBytes = 5 * 1024 * 1024
	p := ingest.NewParser(limits)

	// Highly compressible payload (ratio >> 20x).
	bomb := buildHighRatioZipBombDOCX(t)
	if _, err := p.Parse("bomb.docx", bomb); !errors.Is(err, ingest.ErrPayloadLimitExceeded) {
		t.Fatalf("expected ErrPayloadLimitExceeded for zip bomb, got %v", err)
	}

	// Non-ZIP bytes with .docx extension.
	if _, err := p.Parse("bad.docx", []byte("not a zip archive at all")); !errors.Is(err, ingest.ErrMalformedDocument) {
		t.Fatalf("expected ErrMalformedDocument for corrupt docx, got %v", err)
	}

	// Valid ZIP missing word/document.xml.
	missingXML := buildMinimalDOCX(t, map[string]string{"other.txt": "hello"})
	if _, err := p.Parse("missing.docx", missingXML); !errors.Is(err, ingest.ErrMalformedDocument) {
		t.Fatalf("expected ErrMalformedDocument when word/document.xml is missing, got %v", err)
	}
}

func TestParseNativePDFUncompressedAndFlateDecode(t *testing.T) {
	p := ingest.NewParser(ingest.DefaultLimits())

	plainPDF := buildNativeTextPDF(t, "BT /F1 18 Tf 72 720 Td (Aginix Architecture Guide) Tj ET\nBT /F1 12 Tf 72 690 Td [(Hybrid ) -150 (search with pgvector.)] TJ ET", false, 1)
	doc, err := p.Parse("plain.pdf", plainPDF)
	if err != nil {
		t.Fatalf("Parse plain PDF failed: %v", err)
	}
	if doc.SourceFormat != "pdf" || doc.PageCount != 1 {
		t.Fatalf("unexpected plain PDF metadata: format=%q pages=%d", doc.SourceFormat, doc.PageCount)
	}
	if !strings.Contains(doc.RawContent, "Aginix Architecture Guide") || !strings.Contains(doc.RawContent, "Hybrid search with pgvector.") {
		t.Fatalf("unexpected plain PDF text: %q", doc.RawContent)
	}

	flatePDF := buildNativeTextPDF(t, "BT /F1 12 Tf (FlateDecode native PDF text!) Tj ET", true, 2)
	doc2, err := p.Parse("flate.pdf", flatePDF)
	if err != nil {
		t.Fatalf("Parse FlateDecode PDF failed: %v", err)
	}
	if doc2.PageCount != 2 {
		t.Fatalf("expected 2 pages, got %d", doc2.PageCount)
	}
	if !strings.Contains(doc2.RawContent, "FlateDecode native PDF text!") {
		t.Fatalf("unexpected FlateDecode PDF text: %q", doc2.RawContent)
	}
}

func TestParsePDFScannedMalformedAndLimits(t *testing.T) {
	limits := ingest.DefaultLimits()
	limits.MaxPages = 3
	p := ingest.NewParser(limits)

	// Valid PDF structure with objects/pages but zero text -> ErrOCRNotSupported.
	if _, err := p.Parse("scan.pdf", []byte("%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF")); !errors.Is(err, ingest.ErrOCRNotSupported) {
		t.Fatalf("expected ErrOCRNotSupported for empty-text PDF, got %v", err)
	}
	imageOnlyPDF := []byte("%PDF-1.4\n1 0 obj\n<< /Type /Page /Resources << /XObject << /Im0 2 0 R >> >> >>\nendobj\n2 0 obj\n<< /Type /XObject /Subtype /Image /Length 4 >>\nstream\n\x00\x01\x02\x03\nendstream\nendobj\n%%EOF")
	if _, err := p.Parse("image_scan.pdf", imageOnlyPDF); !errors.Is(err, ingest.ErrOCRNotSupported) {
		t.Fatalf("expected ErrOCRNotSupported for image-only PDF, got %v", err)
	}

	// Exceeds MaxPages.
	tooManyPages := buildNativeTextPDF(t, "BT (hello) Tj ET", false, 4)
	if _, err := p.Parse("many.pdf", tooManyPages); !errors.Is(err, ingest.ErrPayloadLimitExceeded) {
		t.Fatalf("expected ErrPayloadLimitExceeded when page count > MaxPages, got %v", err)
	}

	// Malformed non-PDF header.
	if _, err := p.Parse("corrupt.pdf", []byte("NOT-A-PDF-FILE")); !errors.Is(err, ingest.ErrMalformedDocument) {
		t.Fatalf("expected ErrMalformedDocument for invalid PDF header, got %v", err)
	}

	// Corrupt FlateDecode text stream with %%EOF present must return ErrMalformedDocument (400), not ErrOCRNotSupported (422).
	corruptFlateWithEOF := []byte("%PDF-1.4\n1 0 obj\n<< /Type /Page /Contents 2 0 R >>\nendobj\n2 0 obj\n<< /Filter /FlateDecode /Length 12 >>\nstream\nnot-zlib-raw\nendstream\nendobj\n%%EOF\n")
	if _, err := p.Parse("corrupt_flate.pdf", corruptFlateWithEOF); !errors.Is(err, ingest.ErrMalformedDocument) {
		t.Fatalf("expected ErrMalformedDocument for corrupt FlateDecode stream with %%%%EOF, got %v", err)
	}

	// Image-only PDF with FlateDecode raster stream and %%EOF still returns ErrOCRNotSupported (422).
	imageFlateWithEOF := []byte("%PDF-1.4\n1 0 obj\n<< /Type /Page /Resources << /XObject << /Im0 2 0 R >> >> >>\nendobj\n2 0 obj\n<< /Type /XObject /Subtype /Image /Filter /FlateDecode /Length 12 >>\nstream\nnot-zlib-raw\nendstream\nendobj\n%%EOF\n")
	if _, err := p.Parse("image_flate_scan.pdf", imageFlateWithEOF); !errors.Is(err, ingest.ErrOCRNotSupported) {
		t.Fatalf("expected ErrOCRNotSupported for image-only FlateDecode PDF with %%%%EOF, got %v", err)
	}
}

func TestParseUnsupportedFormatFileLimitAndTimeout(t *testing.T) {
	limits := ingest.DefaultLimits()
	limits.MaxFileBytes = 64
	p := ingest.NewParser(limits)

	if _, err := p.Parse("archive.exe", []byte("binary")); !errors.Is(err, ingest.ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat, got %v", err)
	}
	if _, err := p.Parse("big.txt", bytes.Repeat([]byte("a"), 65)); !errors.Is(err, ingest.ErrPayloadLimitExceeded) {
		t.Fatalf("expected ErrPayloadLimitExceeded for oversized file, got %v", err)
	}

	// Pre-expired context must return ErrParseTimeout.
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := p.ParseContext(ctx, "ok.txt", []byte("hello")); !errors.Is(err, ingest.ErrParseTimeout) {
		t.Fatalf("expected ErrParseTimeout for expired context, got %v", err)
	}
}

func TestChunkSectionsOverlapMaxChunksAndContentHash(t *testing.T) {
	longCJK := strings.Repeat("退款对账失败排查指南。", 40)
	chunks, err := ingest.ChunkSections([]ingest.Section{{HeadingPath: "H1", Text: longCJK}}, 50, 10, 50)
	if err != nil {
		t.Fatalf("ChunkSections CJK failed: %v", err)
	}
	if len(chunks) < 5 {
		t.Fatalf("expected multiple chunks, got %d", len(chunks))
	}
	for i, ch := range chunks {
		if ch.ChunkIndex != i {
			t.Fatalf("chunk index mismatch at %d: %d", i, ch.ChunkIndex)
		}
		if len([]rune(ch.Content)) > 50 {
			t.Fatalf("chunk[%d] exceeded maxChars=50: len=%d", i, len([]rune(ch.Content)))
		}
	}

	// Exceeding maxChunks must return ErrPayloadLimitExceeded.
	if _, err := ingest.ChunkSections([]ingest.Section{{Text: longCJK}}, 50, 10, 2); !errors.Is(err, ingest.ErrPayloadLimitExceeded) {
		t.Fatalf("expected ErrPayloadLimitExceeded when chunks > maxChunks, got %v", err)
	}

	// Overlap >= maxChars must fail cleanly without infinite loop.
	if _, err := ingest.ChunkSections([]ingest.Section{{Text: longCJK}}, 50, 50, 10); err == nil {
		t.Fatal("expected error when overlap >= maxChars")
	}

	// ContentHash determinism and sensitivity to title/content.
	h1 := ingest.ComputeContentHash("Title A", "Body 1")
	h2 := ingest.ComputeContentHash("Title A", "Body 1")
	h3 := ingest.ComputeContentHash("Title B", "Body 1")
	h4 := ingest.ComputeContentHash("Title A", "Body 2")
	if len(h1) != 64 || h1 != h2 {
		t.Fatalf("expected deterministic 64-char sha256 hex, got %q vs %q", h1, h2)
	}
	if h1 == h3 || h1 == h4 {
		t.Fatalf("expected distinct hashes for distinct title/content")
	}
}

func TestParsePDFPageTreeFlateBombAndUnicodeCJK(t *testing.T) {
	limits := ingest.DefaultLimits()
	limits.MaxPages = 2
	limits.MaxZipExpandRatio = 10
	p := ingest.NewParser(limits)

	// /Type /Pages container must NOT be counted as a leaf /Type /Page.
	pdfWithPagesNode := []byte("%PDF-1.4\n1 0 obj\n<< /Type /Pages /Count 2 /Kids [2 0 R 3 0 R] >>\nendobj\n2 0 obj\n<< /Type /Page >>\nendobj\n3 0 obj\n<< /Type /Page >>\nendobj\n4 0 obj\n<< /Length 22 >>\nstream\nBT (Page Tree OK) Tj ET\nendstream\nendobj\n%%EOF\n")
	doc, err := p.Parse("tree.pdf", pdfWithPagesNode)
	if err != nil {
		t.Fatalf("expected /Type /Pages container not to inflate page count, got %v", err)
	}
	if doc.PageCount != 2 {
		t.Fatalf("PageCount = %d, want 2", doc.PageCount)
	}

	// PDF FlateDecode bomb exceeding expansion ratio must return ErrPayloadLimitExceeded.
	bombStream := "BT (" + strings.Repeat("A", 512*1024) + ") Tj ET"
	bombPDF := buildNativeTextPDF(t, bombStream, true, 1)
	if _, err := p.Parse("flate_bomb.pdf", bombPDF); !errors.Is(err, ingest.ErrPayloadLimitExceeded) {
		t.Fatalf("expected ErrPayloadLimitExceeded for PDF FlateDecode bomb, got %v", err)
	}

	// UTF-16BE hex string with CJK characters ("退款") -> FEFF 9000 6B3E.
	cjkPDF := buildNativeTextPDF(t, "BT <FEFF90006B3E> Tj ET", false, 1)
	cjkDoc, err := p.Parse("cjk.pdf", cjkPDF)
	if err != nil {
		t.Fatalf("Parse UTF-16BE CJK PDF failed: %v", err)
	}
	if !strings.Contains(cjkDoc.RawContent, "退款") {
		t.Fatalf("expected decoded CJK text 退款, got %q", cjkDoc.RawContent)
	}

	// Multi-entry DOCX where zip bomb hides in a secondary entry (not word/document.xml).
	hiddenBomb := buildMinimalDOCX(t, map[string]string{
		"word/document.xml": `<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>ok</w:t></w:r></w:p></w:body></w:document>`,
		"word/styles.xml":   strings.Repeat("B", 512*1024),
	})
	if _, err := p.Parse("hidden_bomb.docx", hiddenBomb); !errors.Is(err, ingest.ErrPayloadLimitExceeded) {
		t.Fatalf("expected ErrPayloadLimitExceeded for secondary-entry zip bomb, got %v", err)
	}
}

func TestParsePDFCMapBFRangeFFFFDoesNotWrapOrHang(t *testing.T) {
	limits := ingest.DefaultLimits()
	limits.ParseTimeout = 2 * time.Second
	p := ingest.NewParser(limits)

	cmapStream := strings.Join([]string{
		"/CIDInit /ProcSet findresource begin",
		"12 dict begin",
		"begincmap",
		"1 beginbfrange",
		"<FF00> <FFFF> <0041>",
		"endbfrange",
		"endcmap",
		"end",
		"end",
	}, "\n")
	textStream := "BT <FF00FF01> Tj ET"
	pdf := fmt.Sprintf(
		"%%PDF-1.4\n1 0 obj\n<< /Type /Page >>\nendobj\n2 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n3 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n%%%%EOF\n",
		len(cmapStream), cmapStream, len(textStream), textStream,
	)

	start := time.Now()
	doc, err := p.Parse("cmap_ffff.pdf", []byte(pdf))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Parse crafted CMap PDF failed: %v", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("Parse crafted CMap PDF took too long: %v", elapsed)
	}
	if !strings.Contains(doc.RawContent, "AB") {
		t.Fatalf("expected CMap-decoded text AB, got %q", doc.RawContent)
	}
}

func TestCJKHeadingPathNoPanicAndRuneTruncation(t *testing.T) {
	p := ingest.NewParser(ingest.DefaultLimits())

	// 180-250 CJK runes have 540-750 UTF-8 bytes (> 512) and previously panicked when slicing by rune count.
	for _, count := range []int{180, 210, 250} {
		heading := strings.Repeat("退", count)
		md := "# " + heading + "\n\n正文内容。"
		doc, err := p.Parse("cjk_heading.md", []byte(md))
		if err != nil {
			t.Fatalf("Parse CJK heading (%d runes) failed: %v", count, err)
		}
		if len(doc.Sections) != 1 {
			t.Fatalf("expected 1 section, got %d", len(doc.Sections))
		}
		if gotRunes := len([]rune(doc.Sections[0].HeadingPath)); gotRunes != count {
			t.Fatalf("expected HeadingPath rune count %d, got %d", count, gotRunes)
		}
	}

	// > 256 CJK runes must truncate cleanly on a rune boundary at 256 runes.
	overHeading := strings.Repeat("账", 300)
	doc, err := p.Parse("cjk_over.md", []byte("# "+overHeading+"\n\n正文内容。"))
	if err != nil {
		t.Fatalf("Parse long CJK heading failed: %v", err)
	}
	if gotRunes := len([]rune(doc.Sections[0].HeadingPath)); gotRunes != 256 {
		t.Fatalf("expected truncated HeadingPath rune count 256, got %d", gotRunes)
	}
}

func TestParsePDFDeclaredLengthIntOverflowNoPanic(t *testing.T) {
	p := ingest.NewParser(ingest.DefaultLimits())
	pdf := "%PDF-1.4\n1 0 obj\n<< /Type /Page >>\nendobj\n2 0 obj\n<< /Length 9223372036854775807 >>\nstream\nBT (Safe overflow fallback) Tj ET\nendstream\nendobj\n%%EOF\n"

	doc, err := p.Parse("overflow_len.pdf", []byte(pdf))
	if err != nil {
		t.Fatalf("Parse PDF with MaxInt64 /Length failed: %v", err)
	}
	if !strings.Contains(doc.RawContent, "Safe overflow fallback") {
		t.Fatalf("expected fallback stream extraction, got %q", doc.RawContent)
	}
}

func TestParsePDFCMapAmplificationBombAndTimeout(t *testing.T) {
	// 1. Huge single CMap target string must be capped cleanly without OOM.
	limits := ingest.DefaultLimits()
	limits.ParseTimeout = 2 * time.Second
	p := ingest.NewParser(limits)

	hugeTargetHex := strings.Repeat("9000", 2000) // 2000 CJK runes in one bfchar mapping
	cmapHugeTarget := strings.Join([]string{
		"begincmap",
		"1 beginbfchar",
		"<0001> <" + hugeTargetHex + ">",
		"endbfchar",
		"endcmap",
	}, "\n")
	smallTextStream := "BT <0001> Tj ET"
	pdf1 := fmt.Sprintf(
		"%%PDF-1.4\n1 0 obj\n<< /Type /Page >>\nendobj\n2 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n3 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n%%%%EOF\n",
		len(cmapHugeTarget), cmapHugeTarget, len(smallTextStream), smallTextStream,
	)
	doc1, err := p.Parse("cmap_huge_target.pdf", []byte(pdf1))
	if err != nil {
		t.Fatalf("Parse PDF with oversized CMap target failed: %v", err)
	}
	if gotRunes := len([]rune(strings.TrimSpace(doc1.RawContent))); gotRunes > 16 {
		t.Fatalf("expected individual CMap target capped at <= 16 runes, got %d", gotRunes)
	}

	// 2. Cumulative extracted-text amplification bomb (within compressed/decompressed limits,
	//    but expanded text exceeds cumulative extracted-text ceiling) must return ErrPayloadLimitExceeded.
	tightLimits := ingest.DefaultLimits()
	tightLimits.MaxZipUncompressedBytes = 4096
	tightLimits.MaxZipExpandRatio = 20
	tightParser := ingest.NewParser(tightLimits)

	// 16 CJK runes (48 UTF-8 bytes) per 2-byte glyph code => 12x amplification over 4 hex chars.
	cmap16CJK := strings.Join([]string{
		"begincmap",
		"1 beginbfchar",
		"<0001> <" + strings.Repeat("9000", 16) + ">",
		"endbfchar",
		"endcmap",
	}, "\n")
	// 250 glyph codes -> 1000 hex bytes (well under 4096), but expands to 250 * 48 = 12,000 bytes (> 4096).
	bombStream := "BT <" + strings.Repeat("0001", 250) + "> Tj ET"
	pdf2 := fmt.Sprintf(
		"%%PDF-1.4\n1 0 obj\n<< /Type /Page >>\nendobj\n2 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n3 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n%%%%EOF\n",
		len(cmap16CJK), cmap16CJK, len(bombStream), bombStream,
	)
	if _, err := tightParser.Parse("cmap_amp_bomb.pdf", []byte(pdf2)); !errors.Is(err, ingest.ErrPayloadLimitExceeded) {
		t.Fatalf("expected ErrPayloadLimitExceeded for CMap amplification bomb, got %v", err)
	}

	// 3. Cancelled context interrupts PDF stream extraction cleanly with ErrParseTimeout.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	largeStream := "BT " + strings.Repeat("(hello) Tj ", 1000) + "ET"
	pdf3 := buildNativeTextPDF(t, largeStream, false, 1)
	if _, err := p.ParseContext(cancelledCtx, "cancelled.pdf", pdf3); !errors.Is(err, ingest.ErrParseTimeout) {
		t.Fatalf("expected ErrParseTimeout for cancelled context on PDF stream, got %v", err)
	}

	// 4. Unconsumed string/array operands inside BT...ET stay bounded and still decode final Tj.
	manyOperandsStream := "BT " + strings.Repeat("(noise) [(a) -10 (b)] ", 100) + "(final text) Tj ET"
	pdf4 := buildNativeTextPDF(t, manyOperandsStream, false, 1)
	doc4, err := p.Parse("many_operands.pdf", pdf4)
	if err != nil {
		t.Fatalf("Parse PDF with many unconsumed operands failed: %v", err)
	}
	if !strings.Contains(doc4.RawContent, "final text") {
		t.Fatalf("expected final text preserved with bounded operand stack, got %q", doc4.RawContent)
	}
}

func TestSplitLongRunesAbortsEarlyOnMaxChunks(t *testing.T) {
	// Single giant paragraph that would otherwise produce ~25,000 chunks if not bounded early.
	hugePara := strings.Repeat("a", 2_000_000)
	start := time.Now()
	_, err := ingest.ChunkSections([]ingest.Section{{HeadingPath: "Huge", Text: hugePara}}, 100, 20, 5)
	elapsed := time.Since(start)
	if !errors.Is(err, ingest.ErrPayloadLimitExceeded) {
		t.Fatalf("expected ErrPayloadLimitExceeded, got %v", err)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("ChunkSections should abort early on maxChunks, took %v", elapsed)
	}
}

func TestParseDOCXEmptyZipReturnsMalformedDocument(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	p := ingest.NewParser(ingest.DefaultLimits())
	if _, err := p.Parse("empty.docx", buf.Bytes()); !errors.Is(err, ingest.ErrMalformedDocument) {
		t.Fatalf("expected ErrMalformedDocument for empty ZIP DOCX, got %v", err)
	}
}

func buildMinimalDOCX(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func buildHighRatioZipBombDOCX(t *testing.T) []byte {
	t.Helper()
	// 2 MiB of repetitive ASCII compresses down to ~3 KiB (> 500x expansion ratio).
	payload := `<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>` +
		strings.Repeat("A", 2*1024*1024) +
		`</w:t></w:r></w:p></w:body></w:document>`
	return buildMinimalDOCX(t, map[string]string{"word/document.xml": payload})
}

func buildNativeTextPDF(t *testing.T, streamContent string, flate bool, pages int) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	for i := 1; i <= pages; i++ {
		fmt.Fprintf(&buf, "%d 0 obj\n<< /Type /Page /Contents %d 0 R >>\nendobj\n", i, pages+1)
	}
	streamBytes := []byte(streamContent)
	filter := ""
	if flate {
		var zbuf bytes.Buffer
		zw := zlib.NewWriter(&zbuf)
		if _, err := zw.Write(streamBytes); err != nil {
			t.Fatalf("zlib write: %v", err)
		}
		if err := zw.Close(); err != nil {
			t.Fatalf("zlib close: %v", err)
		}
		streamBytes = zbuf.Bytes()
		filter = "/Filter /FlateDecode "
	}
	fmt.Fprintf(&buf, "%d 0 obj\n<< %s/Length %d >>\nstream\n", pages+1, filter, len(streamBytes))
	buf.Write(streamBytes)
	buf.WriteString("\nendstream\nendobj\n%%EOF\n")
	return buf.Bytes()
}
