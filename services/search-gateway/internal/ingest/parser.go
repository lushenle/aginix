package ingest

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/net/html"
)

const (
	// DefaultMaxFileBytes is the default maximum upload file size (10 MiB).
	DefaultMaxFileBytes int64 = 10 * 1024 * 1024
	// DefaultMaxZipExpandRatio is the default maximum ZIP decompression expansion ratio.
	DefaultMaxZipExpandRatio = 20
	// DefaultMaxZipUncompressedBytes is the default maximum uncompressed ZIP size (50 MiB).
	DefaultMaxZipUncompressedBytes int64 = 50 * 1024 * 1024
	// DefaultMaxPages is the default maximum PDF/DOCX page count.
	DefaultMaxPages = 300
	// DefaultMaxChunks is the default maximum chunks per document.
	DefaultMaxChunks = 1000
	// DefaultParseTimeout is the default per-document parse deadline.
	DefaultParseTimeout = 15 * time.Second
	// DefaultChunkMaxChars is the default maximum rune length per chunk.
	DefaultChunkMaxChars = 1000
	// DefaultChunkOverlapChars is the default sliding overlap in runes between chunks.
	DefaultChunkOverlapChars = 150

	maxZipEntries         = 10000
	maxHTMLDepth          = 256
	maxPDFStreams         = 5000
	maxPDFCMapEntries     = 65536
	maxPDFCMapTargetBytes = 64
	maxPDFCMapTargetRunes = 16
	maxPDFOperands        = 32
	maxPDFOperandBytes    = 1024 * 1024 // 1 MiB
	maxPDFArrayItems      = 16384
	maxHeadingLevel       = 6
	maxHeadingPathRunes   = 256
)

var (
	// ErrUnsupportedFormat indicates an unsupported file extension or document format.
	ErrUnsupportedFormat = errors.New("unsupported document format")
	// ErrPayloadLimitExceeded indicates a document violated size, zip ratio, page, or chunk limits.
	ErrPayloadLimitExceeded = errors.New("document exceeds ingest limits")
	// ErrMalformedDocument indicates a corrupt, unreadable, or empty document.
	ErrMalformedDocument = errors.New("malformed document")
	// ErrOCRNotSupported indicates a valid PDF with no extractable native text layer (scanned/image-only).
	ErrOCRNotSupported = errors.New("ocr_not_supported")
	// ErrParseTimeout indicates document parsing exceeded its deadline or was cancelled.
	ErrParseTimeout = errors.New("document parse timeout")
)

// Limits defines strict safety ceilings for untrusted document parsing and chunking.
type Limits struct {
	MaxFileBytes            int64
	MaxZipExpandRatio       int
	MaxZipUncompressedBytes int64
	MaxPages                int
	MaxChunks               int
	ParseTimeout            time.Duration
	ChunkMaxChars           int
	ChunkOverlapChars       int
}

// DefaultLimits returns the production safety defaults for document ingestion.
func DefaultLimits() Limits {
	return Limits{
		MaxFileBytes:            DefaultMaxFileBytes,
		MaxZipExpandRatio:       DefaultMaxZipExpandRatio,
		MaxZipUncompressedBytes: DefaultMaxZipUncompressedBytes,
		MaxPages:                DefaultMaxPages,
		MaxChunks:               DefaultMaxChunks,
		ParseTimeout:            DefaultParseTimeout,
		ChunkMaxChars:           DefaultChunkMaxChars,
		ChunkOverlapChars:       DefaultChunkOverlapChars,
	}
}

// ParsedDocument holds the extracted structure and normalized text of a parsed file.
type ParsedDocument struct {
	Title        string
	SourceFormat string
	RawContent   string
	Sections     []Section
	PageCount    int
}

// Parser safely extracts structured sections from PDF, DOCX, Markdown, HTML, and TXT inputs.
type Parser struct {
	limits Limits
}

// NewParser constructs a Parser with defaults applied for any unset limit fields.
func NewParser(limits Limits) *Parser {
	def := DefaultLimits()
	if limits.MaxFileBytes <= 0 {
		limits.MaxFileBytes = def.MaxFileBytes
	}
	if limits.MaxZipExpandRatio <= 0 {
		limits.MaxZipExpandRatio = def.MaxZipExpandRatio
	}
	if limits.MaxZipUncompressedBytes <= 0 {
		limits.MaxZipUncompressedBytes = def.MaxZipUncompressedBytes
	}
	if limits.MaxPages <= 0 {
		limits.MaxPages = def.MaxPages
	}
	if limits.MaxChunks <= 0 {
		limits.MaxChunks = def.MaxChunks
	}
	if limits.ParseTimeout <= 0 {
		limits.ParseTimeout = def.ParseTimeout
	}
	if limits.ChunkMaxChars <= 0 {
		limits.ChunkMaxChars = def.ChunkMaxChars
	}
	if limits.ChunkOverlapChars < 0 {
		limits.ChunkOverlapChars = 0
	}
	return &Parser{limits: limits}
}

// Limits returns the active limits enforced by the parser.
func (p *Parser) Limits() Limits {
	return p.limits
}

// Parse parses data using a background context bounded by Limits.ParseTimeout.
func (p *Parser) Parse(filename string, data []byte) (ParsedDocument, error) {
	return p.ParseContext(context.Background(), filename, data)
}

// ParseContext parses data under ctx with Limits.ParseTimeout applied.
func (p *Parser) ParseContext(ctx context.Context, filename string, data []byte) (ParsedDocument, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := checkContext(ctx); err != nil {
		return ParsedDocument{}, err
	}
	parseCtx, cancel := context.WithTimeout(ctx, p.limits.ParseTimeout)
	defer cancel()

	if len(data) == 0 {
		return ParsedDocument{}, ErrMalformedDocument
	}
	if int64(len(data)) > p.limits.MaxFileBytes {
		return ParsedDocument{}, ErrPayloadLimitExceeded
	}

	format, err := detectFormat(filename)
	if err != nil {
		return ParsedDocument{}, err
	}

	switch format {
	case "md", "txt":
		return p.parseText(parseCtx, format, data)
	case "html":
		return p.parseHTML(parseCtx, data)
	case "docx":
		return p.parseDOCX(parseCtx, data)
	case "pdf":
		return p.parsePDF(parseCtx, data)
	default:
		return ParsedDocument{}, ErrUnsupportedFormat
	}
}

func checkContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrParseTimeout, err)
	}
	return nil
}

func detectFormat(filename string) (string, error) {
	ext := strings.ToLower(strings.TrimSpace(filepath.Ext(filename)))
	switch ext {
	case ".pdf":
		return "pdf", nil
	case ".docx":
		return "docx", nil
	case ".md", ".markdown":
		return "md", nil
	case ".html", ".htm":
		return "html", nil
	case ".txt":
		return "txt", nil
	default:
		return "", ErrUnsupportedFormat
	}
}

// --- Markdown / Plain Text ---

func (p *Parser) parseText(ctx context.Context, format string, data []byte) (ParsedDocument, error) {
	cleaned := sanitizeText(string(data))
	lines := strings.Split(cleaned, "\n")

	var stack [maxHeadingLevel]string
	var sections []Section
	var buf strings.Builder
	var title string
	currentHeading := ""
	inFence := false
	fenceChar := byte(0)

	flush := func() {
		txt := strings.TrimSpace(buf.String())
		buf.Reset()
		if txt != "" {
			sections = append(sections, Section{
				HeadingPath: currentHeading,
				Text:        txt,
			})
		}
	}

	for i, line := range lines {
		if i%256 == 0 {
			if err := checkContext(ctx); err != nil {
				return ParsedDocument{}, err
			}
		}
		trimmed := strings.TrimSpace(line)
		if format == "md" && isFenceLine(trimmed, inFence, fenceChar) {
			if !inFence {
				inFence = true
				fenceChar = trimmed[0]
			} else {
				inFence = false
				fenceChar = 0
			}
			buf.WriteString(line)
			buf.WriteByte('\n')
			continue
		}
		if !inFence {
			if level, heading, ok := parseATXHeading(trimmed); ok {
				flush()
				if title == "" {
					title = heading
				}
				currentHeading = updateHeadingStack(&stack, level, heading)
				continue
			}
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	flush()

	if len(sections) == 0 && title != "" {
		sections = append(sections, Section{HeadingPath: title, Text: title})
	}
	raw := joinSections(sections)
	if strings.TrimSpace(raw) == "" {
		return ParsedDocument{}, ErrMalformedDocument
	}
	return ParsedDocument{
		Title:        title,
		SourceFormat: format,
		RawContent:   raw,
		Sections:     sections,
		PageCount:    1,
	}, nil
}

func isFenceLine(trimmed string, inFence bool, fenceChar byte) bool {
	if len(trimmed) < 3 {
		return false
	}
	if inFence {
		return trimmed[0] == fenceChar && trimmed[1] == fenceChar && trimmed[2] == fenceChar
	}
	return (trimmed[0] == '`' && trimmed[1] == '`' && trimmed[2] == '`') ||
		(trimmed[0] == '~' && trimmed[1] == '~' && trimmed[2] == '~')
}

func parseATXHeading(trimmed string) (int, string, bool) {
	if !strings.HasPrefix(trimmed, "#") {
		return 0, "", false
	}
	level := 0
	for level < len(trimmed) && level < maxHeadingLevel && trimmed[level] == '#' {
		level++
	}
	if level == 0 || level >= len(trimmed) || trimmed[level] != ' ' {
		return 0, "", false
	}
	heading := strings.TrimSpace(trimmed[level:])
	heading = strings.TrimRight(heading, "# ")
	heading = strings.TrimSpace(heading)
	if heading == "" {
		return 0, "", false
	}
	return level, heading, true
}

func updateHeadingStack(stack *[maxHeadingLevel]string, level int, text string) string {
	if level < 1 {
		level = 1
	}
	if level > maxHeadingLevel {
		level = maxHeadingLevel
	}
	stack[level-1] = text
	for i := level; i < maxHeadingLevel; i++ {
		stack[i] = ""
	}
	parts := make([]string, 0, level)
	for i := 0; i < level; i++ {
		if stack[i] != "" {
			parts = append(parts, stack[i])
		}
	}
	joined := strings.Join(parts, " > ")
	runes := []rune(joined)
	if len(runes) > maxHeadingPathRunes {
		joined = string(runes[:maxHeadingPathRunes])
	}
	return joined
}

// --- HTML ---

func (p *Parser) parseHTML(ctx context.Context, data []byte) (ParsedDocument, error) {
	root, err := html.Parse(bytes.NewReader(data))
	if err != nil {
		return ParsedDocument{}, ErrMalformedDocument
	}

	var stack [maxHeadingLevel]string
	var sections []Section
	var buf strings.Builder
	var title string
	var h1Title string
	currentHeading := ""
	nodesVisited := 0

	flush := func() {
		txt := cleanBlockText(buf.String())
		buf.Reset()
		if txt != "" {
			sections = append(sections, Section{
				HeadingPath: currentHeading,
				Text:        txt,
			})
		}
	}

	var walk func(n *html.Node, depth int) error
	walk = func(n *html.Node, depth int) error {
		if n == nil || depth > maxHTMLDepth {
			return nil
		}
		nodesVisited++
		if nodesVisited%256 == 0 {
			if err := checkContext(ctx); err != nil {
				return err
			}
		}
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			switch tag {
			case "script", "style", "noscript", "template", "iframe", "svg", "head":
				if tag == "head" {
					for c := n.FirstChild; c != nil; c = c.NextSibling {
						if c.Type == html.ElementNode && strings.EqualFold(c.Data, "title") && title == "" {
							title = collapseSpaces(extractHTMLText(c, depth+1))
						}
					}
				}
				return nil
			case "h1", "h2", "h3", "h4", "h5", "h6":
				flush()
				level := int(tag[1] - '0')
				heading := collapseSpaces(extractHTMLText(n, depth+1))
				if heading != "" {
					if level == 1 && h1Title == "" {
						h1Title = heading
					}
					currentHeading = updateHeadingStack(&stack, level, heading)
				}
				return nil
			case "br":
				buf.WriteByte('\n')
				return nil
			}
			isBlock := isHTMLBlockTag(tag)
			if isBlock && buf.Len() > 0 {
				buf.WriteString("\n\n")
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				if err := walk(c, depth+1); err != nil {
					return err
				}
			}
			if isBlock && buf.Len() > 0 {
				buf.WriteString("\n\n")
			}
			return nil
		}
		if n.Type == html.TextNode {
			txt := collapseSpaces(sanitizeText(n.Data))
			if txt != "" {
				if buf.Len() > 0 {
					last := buf.String()[buf.Len()-1]
					if last != '\n' && last != ' ' {
						buf.WriteByte(' ')
					}
				}
				buf.WriteString(txt)
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if err := walk(c, depth+1); err != nil {
				return err
			}
		}
		return nil
	}

	if err := walk(root, 0); err != nil {
		return ParsedDocument{}, err
	}
	flush()

	if h1Title != "" {
		title = h1Title
	}
	raw := joinSections(sections)
	if strings.TrimSpace(raw) == "" {
		return ParsedDocument{}, ErrMalformedDocument
	}
	return ParsedDocument{
		Title:        title,
		SourceFormat: "html",
		RawContent:   raw,
		Sections:     sections,
		PageCount:    1,
	}, nil
}

func extractHTMLText(n *html.Node, depth int) string {
	if n == nil || depth > maxHTMLDepth {
		return ""
	}
	var b strings.Builder
	var walk func(*html.Node, int)
	walk = func(cur *html.Node, d int) {
		if cur == nil || d > maxHTMLDepth {
			return
		}
		if cur.Type == html.ElementNode {
			switch strings.ToLower(cur.Data) {
			case "script", "style", "noscript":
				return
			}
		}
		if cur.Type == html.TextNode {
			b.WriteString(sanitizeText(cur.Data))
			b.WriteByte(' ')
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c, d+1)
		}
	}
	walk(n, depth)
	return b.String()
}

func isHTMLBlockTag(tag string) bool {
	switch tag {
	case "p", "div", "section", "article", "main", "aside", "header", "footer", "nav",
		"li", "ul", "ol", "blockquote", "pre", "table", "tr", "td", "th", "dt", "dd", "hr", "figcaption":
		return true
	default:
		return false
	}
}

// --- DOCX ---

func (p *Parser) parseDOCX(ctx context.Context, data []byte) (ParsedDocument, error) {
	if len(data) < 4 || data[0] != 'P' || data[1] != 'K' {
		return ParsedDocument{}, ErrMalformedDocument
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return ParsedDocument{}, ErrMalformedDocument
	}
	if len(zr.File) == 0 {
		return ParsedDocument{}, ErrMalformedDocument
	}
	if len(zr.File) > maxZipEntries {
		return ParsedDocument{}, ErrPayloadLimitExceeded
	}

	maxUncompressed := p.effectiveUncompressedLimit(int64(len(data)))
	var totalRead int64
	var docXML []byte
	foundDocXML := false

	for _, f := range zr.File {
		if err := checkContext(ctx); err != nil {
			return ParsedDocument{}, err
		}
		// Fast fail on declared uncompressed size, then ALWAYS verify via bounded stream read
		// so lying ZIP headers cannot bypass the ceiling.
		if f.UncompressedSize64 > uint64(maxUncompressed) {
			return ParsedDocument{}, ErrPayloadLimitExceeded
		}
		remaining := maxUncompressed - totalRead
		if remaining < 0 {
			return ParsedDocument{}, ErrPayloadLimitExceeded
		}

		rc, err := f.Open()
		if err != nil {
			return ParsedDocument{}, ErrMalformedDocument
		}

		isDocumentXML := f.Name == "word/document.xml"
		if isDocumentXML {
			foundDocXML = true
			limited := io.LimitReader(rc, remaining+1)
			body, readErr := io.ReadAll(limited)
			_ = rc.Close()
			if readErr != nil {
				return ParsedDocument{}, ErrMalformedDocument
			}
			totalRead += int64(len(body))
			if totalRead > maxUncompressed {
				return ParsedDocument{}, ErrPayloadLimitExceeded
			}
			docXML = body
		} else {
			n, copyErr := io.Copy(io.Discard, io.LimitReader(rc, remaining+1))
			_ = rc.Close()
			if copyErr != nil {
				return ParsedDocument{}, ErrMalformedDocument
			}
			totalRead += n
			if totalRead > maxUncompressed {
				return ParsedDocument{}, ErrPayloadLimitExceeded
			}
		}
	}

	if !foundDocXML || len(docXML) == 0 {
		return ParsedDocument{}, ErrMalformedDocument
	}
	return p.parseDOCXDocumentXML(ctx, docXML)
}

func (p *Parser) effectiveUncompressedLimit(compressedBytes int64) int64 {
	limit := p.limits.MaxZipUncompressedBytes
	if p.limits.MaxZipExpandRatio > 0 && compressedBytes > 0 {
		ratio := int64(p.limits.MaxZipExpandRatio)
		if compressedBytes <= limit/ratio {
			ratioCap := compressedBytes * ratio
			if ratioCap < limit {
				limit = ratioCap
			}
		}
	}
	return limit
}

func (p *Parser) parseDOCXDocumentXML(ctx context.Context, docXML []byte) (ParsedDocument, error) {
	dec := xml.NewDecoder(bytes.NewReader(docXML))

	var stack [maxHeadingLevel]string
	var sections []Section
	var secBuf strings.Builder
	var paraBuf strings.Builder
	var title string
	currentHeading := ""
	inParagraph := false
	inText := false
	paraHeadingLevel := 0
	paraIsTitle := false
	pageCount := 1
	tokens := 0

	flushSection := func() {
		txt := cleanBlockText(secBuf.String())
		secBuf.Reset()
		if txt != "" {
			sections = append(sections, Section{
				HeadingPath: currentHeading,
				Text:        txt,
			})
		}
	}

	for {
		tokens++
		if tokens%512 == 0 {
			if err := checkContext(ctx); err != nil {
				return ParsedDocument{}, err
			}
		}
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ParsedDocument{}, ErrMalformedDocument
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "p":
				inParagraph = true
				paraBuf.Reset()
				paraHeadingLevel = 0
				paraIsTitle = false
			case "pStyle":
				if inParagraph {
					for _, attr := range t.Attr {
						if attr.Name.Local == "val" {
							lvl, isTitle := parseDOCXStyleHeading(attr.Value)
							if lvl > 0 {
								paraHeadingLevel = lvl
							}
							if isTitle {
								paraIsTitle = true
							}
						}
					}
				}
			case "outlineLvl":
				if inParagraph && paraHeadingLevel == 0 {
					for _, attr := range t.Attr {
						if attr.Name.Local == "val" {
							if v, convErr := strconv.Atoi(strings.TrimSpace(attr.Value)); convErr == nil && v >= 0 && v < maxHeadingLevel {
								paraHeadingLevel = v + 1
							}
						}
					}
				}
			case "t":
				if inParagraph {
					inText = true
				}
			case "tab":
				if inParagraph {
					paraBuf.WriteByte('\t')
				}
			case "br":
				if inParagraph {
					isPageBreak := false
					for _, attr := range t.Attr {
						if attr.Name.Local == "type" && strings.EqualFold(attr.Value, "page") {
							isPageBreak = true
						}
					}
					if isPageBreak {
						pageCount++
						if pageCount > p.limits.MaxPages {
							return ParsedDocument{}, ErrPayloadLimitExceeded
						}
					}
					paraBuf.WriteByte('\n')
				}
			case "lastRenderedPageBreak":
				pageCount++
				if pageCount > p.limits.MaxPages {
					return ParsedDocument{}, ErrPayloadLimitExceeded
				}
			case "cr":
				if inParagraph {
					paraBuf.WriteByte('\n')
				}
			}
		case xml.CharData:
			if inParagraph && inText {
				paraBuf.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t":
				inText = false
			case "p":
				inParagraph = false
				inText = false
				paraText := strings.TrimSpace(sanitizeText(paraBuf.String()))
				paraBuf.Reset()
				if paraText == "" {
					continue
				}
				if paraIsTitle && title == "" {
					title = collapseSpaces(paraText)
				}
				if paraHeadingLevel > 0 {
					flushSection()
					hText := collapseSpaces(paraText)
					if title == "" {
						title = hText
					}
					currentHeading = updateHeadingStack(&stack, paraHeadingLevel, hText)
					continue
				}
				if secBuf.Len() > 0 {
					secBuf.WriteString("\n\n")
				}
				secBuf.WriteString(paraText)
			}
		}
	}
	flushSection()

	raw := joinSections(sections)
	if strings.TrimSpace(raw) == "" {
		return ParsedDocument{}, ErrMalformedDocument
	}
	return ParsedDocument{
		Title:        title,
		SourceFormat: "docx",
		RawContent:   raw,
		Sections:     sections,
		PageCount:    pageCount,
	}, nil
}

func parseDOCXStyleHeading(val string) (level int, isTitle bool) {
	lower := strings.ToLower(strings.TrimSpace(val))
	if lower == "title" {
		return 1, true
	}
	trimmed := strings.ReplaceAll(lower, " ", "")
	if strings.HasPrefix(trimmed, "heading") && len(trimmed) == len("heading")+1 {
		d := trimmed[len("heading")]
		if d >= '1' && d <= '6' {
			return int(d - '0'), false
		}
	}
	return 0, false
}

// --- Native Text PDF ---

func (p *Parser) parsePDF(ctx context.Context, data []byte) (ParsedDocument, error) {
	headerWindow := data
	if len(headerWindow) > 1024 {
		headerWindow = headerWindow[:1024]
	}
	if !bytes.Contains(headerWindow, []byte("%PDF-")) {
		return ParsedDocument{}, ErrMalformedDocument
	}

	hasObj := bytes.Contains(data, []byte("obj")) && bytes.Contains(data, []byte("endobj"))
	hasEOF := bytes.Contains(data, []byte("%%EOF"))
	pageCount := countPDFPages(data)
	if !hasObj && !hasEOF && pageCount == 0 {
		return ParsedDocument{}, ErrMalformedDocument
	}
	if pageCount > p.limits.MaxPages {
		return ParsedDocument{}, ErrPayloadLimitExceeded
	}

	maxDecompressed := p.effectiveUncompressedLimit(int64(len(data)))
	var totalDecompressed int64
	var streams [][]byte
	cmap := make(map[uint16]string)
	hadCorruptStream := false

	pos := 0
	streamCount := 0
	for pos < len(data) {
		if streamCount%32 == 0 {
			if err := checkContext(ctx); err != nil {
				return ParsedDocument{}, err
			}
		}
		idx := bytes.Index(data[pos:], []byte("stream"))
		if idx < 0 {
			break
		}
		streamPos := pos + idx
		// Avoid matching "endstream".
		if streamPos >= 3 && bytes.Equal(data[streamPos-3:streamPos], []byte("end")) {
			pos = streamPos + len("stream")
			continue
		}
		after := streamPos + len("stream")
		if after >= len(data) {
			break
		}
		// PDF spec: "stream" must be followed by CRLF or LF (optional CR).
		var contentStart int
		if data[after] == '\r' && after+1 < len(data) && data[after+1] == '\n' {
			contentStart = after + 2
		} else if data[after] == '\n' {
			contentStart = after + 1
		} else {
			pos = after
			continue
		}

		streamCount++
		if streamCount > maxPDFStreams {
			return ParsedDocument{}, ErrPayloadLimitExceeded
		}

		dict := extractPrecedingPDFDict(data, streamPos)
		contentEnd := -1
		if declaredLen, ok := parsePDFDictLength(dict); ok && declaredLen >= 0 && declaredLen <= len(data)-contentStart {
			declaredEnd := contentStart + declaredLen
			// Verify endstream follows near declaredEnd.
			probeEnd := len(data)
			if len(data)-declaredEnd > 32 {
				probeEnd = declaredEnd + 32
			}
			if bytes.Contains(data[declaredEnd:probeEnd], []byte("endstream")) {
				contentEnd = declaredEnd
			}
		}
		if contentEnd < 0 {
			relEnd := bytes.Index(data[contentStart:], []byte("endstream"))
			if relEnd < 0 {
				break
			}
			contentEnd = contentStart + relEnd
		}
		rawStream := data[contentStart:contentEnd]
		pos = contentEnd + len("endstream")

		// Skip raster image and binary font streams.
		if isPDFNonTextDict(dict) {
			continue
		}

		var decoded []byte
		if bytes.Contains(dict, []byte("/FlateDecode")) {
			remaining := maxDecompressed - totalDecompressed
			if remaining < 0 {
				return ParsedDocument{}, ErrPayloadLimitExceeded
			}
			zr, zErr := zlib.NewReader(bytes.NewReader(bytes.TrimLeft(rawStream, "\r\n")))
			if zErr != nil {
				hadCorruptStream = true
				continue
			}
			out, readErr := io.ReadAll(io.LimitReader(zr, remaining+1))
			_ = zr.Close()
			if readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF) {
				hadCorruptStream = true
				continue
			}
			totalDecompressed += int64(len(out))
			if totalDecompressed > maxDecompressed {
				return ParsedDocument{}, ErrPayloadLimitExceeded
			}
			decoded = out
		} else if !bytes.Contains(dict, []byte("/Filter")) {
			totalDecompressed += int64(len(rawStream))
			if totalDecompressed > maxDecompressed {
				return ParsedDocument{}, ErrPayloadLimitExceeded
			}
			decoded = rawStream
		} else {
			// Unsupported binary stream filter (e.g. DCTDecode/JPXDecode for scanned images).
			continue
		}

		if bytes.Contains(decoded, []byte("begincmap")) {
			if err := parseToUnicodeCMap(ctx, decoded, cmap); err != nil {
				return ParsedDocument{}, err
			}
			continue
		}
		streams = append(streams, decoded)
	}

	maxExtractedTextBytes := maxDecompressed
	var totalExtractedBytes int64
	var textBuf strings.Builder
	for _, st := range streams {
		if err := checkContext(ctx); err != nil {
			return ParsedDocument{}, err
		}
		remaining := maxExtractedTextBytes - totalExtractedBytes
		if remaining < 0 {
			return ParsedDocument{}, ErrPayloadLimitExceeded
		}
		extracted, err := extractPDFTextFromStream(ctx, st, cmap, remaining)
		if err != nil {
			return ParsedDocument{}, err
		}
		if trimmed := strings.TrimSpace(extracted); trimmed != "" {
			sep := int64(0)
			if textBuf.Len() > 0 {
				sep = 2
			}
			if totalExtractedBytes+sep+int64(len(trimmed)) > maxExtractedTextBytes {
				return ParsedDocument{}, ErrPayloadLimitExceeded
			}
			if sep > 0 {
				textBuf.WriteString("\n\n")
			}
			textBuf.WriteString(trimmed)
			totalExtractedBytes += sep + int64(len(trimmed))
		}
	}

	cleaned := cleanBlockText(sanitizeText(textBuf.String()))
	if !hasPrintableContent(cleaned) {
		if hadCorruptStream {
			return ParsedDocument{}, ErrMalformedDocument
		}
		return ParsedDocument{}, ErrOCRNotSupported
	}

	if pageCount == 0 {
		pageCount = 1
	}
	sections := []Section{{HeadingPath: "", Text: cleaned}}
	return ParsedDocument{
		Title:        "",
		SourceFormat: "pdf",
		RawContent:   cleaned,
		Sections:     sections,
		PageCount:    pageCount,
	}, nil
}

func countPDFPages(data []byte) int {
	count := 0
	pos := 0
	for pos < len(data) {
		idx := bytes.Index(data[pos:], []byte("/Type"))
		if idx < 0 {
			break
		}
		i := pos + idx + len("/Type")
		for i < len(data) && isPDFWhitespace(data[i]) {
			i++
		}
		if i+len("/Page") <= len(data) && bytes.Equal(data[i:i+len("/Page")], []byte("/Page")) {
			next := i + len("/Page")
			if next == len(data) || !isPDFNameChar(data[next]) {
				count++
			}
			pos = next
			continue
		}
		pos = i
	}
	return count
}

func extractPrecedingPDFDict(data []byte, streamPos int) []byte {
	windowStart := streamPos - 4096
	if windowStart < 0 {
		windowStart = 0
	}
	window := data[windowStart:streamPos]
	dictStart := bytes.LastIndex(window, []byte("<<"))
	dictEnd := bytes.LastIndex(window, []byte(">>"))
	if dictStart >= 0 && dictEnd > dictStart {
		return window[dictStart : dictEnd+2]
	}
	return nil
}

func parsePDFDictLength(dict []byte) (int, bool) {
	idx := bytes.Index(dict, []byte("/Length"))
	if idx < 0 {
		return 0, false
	}
	i := idx + len("/Length")
	if i < len(dict) && isPDFNameChar(dict[i]) {
		return 0, false
	}
	for i < len(dict) && isPDFWhitespace(dict[i]) {
		i++
	}
	start := i
	for i < len(dict) && dict[i] >= '0' && dict[i] <= '9' {
		i++
	}
	if i == start {
		return 0, false
	}
	// Reject indirect reference like "/Length 12 0 R".
	j := i
	for j < len(dict) && isPDFWhitespace(dict[j]) {
		j++
	}
	if j < len(dict) && dict[j] >= '0' && dict[j] <= '9' {
		return 0, false
	}
	val, err := strconv.Atoi(string(dict[start:i]))
	if err != nil {
		return 0, false
	}
	return val, true
}

func isPDFNonTextDict(dict []byte) bool {
	if len(dict) == 0 {
		return false
	}
	return bytes.Contains(dict, []byte("/Subtype /Image")) ||
		bytes.Contains(dict, []byte("/Subtype/Image")) ||
		bytes.Contains(dict, []byte("/DCTDecode")) ||
		bytes.Contains(dict, []byte("/JPXDecode")) ||
		bytes.Contains(dict, []byte("/CCITTFaxDecode")) ||
		bytes.Contains(dict, []byte("/JBIG2Decode"))
}

func parseToUnicodeCMap(ctx context.Context, stream []byte, cmap map[uint16]string) error {
	lines := strings.Split(string(stream), "\n")
	inBFChar := false
	inBFRange := false
	ops := 0
	for i, rawLine := range lines {
		if i%64 == 0 {
			if err := checkContext(ctx); err != nil {
				return err
			}
		}
		if len(cmap) >= maxPDFCMapEntries || ops >= maxPDFCMapEntries {
			return nil
		}
		line := strings.TrimSpace(rawLine)
		switch {
		case strings.Contains(line, "beginbfchar"):
			inBFChar = true
			continue
		case strings.Contains(line, "endbfchar"):
			inBFChar = false
			continue
		case strings.Contains(line, "beginbfrange"):
			inBFRange = true
			continue
		case strings.Contains(line, "endbfrange"):
			inBFRange = false
			continue
		}
		if inBFChar {
			hexTokens := extractAngleHexTokens(line)
			if len(hexTokens) >= 2 {
				if code, ok := parseHexUint16(hexTokens[0]); ok {
					if s := decodePDFUnicodeHex(hexTokens[1]); s != "" {
						if _, exists := cmap[code]; !exists && len(cmap) >= maxPDFCMapEntries {
							return nil
						}
						cmap[code] = s
						ops++
					}
				}
			}
		} else if inBFRange {
			hexTokens := extractAngleHexTokens(line)
			if len(hexTokens) >= 3 {
				startCode, ok1 := parseHexUint16(hexTokens[0])
				endCode, ok2 := parseHexUint16(hexTokens[1])
				dstStart, ok3 := parseHexUint16(hexTokens[2])
				if ok1 && ok2 && ok3 && endCode >= startCode && endCode-startCode <= 256 {
					for c := uint32(startCode); c <= uint32(endCode); c++ {
						if ops >= maxPDFCMapEntries {
							return nil
						}
						code := uint16(c)
						if _, exists := cmap[code]; !exists && len(cmap) >= maxPDFCMapEntries {
							return nil
						}
						r := rune(uint32(dstStart) + (c - uint32(startCode)))
						cmap[code] = string(r)
						ops++
					}
				}
			}
		}
	}
	return nil
}

func extractAngleHexTokens(s string) []string {
	out := make([]string, 0, 3)
	for i := 0; i < len(s); i++ {
		if s[i] == '<' {
			end := strings.IndexByte(s[i+1:], '>')
			if end < 0 {
				break
			}
			out = append(out, s[i+1:i+1+end])
			if len(out) >= 3 {
				break
			}
			i += end + 1
		}
	}
	return out
}

func parseHexUint16(h string) (uint16, bool) {
	v, err := strconv.ParseUint(strings.TrimSpace(h), 16, 16)
	if err != nil {
		return 0, false
	}
	return uint16(v), true
}

func decodePDFUnicodeHex(h string) string {
	h = strings.TrimSpace(h)
	if len(h) == 0 {
		return ""
	}
	maxHexChars := maxPDFCMapTargetBytes * 2
	if len(h) > maxHexChars {
		h = h[:maxHexChars]
	}
	if len(h)%2 == 1 {
		h += "0"
	}
	raw, err := hex.DecodeString(h)
	if err != nil || len(raw) == 0 {
		return ""
	}
	var s string
	if len(raw)%2 == 0 {
		u16 := make([]uint16, len(raw)/2)
		for i := 0; i < len(u16); i++ {
			u16[i] = uint16(raw[2*i])<<8 | uint16(raw[2*i+1])
		}
		s = string(utf16.Decode(u16))
	} else {
		s = string(raw)
	}
	if runes := []rune(s); len(runes) > maxPDFCMapTargetRunes {
		s = string(runes[:maxPDFCMapTargetRunes])
	}
	if len(s) > maxPDFCMapTargetBytes {
		var b strings.Builder
		for _, r := range s {
			rLen := utf8.RuneLen(r)
			if rLen < 0 {
				rLen = utf8.RuneLen(utf8.RuneError)
			}
			if b.Len()+rLen > maxPDFCMapTargetBytes {
				break
			}
			b.WriteRune(r)
		}
		s = b.String()
	}
	return s
}

type pdfTokenKind int

const (
	pdfTokString pdfTokenKind = iota
	pdfTokArray
	pdfTokWord
)

type pdfToken struct {
	kind     pdfTokenKind
	str      string
	items    []pdfToken
	byteSize int
}

func extractPDFTextFromStream(ctx context.Context, stream []byte, cmap map[uint16]string, maxTextBytes int64) (string, error) {
	var out strings.Builder
	var lastByte byte
	var operands []pdfToken
	operandBytes := 0
	inText := false

	clearOperands := func() {
		operands = operands[:0]
		operandBytes = 0
	}
	pushOperand := func(tok pdfToken) {
		if tok.byteSize > maxPDFOperandBytes {
			return
		}
		for len(operands) >= maxPDFOperands || (len(operands) > 0 && operandBytes+tok.byteSize > maxPDFOperandBytes) {
			operandBytes -= operands[0].byteSize
			operands = operands[1:]
		}
		operands = append(operands, tok)
		operandBytes += tok.byteSize
	}
	writeText := func(s string) error {
		if s == "" {
			return nil
		}
		if int64(out.Len())+int64(len(s)) > maxTextBytes {
			return ErrPayloadLimitExceeded
		}
		out.WriteString(s)
		lastByte = s[len(s)-1]
		return nil
	}
	writeByte := func(b byte) error {
		if int64(out.Len())+1 > maxTextBytes {
			return ErrPayloadLimitExceeded
		}
		out.WriteByte(b)
		lastByte = b
		return nil
	}
	operandDecodeLimit := func() int64 {
		rem := maxTextBytes - int64(out.Len())
		if rem < 0 {
			return 0
		}
		if rem > maxPDFOperandBytes {
			return maxPDFOperandBytes
		}
		return rem
	}

	i := 0
	n := len(stream)
	steps := 0
	for i < n {
		steps++
		if steps%256 == 0 {
			if err := checkContext(ctx); err != nil {
				return "", err
			}
		}
		b := stream[i]
		if isPDFWhitespace(b) {
			i++
			continue
		}
		// PDF comment until newline.
		if b == '%' {
			for i < n && stream[i] != '\n' && stream[i] != '\r' {
				i++
			}
			continue
		}
		// Literal string (...).
		if b == '(' {
			s, next, err := readPDFLiteralString(ctx, stream, i, inText, maxPDFOperandBytes)
			if err != nil {
				return "", err
			}
			if inText {
				decoded, decErr := decodePDFStringBytes(ctx, s, cmap, operandDecodeLimit())
				if decErr != nil {
					return "", decErr
				}
				if len(decoded) > maxPDFOperandBytes {
					return "", ErrPayloadLimitExceeded
				}
				pushOperand(pdfToken{kind: pdfTokString, str: decoded, byteSize: len(decoded)})
			}
			i = next
			continue
		}
		// Hex string <...> (but not dict <<...>>).
		if b == '<' {
			if i+1 < n && stream[i+1] == '<' {
				i += 2
				continue
			}
			s, next, err := readPDFHexString(ctx, stream, i, inText, maxPDFOperandBytes)
			if err != nil {
				return "", err
			}
			if inText {
				decoded, decErr := decodePDFStringBytes(ctx, s, cmap, operandDecodeLimit())
				if decErr != nil {
					return "", decErr
				}
				if len(decoded) > maxPDFOperandBytes {
					return "", ErrPayloadLimitExceeded
				}
				pushOperand(pdfToken{kind: pdfTokString, str: decoded, byteSize: len(decoded)})
			}
			i = next
			continue
		}
		if b == '>' && i+1 < n && stream[i+1] == '>' {
			i += 2
			continue
		}
		// Array [...].
		if b == '[' {
			arr, arrBytes, next, err := readPDFArray(ctx, stream, i, cmap, inText, operandDecodeLimit())
			if err != nil {
				return "", err
			}
			if inText {
				pushOperand(pdfToken{kind: pdfTokArray, items: arr, byteSize: arrBytes})
			}
			i = next
			continue
		}
		if b == ']' {
			i++
			continue
		}
		// Operator or number/name word.
		start := i
		if b == '/' {
			i++
		}
		for i < n && !isPDFWhitespace(stream[i]) && !isPDFDelimiter(stream[i]) {
			i++
		}
		if i == start {
			i++
			continue
		}
		word := string(stream[start:i])

		switch word {
		case "BT":
			inText = true
			if out.Len() > 0 && lastByte != '\n' {
				if err := writeByte('\n'); err != nil {
					return "", err
				}
			}
			clearOperands()
		case "ET":
			inText = false
			if out.Len() > 0 && lastByte != '\n' {
				if err := writeByte('\n'); err != nil {
					return "", err
				}
			}
			clearOperands()
		case "Tj":
			if inText && len(operands) > 0 {
				last := operands[len(operands)-1]
				if last.kind == pdfTokString {
					if err := writeText(last.str); err != nil {
						return "", err
					}
				}
			}
			clearOperands()
		case "TJ":
			if inText && len(operands) > 0 {
				last := operands[len(operands)-1]
				if last.kind == pdfTokArray {
					for _, item := range last.items {
						switch item.kind {
						case pdfTokString:
							if err := writeText(item.str); err != nil {
								return "", err
							}
						case pdfTokWord:
							if v, err := strconv.ParseFloat(item.str, 64); err == nil && v < -120 {
								if out.Len() > 0 && lastByte != ' ' && lastByte != '\n' {
									if err := writeByte(' '); err != nil {
										return "", err
									}
								}
							}
						}
					}
				}
			}
			clearOperands()
		case "'":
			if inText && len(operands) > 0 {
				if out.Len() > 0 && lastByte != '\n' {
					if err := writeByte('\n'); err != nil {
						return "", err
					}
				}
				last := operands[len(operands)-1]
				if last.kind == pdfTokString {
					if err := writeText(last.str); err != nil {
						return "", err
					}
				}
			}
			clearOperands()
		case `"`:
			if inText && len(operands) > 0 {
				if out.Len() > 0 && lastByte != '\n' {
					if err := writeByte('\n'); err != nil {
						return "", err
					}
				}
				last := operands[len(operands)-1]
				if last.kind == pdfTokString {
					if err := writeText(last.str); err != nil {
						return "", err
					}
				}
			}
			clearOperands()
		case "T*":
			if inText && out.Len() > 0 && lastByte != '\n' {
				if err := writeByte('\n'); err != nil {
					return "", err
				}
			}
			clearOperands()
		case "Td", "TD":
			if inText && len(operands) >= 2 {
				if dy, err := strconv.ParseFloat(operands[len(operands)-1].str, 64); err == nil && dy != 0 {
					if out.Len() > 0 && lastByte != '\n' {
						if err := writeByte('\n'); err != nil {
							return "", err
						}
					}
				}
			}
			clearOperands()
		case "Tf", "Tm", "TL", "Tc", "Tw", "Tz", "Tr", "Ts", "q", "Q", "cm", "re", "f", "S", "Do", "gs":
			clearOperands()
		default:
			if inText && len(word) <= maxPDFOperandBytes {
				pushOperand(pdfToken{kind: pdfTokWord, str: word, byteSize: len(word)})
			}
		}
	}
	return out.String(), nil
}

func readPDFLiteralString(ctx context.Context, data []byte, start int, collect bool, maxBytes int) ([]byte, int, error) {
	var buf bytes.Buffer
	i := start + 1
	depth := 1
	n := len(data)
	steps := 0
	for i < n && depth > 0 {
		steps++
		if steps%1024 == 0 {
			if err := checkContext(ctx); err != nil {
				return nil, i, err
			}
		}
		b := data[i]
		if b == '\\' && i+1 < n {
			i++
			esc := data[i]
			switch esc {
			case 'n':
				if collect {
					buf.WriteByte('\n')
				}
			case 'r':
				if collect {
					buf.WriteByte('\r')
				}
			case 't':
				if collect {
					buf.WriteByte('\t')
				}
			case 'b':
				if collect {
					buf.WriteByte('\b')
				}
			case 'f':
				if collect {
					buf.WriteByte('\f')
				}
			case '(', ')', '\\':
				if collect {
					buf.WriteByte(esc)
				}
			case '\r':
				if i+1 < n && data[i+1] == '\n' {
					i++
				}
			case '\n':
				// Line continuation.
			default:
				if esc >= '0' && esc <= '7' {
					val := int(esc - '0')
					for k := 0; k < 2 && i+1 < n && data[i+1] >= '0' && data[i+1] <= '7'; k++ {
						i++
						val = val*8 + int(data[i]-'0')
					}
					if collect {
						buf.WriteByte(byte(val & 0xff))
					}
				} else {
					if collect {
						buf.WriteByte(esc)
					}
				}
			}
			if collect && buf.Len() > maxBytes {
				return nil, i, ErrPayloadLimitExceeded
			}
			i++
			continue
		}
		if b == '(' {
			depth++
			if collect {
				buf.WriteByte(b)
				if buf.Len() > maxBytes {
					return nil, i, ErrPayloadLimitExceeded
				}
			}
			i++
			continue
		}
		if b == ')' {
			depth--
			if depth > 0 && collect {
				buf.WriteByte(b)
				if buf.Len() > maxBytes {
					return nil, i, ErrPayloadLimitExceeded
				}
			}
			i++
			continue
		}
		if collect {
			buf.WriteByte(b)
			if buf.Len() > maxBytes {
				return nil, i, ErrPayloadLimitExceeded
			}
		}
		i++
	}
	return buf.Bytes(), i, nil
}

func readPDFHexString(ctx context.Context, data []byte, start int, collect bool, maxBytes int) ([]byte, int, error) {
	var hexBuf bytes.Buffer
	i := start + 1
	n := len(data)
	steps := 0
	maxHexDigits := maxBytes * 2
	for i < n && data[i] != '>' {
		steps++
		if steps%1024 == 0 {
			if err := checkContext(ctx); err != nil {
				return nil, i, err
			}
		}
		if collect && !isPDFWhitespace(data[i]) {
			hexBuf.WriteByte(data[i])
			if hexBuf.Len() > maxHexDigits {
				return nil, i, ErrPayloadLimitExceeded
			}
		}
		i++
	}
	if i < n && data[i] == '>' {
		i++
	}
	if !collect {
		return nil, i, nil
	}
	rawHex := hexBuf.Bytes()
	if len(rawHex)%2 == 1 {
		rawHex = append(rawHex, '0')
	}
	decoded := make([]byte, hex.DecodedLen(len(rawHex)))
	if _, err := hex.Decode(decoded, rawHex); err != nil {
		return nil, i, nil
	}
	return decoded, i, nil
}

func readPDFArray(ctx context.Context, data []byte, start int, cmap map[uint16]string, collect bool, maxBytes int64) ([]pdfToken, int, int, error) {
	var items []pdfToken
	totalBytes := 0
	i := start + 1
	n := len(data)
	steps := 0
	for i < n {
		steps++
		if steps%256 == 0 {
			if err := checkContext(ctx); err != nil {
				return nil, 0, i, err
			}
		}
		b := data[i]
		if isPDFWhitespace(b) {
			i++
			continue
		}
		if b == ']' {
			return items, totalBytes, i + 1, nil
		}
		if b == '(' {
			s, next, err := readPDFLiteralString(ctx, data, i, collect, maxPDFOperandBytes)
			if err != nil {
				return nil, 0, next, err
			}
			if collect {
				if len(items) >= maxPDFArrayItems {
					return nil, 0, next, ErrPayloadLimitExceeded
				}
				rem := maxBytes - int64(totalBytes)
				if rem < 0 {
					return nil, 0, next, ErrPayloadLimitExceeded
				}
				decoded, decErr := decodePDFStringBytes(ctx, s, cmap, rem)
				if decErr != nil {
					return nil, 0, next, decErr
				}
				totalBytes += len(decoded)
				if int64(totalBytes) > maxBytes {
					return nil, 0, next, ErrPayloadLimitExceeded
				}
				items = append(items, pdfToken{kind: pdfTokString, str: decoded, byteSize: len(decoded)})
			}
			i = next
			continue
		}
		if b == '<' {
			s, next, err := readPDFHexString(ctx, data, i, collect, maxPDFOperandBytes)
			if err != nil {
				return nil, 0, next, err
			}
			if collect {
				if len(items) >= maxPDFArrayItems {
					return nil, 0, next, ErrPayloadLimitExceeded
				}
				rem := maxBytes - int64(totalBytes)
				if rem < 0 {
					return nil, 0, next, ErrPayloadLimitExceeded
				}
				decoded, decErr := decodePDFStringBytes(ctx, s, cmap, rem)
				if decErr != nil {
					return nil, 0, next, decErr
				}
				totalBytes += len(decoded)
				if int64(totalBytes) > maxBytes {
					return nil, 0, next, ErrPayloadLimitExceeded
				}
				items = append(items, pdfToken{kind: pdfTokString, str: decoded, byteSize: len(decoded)})
			}
			i = next
			continue
		}
		wordStart := i
		for i < n && !isPDFWhitespace(data[i]) && !isPDFDelimiter(data[i]) {
			i++
		}
		if i == wordStart {
			i++
			continue
		}
		if collect {
			if len(items) >= maxPDFArrayItems {
				return nil, 0, i, ErrPayloadLimitExceeded
			}
			w := string(data[wordStart:i])
			totalBytes += len(w)
			if int64(totalBytes) > maxBytes {
				return nil, 0, i, ErrPayloadLimitExceeded
			}
			items = append(items, pdfToken{kind: pdfTokWord, str: w, byteSize: len(w)})
		}
	}
	return items, totalBytes, i, nil
}

func decodePDFStringBytes(ctx context.Context, raw []byte, cmap map[uint16]string, maxBytes int64) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	// UTF-16BE BOM.
	if len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
		body := raw[2:]
		u16 := make([]uint16, len(body)/2)
		for i := 0; i < len(u16); i++ {
			u16[i] = uint16(body[2*i])<<8 | uint16(body[2*i+1])
		}
		decoded := string(utf16.Decode(u16))
		if int64(len(decoded)) > maxBytes {
			return "", ErrPayloadLimitExceeded
		}
		return decoded, nil
	}
	if len(cmap) > 0 && len(raw)%2 == 0 {
		var b strings.Builder
		matched := 0
		for i := 0; i+1 < len(raw); i += 2 {
			if i%512 == 0 {
				if err := checkContext(ctx); err != nil {
					return "", err
				}
			}
			code := uint16(raw[i])<<8 | uint16(raw[i+1])
			if mapped, ok := cmap[code]; ok {
				if int64(b.Len())+int64(len(mapped)) > maxBytes {
					return "", ErrPayloadLimitExceeded
				}
				b.WriteString(mapped)
				matched++
			}
		}
		if matched > 0 {
			return b.String(), nil
		}
	}
	if utf8.Valid(raw) {
		if int64(len(raw)) > maxBytes {
			return "", ErrPayloadLimitExceeded
		}
		return string(raw), nil
	}
	// Fallback: ISO-8859-1 byte-to-rune mapping.
	var b strings.Builder
	for _, by := range raw {
		r := rune(by)
		if int64(b.Len())+int64(utf8.RuneLen(r)) > maxBytes {
			return "", ErrPayloadLimitExceeded
		}
		b.WriteRune(r)
	}
	return b.String(), nil
}

func isPDFWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == 0
}

func isPDFDelimiter(b byte) bool {
	switch b {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	default:
		return false
	}
}

func isPDFNameChar(b byte) bool {
	return !isPDFWhitespace(b) && !isPDFDelimiter(b)
}

// --- Shared text normalization helpers ---

func sanitizeText(s string) string {
	s = normalizeNewlines(s)
	s = strings.TrimPrefix(s, "\ufeff")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func cleanBlockText(s string) string {
	lines := strings.Split(normalizeNewlines(s), "\n")
	var paragraphs []string
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			paragraphs = append(paragraphs, strings.Join(cur, "\n"))
			cur = cur[:0]
		}
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			flush()
			continue
		}
		cur = append(cur, trimmed)
	}
	flush()
	return strings.Join(paragraphs, "\n\n")
}

func joinSections(sections []Section) string {
	parts := make([]string, 0, len(sections))
	for _, s := range sections {
		if trimmed := strings.TrimSpace(s.Text); trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	return strings.Join(parts, "\n\n")
}

func hasPrintableContent(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return true
		}
	}
	return false
}
