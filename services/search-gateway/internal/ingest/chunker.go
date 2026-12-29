package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"unicode"
)

// Section represents a logical document section with its hierarchical heading path.
type Section struct {
	HeadingPath string
	Text        string
}

// Chunk represents a deterministic, heading-aware document chunk ready for indexing.
type Chunk struct {
	ChunkIndex  int
	HeadingPath string
	Content     string
}

// ComputeContentHash computes a deterministic SHA-256 hex digest over normalized title and content.
func ComputeContentHash(title, rawContent string) string {
	h := sha256.New()
	h.Write([]byte(strings.TrimSpace(title)))
	h.Write([]byte{0})
	h.Write([]byte(normalizeNewlines(rawContent)))
	return hex.EncodeToString(h.Sum(nil))
}

// ChunkSections splits heading-grouped sections into bounded overlapping chunks while preferring
// paragraph and sentence boundaries. It enforces maxChunks and assigns sequential ChunkIndex values.
func ChunkSections(sections []Section, maxChars, overlapChars, maxChunks int) ([]Chunk, error) {
	if maxChars <= 0 {
		maxChars = DefaultChunkMaxChars
	}
	if overlapChars < 0 {
		overlapChars = 0
	}
	if overlapChars >= maxChars {
		return nil, errors.New("chunk overlap must be less than chunk max chars")
	}
	if maxChunks <= 0 {
		maxChunks = DefaultMaxChunks
	}

	chunks := make([]Chunk, 0, len(sections))
	appendChunk := func(headingPath, content string) error {
		trimmed := strings.TrimSpace(content)
		if trimmed == "" {
			return nil
		}
		if len(chunks) >= maxChunks {
			return ErrPayloadLimitExceeded
		}
		chunks = append(chunks, Chunk{
			ChunkIndex:  len(chunks),
			HeadingPath: headingPath,
			Content:     trimmed,
		})
		return nil
	}

	for _, sec := range sections {
		text := strings.TrimSpace(normalizeNewlines(sec.Text))
		if text == "" {
			continue
		}
		heading := strings.TrimSpace(sec.HeadingPath)
		paragraphs := splitParagraphs(text)

		var current strings.Builder
		currentRunes := 0
		flushCurrent := func() error {
			if current.Len() == 0 {
				return nil
			}
			out := current.String()
			current.Reset()
			currentRunes = 0
			return appendChunk(heading, out)
		}

		for _, para := range paragraphs {
			pRunes := []rune(para)
			if len(pRunes) == 0 {
				continue
			}
			if len(pRunes) <= maxChars {
				sepLen := 0
				if currentRunes > 0 {
					sepLen = 2 // "\n\n"
				}
				if currentRunes+sepLen+len(pRunes) <= maxChars {
					if currentRunes > 0 {
						current.WriteString("\n\n")
						currentRunes += 2
					}
					current.WriteString(para)
					currentRunes += len(pRunes)
					continue
				}
				if err := flushCurrent(); err != nil {
					return nil, err
				}
				current.WriteString(para)
				currentRunes = len(pRunes)
				continue
			}

			// Oversized paragraph: flush accumulated buffer first, then slice with overlap.
			if err := flushCurrent(); err != nil {
				return nil, err
			}
			slices, err := splitLongRunes(pRunes, maxChars, overlapChars, maxChunks-len(chunks))
			if err != nil {
				return nil, err
			}
			for _, piece := range slices {
				if err := appendChunk(heading, piece); err != nil {
					return nil, err
				}
			}
		}
		if err := flushCurrent(); err != nil {
			return nil, err
		}
	}

	return chunks, nil
}

func splitParagraphs(text string) []string {
	raw := strings.Split(text, "\n\n")
	out := make([]string, 0, len(raw))
	for _, part := range raw {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func splitLongRunes(runes []rune, maxChars, overlapChars, maxPieces int) ([]string, error) {
	capHint := min(maxPieces, 64)
	if capHint < 0 {
		capHint = 0
	}
	out := make([]string, 0, capHint)
	n := len(runes)
	start := 0
	for start < n {
		end := start + maxChars
		if end >= n {
			end = n
		} else {
			end = findBestBreak(runes, start, end)
		}
		if end <= start {
			end = min(start+maxChars, n)
		}
		if piece := strings.TrimSpace(string(runes[start:end])); piece != "" {
			if len(out) >= maxPieces {
				return nil, ErrPayloadLimitExceeded
			}
			out = append(out, piece)
		}
		if end >= n {
			break
		}
		nextStart := end - overlapChars
		if nextStart <= start {
			nextStart = end
		}
		// Avoid starting overlap mid-word when a whitespace boundary is nearby.
		if overlapChars > 0 && nextStart < end {
			for nextStart < end && unicode.IsSpace(runes[nextStart]) {
				nextStart++
			}
		}
		if nextStart <= start {
			nextStart = start + 1
		}
		start = nextStart
	}
	return out, nil
}

func findBestBreak(runes []rune, start, limit int) int {
	minBreak := start + (limit-start)/2
	// 1. Prefer newline boundary.
	for i := limit; i > minBreak; i-- {
		if runes[i-1] == '\n' {
			return i
		}
	}
	// 2. Prefer sentence punctuation boundary.
	for i := limit; i > minBreak; i-- {
		if isSentenceBreak(runes[i-1]) {
			return i
		}
	}
	// 3. Prefer whitespace boundary.
	for i := limit; i > minBreak; i-- {
		if unicode.IsSpace(runes[i-1]) {
			return i
		}
	}
	return limit
}

func isSentenceBreak(r rune) bool {
	switch r {
	case '。', '！', '？', '；', '.', '!', '?', ';':
		return true
	default:
		return false
	}
}

func normalizeNewlines(s string) string {
	if !strings.ContainsRune(s, '\r') {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}
