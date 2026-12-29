package tokenizer

import (
	"strings"
	"unicode"
)

const (
	// MaxIndexTokens caps the number of tokens emitted per indexed chunk to bound memory and tsvector size.
	MaxIndexTokens = 20000
	// MaxQueryTokens caps the number of tokens emitted for a search query tsquery.
	MaxQueryTokens = 64
)

// TokenizeForIndex normalizes mixed CJK/ASCII text into space-separated tokens suitable for
// PostgreSQL `to_tsvector('simple', $1)`. Control characters and punctuation are stripped,
// ASCII/Latin alphanumeric words are lowercased, and contiguous CJK runs are segmented into
// unigrams plus overlapping bigrams.
func TokenizeForIndex(text string) string {
	return tokenize(text, MaxIndexTokens, false)
}

// BuildTSQuery normalizes a user search query using the exact same rules as TokenizeForIndex,
// deduplicating tokens and capping the count at MaxQueryTokens for `plainto_tsquery('simple', $1)`.
func BuildTSQuery(query string) string {
	return tokenize(query, MaxQueryTokens, true)
}

func tokenize(input string, maxTokens int, dedupe bool) string {
	if input == "" || maxTokens <= 0 {
		return ""
	}

	tokens := make([]string, 0, min(64, maxTokens))
	var seen map[string]struct{}
	if dedupe {
		seen = make(map[string]struct{}, min(64, maxTokens))
	}
	addToken := func(tok string) bool {
		if tok == "" {
			return true
		}
		if dedupe {
			if _, ok := seen[tok]; ok {
				return true
			}
			seen[tok] = struct{}{}
		}
		tokens = append(tokens, tok)
		return len(tokens) < maxTokens
	}

	var wordBuf strings.Builder
	var cjkBuf []rune

	flushWord := func() bool {
		if wordBuf.Len() == 0 {
			return true
		}
		tok := wordBuf.String()
		wordBuf.Reset()
		return addToken(tok)
	}

	flushCJK := func() bool {
		if len(cjkBuf) == 0 {
			return true
		}
		// Interleave unigrams and overlapping bigrams (e.g. "退款对账" -> "退 退款 款 款对 对 对账 账")
		// so truncated long CJK queries preserve phrase bigrams.
		for i := 0; i < len(cjkBuf); i++ {
			if !addToken(string(cjkBuf[i])) {
				cjkBuf = cjkBuf[:0]
				return false
			}
			if i+1 < len(cjkBuf) {
				if !addToken(string(cjkBuf[i : i+2])) {
					cjkBuf = cjkBuf[:0]
					return false
				}
			}
		}
		cjkBuf = cjkBuf[:0]
		return true
	}

	for _, r := range input {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			if !flushWord() || !flushCJK() {
				break
			}
			continue
		}
		if isCJK(r) {
			if !flushWord() {
				break
			}
			cjkBuf = append(cjkBuf, r)
			continue
		}
		if isWordRune(r) {
			if !flushCJK() {
				break
			}
			wordBuf.WriteRune(unicode.ToLower(r))
			continue
		}
		if !flushWord() || !flushCJK() {
			break
		}
	}

	if len(tokens) < maxTokens {
		if flushWord() {
			flushCJK()
		}
	}

	return strings.Join(tokens, " ")
}

func isCJK(r rune) bool {
	return unicode.Is(unicode.Han, r) ||
		unicode.Is(unicode.Hiragana, r) ||
		unicode.Is(unicode.Katakana, r) ||
		unicode.Is(unicode.Hangul, r)
}

func isWordRune(r rune) bool {
	if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
		return true
	}
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}
