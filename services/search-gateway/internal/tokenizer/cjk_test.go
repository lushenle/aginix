package tokenizer_test

import (
	"strings"
	"testing"

	"aginix/search-gateway/internal/tokenizer"
)

func TestTokenizeForIndexCJKAndMixed(t *testing.T) {
	got := tokenizer.TokenizeForIndex("退款对账")
	want := "退 退款 款 款对 对 对账 账"
	if got != want {
		t.Fatalf("TokenizeForIndex(%q) = %q, want %q", "退款对账", got, want)
	}

	mixed := tokenizer.TokenizeForIndex("Aginix 退款对账失败排查指南 v2 HTTP1")
	for _, token := range []string{"aginix", "退", "款", "退款", "对账", "失败", "排查", "指南", "v2", "http1"} {
		if !containsToken(mixed, token) {
			t.Fatalf("expected token %q in %q", token, mixed)
		}
	}
}

func TestTokenizeForIndexStripsControlCharsAndPunctuation(t *testing.T) {
	raw := "Hello\x00\x07\x1fWorld!\n\t中文\x7f测试 & | ! : ' ()"
	got := tokenizer.TokenizeForIndex(raw)
	for _, forbidden := range []string{"\x00", "\x07", "\x1f", "\x7f", "&", "|", "!", ":", "'", "(", ")"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("tokenized output must not contain %q: %q", forbidden, got)
		}
	}
	for _, want := range []string{"hello", "world", "中", "文", "中文", "测", "试", "测试"} {
		if !containsToken(got, want) {
			t.Fatalf("expected token %q in %q", want, got)
		}
	}
}

func TestTokenizeForIndexSingleCharAndEmpty(t *testing.T) {
	if got := tokenizer.TokenizeForIndex("   \n\t\x00  "); got != "" {
		t.Fatalf("expected empty output for whitespace/control input, got %q", got)
	}
	if got := tokenizer.TokenizeForIndex("a"); got != "a" {
		t.Fatalf("expected single ASCII char preserved, got %q", got)
	}
	if got := tokenizer.TokenizeForIndex("退"); got != "退" {
		t.Fatalf("expected single CJK char preserved, got %q", got)
	}
}

func TestTokenizeForIndexCapsMaxTokens(t *testing.T) {
	huge := strings.Repeat("alpha ", 25000)
	got := tokenizer.TokenizeForIndex(huge)
	fields := strings.Fields(got)
	if len(fields) != tokenizer.MaxIndexTokens {
		t.Fatalf("expected token count capped at %d, got %d", tokenizer.MaxIndexTokens, len(fields))
	}
}

func TestBuildTSQueryConsistentAndBounded(t *testing.T) {
	indexTokens := tokenizer.TokenizeForIndex("Aginix 异步运行时 退款对账失败排查指南 v2")
	queryTokens := tokenizer.BuildTSQuery("Aginix 退款 对账 v2")
	if queryTokens == "" {
		t.Fatal("expected non-empty tsquery")
	}
	for _, qt := range strings.Fields(queryTokens) {
		if !containsToken(indexTokens, qt) {
			t.Fatalf("query token %q missing from index tokens %q", qt, indexTokens)
		}
	}

	// BuildTSQuery deduplicates and caps tokens at MaxQueryTokens.
	longQuery := strings.Repeat("退款对账失败排查指南 ", 40) + "unique1 unique2"
	bounded := tokenizer.BuildTSQuery(longQuery)
	if n := len(strings.Fields(bounded)); n > tokenizer.MaxQueryTokens {
		t.Fatalf("expected query tokens <= %d, got %d", tokenizer.MaxQueryTokens, n)
	}

	// Many distinct words must be strictly capped.
	var b strings.Builder
	for i := 0; i < 200; i++ {
		b.WriteString("word")
		b.WriteByte(byte('a' + (i % 26)))
		b.WriteByte(byte('a' + ((i / 26) % 26)))
		b.WriteByte(' ')
	}
	many := tokenizer.BuildTSQuery(b.String())
	if n := len(strings.Fields(many)); n != tokenizer.MaxQueryTokens {
		t.Fatalf("expected distinct query tokens capped at %d, got %d", tokenizer.MaxQueryTokens, n)
	}

	// Punctuation-only query yields empty string.
	if got := tokenizer.BuildTSQuery("!!! &&& ||| \x00"); got != "" {
		t.Fatalf("expected empty query for punctuation-only input, got %q", got)
	}
}

func TestBuildTSQueryLongCJKPreservesBigrams(t *testing.T) {
	// Build a single contiguous CJK run with > MaxQueryTokens (64) unique runes.
	var b strings.Builder
	for i := 0; i < 80; i++ {
		b.WriteRune(rune(0x4E00 + i))
	}
	got := tokenizer.BuildTSQuery(b.String())
	fields := strings.Fields(got)
	if len(fields) != tokenizer.MaxQueryTokens {
		t.Fatalf("expected %d tokens, got %d", tokenizer.MaxQueryTokens, len(fields))
	}
	bigrams := 0
	for _, tok := range fields {
		if len([]rune(tok)) == 2 {
			bigrams++
		}
	}
	if bigrams < 20 {
		t.Fatalf("expected interleaved phrase bigrams to survive truncation, got only %d bigrams in %q", bigrams, got)
	}
}

func TestBuildORSearchTSQueryNaturalLanguageChineseAndInjectionSafety(t *testing.T) {
	got := tokenizer.BuildORSearchTSQuery("退款对账失败怎么排查？")
	if !strings.Contains(got, " | ") {
		t.Fatalf("expected OR-joined tsquery, got %q", got)
	}
	for _, want := range []string{"退款", "对账", "失败", "排查"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected bigram %q in OR tsquery %q", want, got)
		}
	}
	if strings.Contains(got, "怎么") {
		t.Fatalf("expected question stopword '怎么' stripped from OR tsquery %q", got)
	}
	// Special tsquery operators are stripped safely.
	safe := tokenizer.BuildORSearchTSQuery("pgvector & !foo | (bar:*)'baz'")
	for _, bad := range []string{"&", "!", "(", ")", ":", "*", "'"} {
		if strings.Contains(safe, bad) {
			t.Fatalf("unexpected operator %q in %q", bad, safe)
		}
	}
	if empty := tokenizer.BuildORSearchTSQuery("!!! &&& ||| \x00"); empty != "" {
		t.Fatalf("expected empty tsquery for punctuation-only input, got %q", empty)
	}
}

func containsToken(spaceSeparated, target string) bool {
	for _, tok := range strings.Fields(spaceSeparated) {
		if tok == target {
			return true
		}
	}
	return false
}
