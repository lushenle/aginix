package auth_test

import (
	"strings"
	"testing"
	"time"

	"aginix/web-console/internal/auth"
)

func TestSessionCookieProtectorRoundTripAndTamperRejection(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	protector, err := auth.NewSessionCookieProtector("aginix_console_session", key)
	if err != nil {
		t.Fatalf("NewSessionCookieProtector: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	expires := now.Add(time.Hour)

	sealed, err := protector.Seal("sess_secret_canary_value", expires)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if strings.Contains(sealed, "sess_secret_canary_value") {
		t.Fatal("sealed cookie must not contain plaintext token")
	}

	token, gotExp, err := protector.Open(sealed, now)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if token != "sess_secret_canary_value" || !gotExp.Equal(expires) {
		t.Fatalf("unexpected open result: token=%q exp=%v", token, gotExp)
	}

	// Expired cookie must fail.
	if _, _, err := protector.Open(sealed, expires); err == nil {
		t.Fatal("expected expired cookie to fail")
	}

	// Tampered expiry breaks AAD verification.
	parts := strings.Split(sealed, "|")
	tamperedExp := parts[0] + "|1700099999|" + parts[2]
	if _, _, err := protector.Open(tamperedExp, now); err == nil {
		t.Fatal("expected tampered expiry AAD mismatch to fail")
	}

	// Different cookie name breaks AAD verification.
	otherName, err := auth.NewSessionCookieProtector("other_cookie", key)
	if err != nil {
		t.Fatalf("other protector: %v", err)
	}
	if _, _, err := otherName.Open(sealed, now); err == nil {
		t.Fatal("expected cross-cookie-name AAD mismatch to fail")
	}
}

func TestValidateNextPathRejectsOpenRedirects(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"", "/search"},
		{"/search", "/search"},
		{"/search?q=test", "/search?q=test"},
		{"/kb", "/kb"},
	}
	for _, tc := range valid {
		got, ok := auth.ValidateNextPath(tc.in)
		if !ok || got != tc.want {
			t.Fatalf("ValidateNextPath(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.want)
		}
	}

	invalid := []string{
		"https://evil.test/steal",
		"http://evil.test",
		"//evil.test/steal",
		"/\\evil.test",
		"search",
		"/api/search",
		"/auth/github/callback",
		"/search\r\nSet-Cookie: bad=1",
	}
	for _, raw := range invalid {
		if got, ok := auth.ValidateNextPath(raw); ok {
			t.Fatalf("ValidateNextPath(%q) unexpectedly accepted %q", raw, got)
		}
	}
}
