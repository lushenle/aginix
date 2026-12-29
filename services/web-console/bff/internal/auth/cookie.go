package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	cookieVersion        = "v1"
	cookieAADPrefix      = "web-console-session-v1"
	maxSessionTokenBytes = 16 * 1024
	maxNextPathBytes     = 256
)

// ErrInvalidSessionCookie indicates a missing, malformed, tampered, or expired session cookie.
var ErrInvalidSessionCookie = errors.New("invalid or expired session cookie")

// SessionCookieProtector seals and opens Aginix session tokens using AES-256-GCM with bound AAD.
type SessionCookieProtector struct {
	cookieName string
	aead       cipher.AEAD
}

// NewSessionCookieProtector constructs an AES-256-GCM protector bound to cookieName.
func NewSessionCookieProtector(cookieName string, key [32]byte) (*SessionCookieProtector, error) {
	if strings.TrimSpace(cookieName) == "" {
		return nil, errors.New("cookieName must not be empty")
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &SessionCookieProtector{
		cookieName: cookieName,
		aead:       aead,
	}, nil
}

// Seal encrypts sessionToken and binds cookieName and expiresAt into authenticated additional data.
func (p *SessionCookieProtector) Seal(sessionToken string, expiresAt time.Time) (string, error) {
	if sessionToken == "" || len(sessionToken) > maxSessionTokenBytes {
		return "", errors.New("session token length is invalid")
	}
	expiresUnix := expiresAt.Unix()
	if expiresUnix <= 0 {
		return "", errors.New("session expiry must be positive")
	}
	nonce := make([]byte, p.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	aad := sessionCookieAAD(p.cookieName, expiresUnix)
	ciphertext := p.aead.Seal(nonce, nonce, []byte(sessionToken), []byte(aad))
	encoded := base64.RawURLEncoding.EncodeToString(ciphertext)
	return fmt.Sprintf("%s|%d|%s", cookieVersion, expiresUnix, encoded), nil
}

// Open authenticates, decrypts, and checks expiry on a sealed cookie value.
func (p *SessionCookieProtector) Open(raw string, now time.Time) (string, time.Time, error) {
	parts := strings.Split(raw, "|")
	if len(parts) != 3 || parts[0] != cookieVersion || parts[2] == "" {
		return "", time.Time{}, ErrInvalidSessionCookie
	}
	expiresUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || expiresUnix <= 0 {
		return "", time.Time{}, ErrInvalidSessionCookie
	}
	expiresAt := time.Unix(expiresUnix, 0)
	if !expiresAt.After(now) {
		return "", time.Time{}, ErrInvalidSessionCookie
	}
	blob, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(blob) <= p.aead.NonceSize() {
		return "", time.Time{}, ErrInvalidSessionCookie
	}
	nonce := blob[:p.aead.NonceSize()]
	ciphertext := blob[p.aead.NonceSize():]
	aad := sessionCookieAAD(p.cookieName, expiresUnix)
	plaintext, err := p.aead.Open(nil, nonce, ciphertext, []byte(aad))
	if err != nil {
		return "", time.Time{}, ErrInvalidSessionCookie
	}
	token := string(plaintext)
	if token == "" || len(token) > maxSessionTokenBytes {
		return "", time.Time{}, ErrInvalidSessionCookie
	}
	return token, expiresAt, nil
}

func sessionCookieAAD(cookieName string, expiresUnix int64) string {
	return fmt.Sprintf("%s|%s|%d", cookieAADPrefix, cookieName, expiresUnix)
}

// GenerateCSRFToken creates a cryptographically random URL-safe CSRF token.
func GenerateCSRFToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// ValidateNextPath accepts only safe single-leading-slash relative paths for post-login redirects.
func ValidateNextPath(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "/search", true
	}
	if len(trimmed) > maxNextPathBytes {
		return "", false
	}
	if !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") {
		return "", false
	}
	if strings.Contains(trimmed, "\\") {
		return "", false
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", false
		}
	}
	// Never redirect back into OAuth or API endpoints.
	if strings.HasPrefix(trimmed, "/api/") || strings.HasPrefix(trimmed, "/auth/") {
		return "", false
	}
	return trimmed, true
}
