package server

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultCertReloadInterval = time.Second
	maxTLSFileBytes           = 1 << 20 // 1 MiB
)

// CertReloader loads an X.509 certificate and private key pair from disk and
// transparently reloads updated files on subsequent TLS handshakes.
// On reload errors, it logs a redacted message and continues serving the last valid certificate.
type CertReloader struct {
	certPath       string
	keyPath        string
	reloadInterval time.Duration
	logger         *slog.Logger

	reloadMu  sync.Mutex
	mu        sync.RWMutex
	cert      *tls.Certificate
	certHash  [sha256.Size]byte
	keyHash   [sha256.Size]byte
	lastCheck time.Time
}

// NewCertReloader creates a CertReloader using the default 1-second reload check interval.
// It fails fast if the initial certificate or private key cannot be read or parsed.
func NewCertReloader(certPath, keyPath string, logger *slog.Logger) (*CertReloader, error) {
	return NewCertReloaderWithInterval(certPath, keyPath, defaultCertReloadInterval, logger)
}

// NewCertReloaderWithInterval creates a CertReloader with a caller-specified reload check interval.
// A zero or negative interval checks on every GetCertificate call.
func NewCertReloaderWithInterval(
	certPath, keyPath string,
	reloadInterval time.Duration,
	logger *slog.Logger,
) (*CertReloader, error) {
	cleanCert := strings.TrimSpace(certPath)
	cleanKey := strings.TrimSpace(keyPath)
	if cleanCert == "" || cleanKey == "" {
		return nil, errors.New("TLS certificate and key paths must not be empty")
	}
	if reloadInterval < 0 {
		reloadInterval = 0
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	cert, certHash, keyHash, err := loadKeyPairFromDisk(cleanCert, cleanKey)
	if err != nil {
		return nil, err
	}

	return &CertReloader{
		certPath:       cleanCert,
		keyPath:        cleanKey,
		reloadInterval: reloadInterval,
		logger:         logger,
		cert:           cert,
		certHash:       certHash,
		keyHash:        keyHash,
		lastCheck:      time.Now(),
	}, nil
}

// GetCertificate satisfies tls.Config.GetCertificate, returning the current valid certificate
// and atomically reloading when the backing files change on disk.
func (r *CertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.RLock()
	current := r.cert
	lastCheck := r.lastCheck
	r.mu.RUnlock()

	if r.reloadInterval > 0 && time.Since(lastCheck) < r.reloadInterval {
		return current, nil
	}

	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()

	r.mu.RLock()
	current = r.cert
	lastCheck = r.lastCheck
	prevCertHash := r.certHash
	prevKeyHash := r.keyHash
	r.mu.RUnlock()

	if r.reloadInterval > 0 && time.Since(lastCheck) < r.reloadInterval {
		return current, nil
	}

	certBytes, err := readBoundedTLSFile(r.certPath, "certificate")
	if err != nil {
		r.logger.Error("tls_cert_reload_failed", "error", err.Error())
		r.touchLastCheck()
		return current, nil
	}
	keyBytes, err := readBoundedTLSFile(r.keyPath, "private key")
	if err != nil {
		r.logger.Error("tls_cert_reload_failed", "error", err.Error())
		r.touchLastCheck()
		return current, nil
	}

	certHash := sha256.Sum256(certBytes)
	keyHash := sha256.Sum256(keyBytes)
	if certHash == prevCertHash && keyHash == prevKeyHash {
		r.touchLastCheck()
		return current, nil
	}

	pair, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		r.logger.Error("tls_cert_reload_failed", "error", err.Error())
		r.touchLastCheck()
		return current, nil
	}

	newCert := &pair
	r.mu.Lock()
	r.cert = newCert
	r.certHash = certHash
	r.keyHash = keyHash
	r.lastCheck = time.Now()
	r.mu.Unlock()

	r.logger.Info("tls_cert_reloaded")
	return newCert, nil
}

func (r *CertReloader) touchLastCheck() {
	r.mu.Lock()
	r.lastCheck = time.Now()
	r.mu.Unlock()
}

func loadKeyPairFromDisk(certPath, keyPath string) (*tls.Certificate, [sha256.Size]byte, [sha256.Size]byte, error) {
	certBytes, err := readBoundedTLSFile(certPath, "certificate")
	if err != nil {
		return nil, [sha256.Size]byte{}, [sha256.Size]byte{}, err
	}
	keyBytes, err := readBoundedTLSFile(keyPath, "private key")
	if err != nil {
		return nil, [sha256.Size]byte{}, [sha256.Size]byte{}, err
	}
	pair, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		return nil, [sha256.Size]byte{}, [sha256.Size]byte{}, fmt.Errorf("parse TLS key pair: %w", err)
	}
	return &pair, sha256.Sum256(certBytes), sha256.Sum256(keyBytes), nil
}

func readBoundedTLSFile(path, kind string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open TLS %s file: %w", kind, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxTLSFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read TLS %s file: %w", kind, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("TLS %s file is empty", kind)
	}
	if len(data) > maxTLSFileBytes {
		return nil, fmt.Errorf("TLS %s file exceeds %d byte limit", kind, maxTLSFileBytes)
	}
	return data, nil
}
