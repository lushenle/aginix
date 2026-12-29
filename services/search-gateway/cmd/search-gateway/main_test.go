package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"aginix/search-gateway/internal/config"
)

func TestShutdownServerCancelsBaseContextAndClosesOnTimeout(t *testing.T) {
	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()

	handlerEntered := make(chan struct{})
	handlerCanceled := make(chan struct{})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}

	srv := &http.Server{
		BaseContext: func(net.Listener) context.Context { return baseCtx },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(handlerEntered)
			<-r.Context().Done()
			close(handlerCanceled)
		}),
	}

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ln)
	}()

	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		resp, reqErr := client.Get("http://" + ln.Addr().String() + "/slow")
		if reqErr == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}()

	select {
	case <-handlerEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for in-flight request to reach handler")
	}

	started := time.Now()
	err = shutdownServer(srv, 50*time.Millisecond, cancelBase)
	elapsed := time.Since(started)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("shutdownServer took too long after drain timeout: %v", elapsed)
	}

	select {
	case <-handlerCanceled:
	case <-time.After(time.Second):
		t.Fatal("in-flight handler did not observe r.Context().Done() after drain timeout")
	}

	select {
	case serveErr := <-serveDone:
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			t.Fatalf("unexpected Serve error: %v", serveErr)
		}
	case <-time.After(time.Second):
		t.Fatal("http.Server.Serve did not exit after shutdownServer")
	}

	select {
	case <-clientDone:
	case <-time.After(time.Second):
		t.Fatal("HTTP client request did not unwind after server close")
	}
}

func TestParseCLIArgs(t *testing.T) {
	opts, err := parseCLIArgs(nil, "/env/gateway.toml")
	if err != nil {
		t.Fatalf("parseCLIArgs default serve failed: %v", err)
	}
	if opts.command != cmdServe || opts.configPath != "/env/gateway.toml" || opts.checkConfig {
		t.Fatalf("unexpected default opts: %+v", opts)
	}

	opts, err = parseCLIArgs([]string{"--config", "/etc/gateway.toml", "--check-config"}, "/env/gateway.toml")
	if err != nil {
		t.Fatalf("parseCLIArgs serve with flags failed: %v", err)
	}
	if opts.command != cmdServe || opts.configPath != "/etc/gateway.toml" || !opts.checkConfig {
		t.Fatalf("unexpected serve opts: %+v", opts)
	}

	opts, err = parseCLIArgs([]string{"migrate", "--config", "/etc/migrate.toml"}, "/env/gateway.toml")
	if err != nil {
		t.Fatalf("parseCLIArgs migrate failed: %v", err)
	}
	if opts.command != cmdMigrate || opts.configPath != "/etc/migrate.toml" || opts.checkConfig {
		t.Fatalf("unexpected migrate opts: %+v", opts)
	}

	opts, err = parseCLIArgs([]string{"migrate"}, "/env/gateway.toml")
	if err != nil {
		t.Fatalf("parseCLIArgs migrate env fallback failed: %v", err)
	}
	if opts.command != cmdMigrate || opts.configPath != "/env/gateway.toml" {
		t.Fatalf("unexpected migrate env opts: %+v", opts)
	}

	// Negative cases: unsupported flags / extra args / unknown subcommand.
	for _, bad := range [][]string{
		{"migrate", "--check-config"},
		{"migrate", "unexpected-arg"},
		{"unknown-subcommand"},
		{"--config", "/etc/gw.toml", "extra"},
	} {
		if _, err := parseCLIArgs(bad, ""); err == nil {
			t.Fatalf("expected parseCLIArgs(%v) to fail", bad)
		}
	}
}

func TestRunMigrateRejectsPgBouncerAndClearsStatementTimeout(t *testing.T) {
	baseCfg := config.Config{
		DatabaseURL:           "postgresql://aginix:pw@127.0.0.1:5432/aginix",
		DBPoolMin:             1,
		DBPoolMax:             8,
		DBConnectTimeout:      3 * time.Second,
		SQLStatementTimeoutMs: 3000,
		Vector:                config.VectorConfig{EmbeddingDims: config.DefaultEmbeddingDims},
	}

	pgbCfg := baseCfg
	pgbCfg.PgBouncerCompat = true
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	err := runMigrate(context.Background(), logger, pgbCfg)
	if err == nil || !strings.Contains(err.Error(), "pgbouncer_compat = false") {
		t.Fatalf("expected pgbouncer_compat error, got %v", err)
	}

	poolCfg, err := buildMigrationPoolConfig(baseCfg)
	if err != nil {
		t.Fatalf("buildMigrationPoolConfig failed: %v", err)
	}
	if got := poolCfg.ConnConfig.RuntimeParams["statement_timeout"]; got != "0" {
		t.Fatalf("migration pool statement_timeout = %q, want \"0\"", got)
	}
	if poolCfg.MaxConns != 2 {
		t.Fatalf("migration pool MaxConns = %d, want 2", poolCfg.MaxConns)
	}
}
