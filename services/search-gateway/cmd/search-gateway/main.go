package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"aginix/search-gateway/internal/config"
	"aginix/search-gateway/internal/embedding"
	"aginix/search-gateway/internal/server"
	"aginix/search-gateway/internal/store"
	"aginix/search-gateway/internal/telemetry"
)

type cliCommand string

const (
	cmdServe   cliCommand = "serve"
	cmdMigrate cliCommand = "migrate"
)

type cliOptions struct {
	command     cliCommand
	configPath  string
	checkConfig bool
}

func parseCLIArgs(args []string, envConfig string) (cliOptions, error) {
	opts := cliOptions{command: cmdServe}
	parseArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case string(cmdMigrate):
			opts.command = cmdMigrate
			parseArgs = args[1:]
		default:
			return cliOptions{}, fmt.Errorf("unknown subcommand %q (supported: migrate)", args[0])
		}
	}

	fs := flag.NewFlagSet("search-gateway", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opts.configPath, "config", "", "path to gateway TOML configuration file (or set GATEWAY_CONFIG)")
	if opts.command == cmdServe {
		fs.BoolVar(&opts.checkConfig, "check-config", false, "validate configuration and exit without binding")
	}
	if err := fs.Parse(parseArgs); err != nil {
		return cliOptions{}, err
	}
	if fs.NArg() > 0 {
		return cliOptions{}, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}
	if strings.TrimSpace(opts.configPath) == "" {
		opts.configPath = strings.TrimSpace(envConfig)
	}
	return opts, nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	opts, err := parseCLIArgs(os.Args[1:], os.Getenv("GATEWAY_CONFIG"))
	if err != nil {
		logger.Error("invalid_cli_arguments", "error", err.Error())
		os.Exit(2)
	}
	if err := dispatch(logger, opts); err != nil {
		logger.Error("gateway_exited_with_error", "error", err.Error())
		os.Exit(1)
	}
}

func loadConfig(configPath string) (config.Config, error) {
	if configPath != "" {
		return config.LoadFromFile(configPath)
	}
	return config.LoadFromEnv()
}

func dispatch(logger *slog.Logger, opts cliOptions) error {
	switch opts.command {
	case cmdMigrate:
		cfg, err := loadConfig(opts.configPath)
		if err != nil {
			return err
		}
		return runMigrate(context.Background(), logger, cfg)
	default:
		return run(logger, opts.configPath, opts.checkConfig)
	}
}

func runMigrate(ctx context.Context, logger *slog.Logger, cfg config.Config) error {
	poolCfg, err := buildMigrationPoolConfig(cfg)
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.NewWithConfig(sigCtx, poolCfg)
	if err != nil {
		return fmt.Errorf("create migration pgxpool: %w", err)
	}
	defer pool.Close()

	pingCtx, cancel := context.WithTimeout(sigCtx, cfg.DBConnectTimeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		return fmt.Errorf("ping postgres for migration: %w", err)
	}

	report, err := store.RunMigrations(sigCtx, pool, cfg.Vector.EmbeddingDims)
	if err != nil {
		return err
	}
	logger.Info(
		"database_migrations_complete",
		"initial_version", report.InitialVersion,
		"final_version", report.FinalVersion,
		"applied_count", len(report.Applied),
		"embedding_dims", cfg.Vector.EmbeddingDims,
	)
	return nil
}

func buildMigrationPoolConfig(cfg config.Config) (*pgxpool.Config, error) {
	if cfg.PgBouncerCompat {
		return nil, errors.New("migrations must connect directly to PostgreSQL with pgbouncer_compat = false")
	}
	maxConns := cfg.DBPoolMax
	if maxConns > 2 {
		maxConns = 2
	}
	poolCfg, err := store.BuildPoolConfig(
		cfg.DatabaseURL,
		cfg.DatabasePassword,
		1,
		maxConns,
		cfg.DBConnectTimeout,
		cfg.SQLStatementTimeoutMs,
		false,
	)
	if err != nil {
		return nil, err
	}
	// Migrations may wait on DDL locks or build HNSW indexes longer than the short
	// runtime SQLStatementTimeoutMs; disable statement_timeout on migration sessions.
	poolCfg.ConnConfig.RuntimeParams["statement_timeout"] = "0"
	return poolCfg, nil
}

func run(logger *slog.Logger, configPath string, checkConfig bool) error {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	if checkConfig {
		fmt.Printf("search-gateway config ok: %s\n", cfg.RedactedSummary())
		return nil
	}

	certReloader, err := server.NewCertReloader(cfg.TLSCertPath, cfg.TLSKeyPath, logger)
	if err != nil {
		return err
	}

	ctx := context.Background()
	pgStore, err := store.NewPostgresStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer pgStore.Close()
	if err := pgStore.VerifySchemaVersion(ctx); err != nil {
		return err
	}
	if cfg.ControlPlane.Enabled() {
		recovered, err := pgStore.RecoverInterruptedEmbeddingJobs(ctx)
		if err != nil {
			return err
		}
		if recovered > 0 {
			logger.Warn("recovered_interrupted_embedding_jobs", "count", recovered)
		}
	}

	var auditStore store.AuditStore
	if cfg.Audit.Enabled() {
		pgAuditStore, err := store.NewPostgresAuditStore(ctx, cfg)
		if err != nil {
			return err
		}
		defer pgAuditStore.Close()
		auditStore = pgAuditStore
	}

	embedder := embedding.NewClient(cfg.Embedding)
	ctrl := server.NewRouterController(cfg, pgStore, auditStore, embedder, logger)
	defer ctrl.Close()

	telemetryRT, err := telemetry.Init(
		ctx,
		telemetry.Config{
			ServiceName:       "search-gateway",
			OTLPEndpoint:      cfg.Observability.OTLPEndpoint,
			SampleRatio:       cfg.Observability.SampleRatio,
			TraceStoreEnabled: cfg.Observability.TraceStoreEnabled,
			SlowQueryMs:       cfg.Observability.SlowQueryMs,
			TraceRetention:    time.Duration(cfg.Observability.TraceRetentionDays) * 24 * time.Hour,
		},
		pgStore,
		logger,
		func(sink, outcome string) {
			if m := ctrl.Metrics(); m != nil {
				m.IncTraceSpanExport(sink, outcome)
			}
		},
	)
	if err != nil {
		return err
	}
	ctrl.SetTelemetry(telemetryRT)

	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()

	srv := &http.Server{
		Addr:              cfg.BindAddr,
		Handler:           ctrl.Engine,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
		ConnContext:       server.WithConnStartTime,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: certReloader.GetCertificate,
		},
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("search_gateway_listening", "config", cfg.RedactedSummary())
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case err := <-errCh:
		return err
	case sig := <-sigCh:
		logger.Info("shutdown_signal_received", "signal", sig.String())
		ctrl.SetDraining(true)
		if cfg.PreDrainDelay > 0 {
			logger.Info("pre_drain_delay_started", "delay_secs", int(cfg.PreDrainDelay/time.Second))
			timer := time.NewTimer(cfg.PreDrainDelay)
			select {
			case err := <-errCh:
				timer.Stop()
				if err != nil {
					return err
				}
			case <-timer.C:
			}
		}
		if err := shutdownServer(srv, cfg.DrainTimeout, cancelBase); err != nil {
			return err
		}
		logger.Info("search_gateway_stopped_cleanly")
		return nil
	}
}

func shutdownServer(srv *http.Server, drainTimeout time.Duration, cancelBase context.CancelFunc) error {
	drainCtx, cancel := context.WithTimeout(context.Background(), drainTimeout)
	defer cancel()
	if err := srv.Shutdown(drainCtx); err != nil {
		if cancelBase != nil {
			cancelBase()
		}
		_ = srv.Close()
		return err
	}
	return nil
}
