package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"aginix/web-console/internal/config"
	"aginix/web-console/internal/metrics"
	"aginix/web-console/internal/proxy"
	"aginix/web-console/internal/server"
	"aginix/web-console/internal/telemetry"
)

func main() {
	configPath := flag.String("config", "", "Path to web-console TOML configuration file")
	checkConfig := flag.Bool("check-config", false, "Validate configuration offline and exit")
	flag.Parse()

	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "error: --config <path> is required")
		os.Exit(2)
	}

	cfg, err := config.LoadFromFile(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config validation failed: %v\n", err)
		os.Exit(1)
	}
	if *checkConfig {
		fmt.Printf("web-console config ok (%s)\n", cfg.String())
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	aginixClient, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		logger.Error("upstream_client_init_failed", "error", err.Error())
		os.Exit(1)
	}
	var gatewayClient proxy.GatewayClient
	if cfg.Upstream.SearchGateway.Enabled() {
		gw, gwErr := proxy.NewHTTPGatewayClient(*cfg.Upstream.SearchGateway)
		if gwErr != nil {
			logger.Error("gateway_client_init_failed", "error", gwErr.Error())
			os.Exit(1)
		}
		gatewayClient = gw
	}
	var promClient metrics.PrometheusClient
	if cfg.Upstream.Prometheus.Enabled() {
		pr, prErr := metrics.NewHTTPPrometheusClient(*cfg.Upstream.Prometheus)
		if prErr != nil {
			logger.Error("prometheus_client_init_failed", "error", prErr.Error())
			os.Exit(1)
		}
		promClient = pr
	}
	var ingestClient proxy.IngestAgentClient
	if cfg.Upstream.IngestAgent.Enabled() {
		ic, icErr := proxy.NewHTTPIngestAgentClient(*cfg.Upstream.IngestAgent)
		if icErr != nil {
			logger.Error("ingest_agent_client_init_failed", "error", icErr.Error())
			os.Exit(1)
		}
		ingestClient = ic
	}

	ctrl, err := server.NewRouterController(
		cfg,
		aginixClient,
		logger,
		nil,
		server.WithGateway(gatewayClient),
		server.WithPrometheus(promClient),
		server.WithIngestAgent(ingestClient),
	)
	if err != nil {
		logger.Error("router_init_failed", "error", err.Error())
		os.Exit(1)
	}

	var ingestor telemetry.BatchIngestor
	if tc, ok := gatewayClient.(proxy.TraceGatewayClient); ok && tc.TracesEnabled() {
		ingestor = tc
	}
	telemetryRT, tErr := telemetry.Init(
		context.Background(),
		telemetry.Config{
			ServiceName:          "web-console",
			OTLPEndpoint:         cfg.Observability.OTLPEndpoint,
			SampleRatio:          cfg.Observability.SampleRatio,
			InternalTraceEnabled: cfg.Observability.InternalTraceEnabled,
		},
		ingestor,
		logger,
		ctrl.Metrics().ObserveTraceSpanExport,
	)
	if tErr != nil {
		logger.Warn("telemetry_init_failed", "error", tErr.Error())
	} else {
		ctrl.SetTelemetry(telemetryRT)
	}

	srv := &http.Server{
		Addr:              cfg.Server.BindAddr,
		Handler:           ctrl.Engine,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       cfg.Server.ReadTimeout,
		WriteTimeout:      cfg.Server.WriteTimeout,
		IdleTimeout:       60 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		logger.Info("web_console_listening", "addr", cfg.Server.BindAddr, "env", cfg.Env)
		if serveErr := srv.ListenAndServe(); serveErr != nil && serveErr != http.ErrServerClosed {
			errCh <- serveErr
		}
	}()

	select {
	case serveErr := <-errCh:
		logger.Error("server_failed", "error", serveErr.Error())
		os.Exit(1)
	case sig := <-sigCh:
		logger.Info("shutdown_signal_received", "signal", sig.String())
		ctrl.SetDraining(true)
		if cfg.Server.PreDrainDelay > 0 {
			time.Sleep(cfg.Server.PreDrainDelay)
		}
		ctx, cancel := context.WithTimeout(context.Background(), cfg.Server.DrainTimeout)
		defer cancel()
		if shutdownErr := srv.Shutdown(ctx); shutdownErr != nil {
			logger.Error("graceful_shutdown_failed", "error", shutdownErr.Error())
			os.Exit(1)
		}
		_ = ctrl.Shutdown(ctx)
		logger.Info("web_console_stopped")
	}
}
