package server

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"aginix/web-console/internal/metrics"
)

type opsServiceHealth struct {
	Configured bool            `json:"configured"`
	Live       bool            `json:"live"`
	Ready      bool            `json:"ready"`
	Details    json.RawMessage `json:"details,omitempty"`
}

type opsOverviewResponse struct {
	MetricsSource  string                          `json:"metrics_source"`
	CollectedAt    string                          `json:"collected_at"`
	GrafanaURL     string                          `json:"grafana_url,omitempty"`
	AginixHealth   opsServiceHealth                `json:"aginix_health"`
	GatewayHealth  opsServiceHealth                `json:"gateway_health"`
	AginixMetrics  *metrics.AginixMetricsSnapshot  `json:"aginix_metrics,omitempty"`
	GatewayMetrics *metrics.GatewayMetricsSnapshot `json:"gateway_metrics,omitempty"`
	Errors         map[string]string               `json:"errors,omitempty"`
}

func (h *Handler) handleOpsOverview(c *gin.Context) {
	token, _, ok := h.requireIdentityAndPermission(c, "ops:read")
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	source := "direct_single_replica"
	if h.prometheus != nil {
		source = "prometheus"
	}
	resp := opsOverviewResponse{
		MetricsSource: source,
		CollectedAt:   h.nowFunc().UTC().Format(time.RFC3339),
		GrafanaURL:    h.cfg.Observability.GrafanaURL,
		AginixHealth:  opsServiceHealth{Configured: true},
		GatewayHealth: opsServiceHealth{Configured: h.gateway != nil},
		Errors:        map[string]string{},
	}

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	setErr := func(key, msg string) {
		mu.Lock()
		resp.Errors[key] = msg
		mu.Unlock()
	}

	// 1. Probe aginix-server liveness, readiness, and structured /v1/admin/status.
	wg.Add(1)
	go func() {
		defer wg.Done()
		live := h.aginix.Healthz(ctx)
		ready := h.aginix.Readyz(ctx)
		statusResp, err := h.aginix.AdminStatus(ctx, token, reqID, traceID)
		mu.Lock()
		resp.AginixHealth.Live = live
		resp.AginixHealth.Ready = ready
		if err == nil && statusResp.Status == http.StatusOK && json.Valid(statusResp.Body) {
			resp.AginixHealth.Details = json.RawMessage(statusResp.Body)
		} else if err != nil {
			resp.Errors["aginix_status"] = "aginix_status_unavailable"
		}
		mu.Unlock()
	}()

	// 2. Probe search-gateway liveness & readiness when configured.
	if h.gateway != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			live := h.gateway.Healthz(ctx)
			ready := h.gateway.Readyz(ctx)
			mu.Lock()
			resp.GatewayHealth.Live = live
			resp.GatewayHealth.Ready = ready
			mu.Unlock()
		}()
	}

	// 3. Collect operational metrics from cluster Prometheus (multi-replica) or direct /metrics scrape.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if h.prometheus != nil {
			snap, err := h.prometheus.QueryAginix(ctx)
			if err != nil {
				setErr("aginix_metrics", "prometheus_query_degraded")
			}
			mu.Lock()
			resp.AginixMetrics = &snap
			mu.Unlock()
			return
		}
		raw, err := h.aginix.Metrics(ctx)
		if err != nil {
			setErr("aginix_metrics", "aginix_metrics_unavailable")
			return
		}
		snap := metrics.ParseAginixMetrics(raw)
		mu.Lock()
		resp.AginixMetrics = &snap
		mu.Unlock()
	}()

	if h.gateway != nil || h.prometheus != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if h.prometheus != nil {
				snap, err := h.prometheus.QueryGateway(ctx)
				if err != nil {
					setErr("gateway_metrics", "prometheus_query_degraded")
				}
				mu.Lock()
				resp.GatewayMetrics = &snap
				mu.Unlock()
				return
			}
			if h.gateway == nil {
				return
			}
			raw, err := h.gateway.Metrics(ctx)
			if err != nil {
				setErr("gateway_metrics", "gateway_metrics_unavailable")
				return
			}
			snap := metrics.ParseGatewayMetrics(raw)
			mu.Lock()
			resp.GatewayMetrics = &snap
			mu.Unlock()
		}()
	}

	wg.Wait()
	if len(resp.Errors) == 0 {
		resp.Errors = nil
	}
	c.JSON(http.StatusOK, resp)
}

func (h *Handler) handleOpsConfig(c *gin.Context) {
	token, _, ok := h.requireIdentityAndPermission(c, "policy:read")
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := h.aginix.AdminConfig(c.Request.Context(), token, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}

func (h *Handler) handleEvalFingerprints(c *gin.Context) {
	token, _, ok := h.requireIdentityAndPermission(c, "eval:run")
	if !ok {
		return
	}
	rawBody, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	resp, err := h.aginix.AdminFingerprintIDs(c.Request.Context(), token, rawBody, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	writeRawJSON(c, resp)
}
