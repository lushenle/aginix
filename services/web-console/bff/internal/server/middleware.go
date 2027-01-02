package server

import (
	"crypto/subtle"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"aginix/web-console/internal/telemetry"
)

func (h *Handler) securityHeadersMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "no-referrer")
		c.Header(
			"Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
		)
		c.Next()
	}
}

func (h *Handler) accessLogMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		started := time.Now()
		reqID := resolveCorrelationID(c.GetHeader("X-Request-Id"), "req")
		ctx, invalidTP := telemetry.ExtractW3CContext(c.Request.Context(), c.Request.Header)
		routeGroup := classifySpanRoute(c.FullPath(), c.Request.URL.Path)
		var span trace.Span
		if h.telemetry != nil {
			ctx, span = h.telemetry.Tracer().Start(
				ctx,
				"web-console.http."+routeGroup,
				trace.WithSpanKind(trace.SpanKindServer),
				trace.WithAttributes(
					attribute.String("http.method", c.Request.Method),
					attribute.String("http.route", routeGroup),
					attribute.String("aginix.request_id", reqID),
				),
			)
			if invalidTP {
				span.SetAttributes(attribute.Bool("aginix.invalid_traceparent", true))
			}
			defer func() {
				st := c.Writer.Status()
				span.SetAttributes(attribute.Int("http.status_code", st))
				if tfp, exists := c.Get("tenant_fp"); exists {
					if s, ok := tfp.(string); ok && s != "" {
						span.SetAttributes(attribute.String("aginix.tenant_fp", s))
					}
				}
				if st >= 400 {
					span.SetStatus(codes.Error, http.StatusText(st))
				}
				span.End()
			}()
		}
		c.Request = c.Request.WithContext(ctx)
		traceID := ""
		spanID := ""
		if sc := trace.SpanFromContext(ctx).SpanContext(); sc.IsValid() {
			traceID = sc.TraceID().String()
			spanID = sc.SpanID().String()
		}
		if traceID == "" {
			if rawTID := strings.ToLower(strings.TrimSpace(c.GetHeader("X-Trace-Id"))); telemetry.IsValidW3CHexID(rawTID, 32) {
				traceID = rawTID
			} else {
				traceID = telemetry.GenerateW3CTraceID()
			}
		}
		c.Set("request_id", reqID)
		c.Set("trace_id", traceID)
		c.Header("X-Request-Id", reqID)
		c.Header("X-Trace-Id", traceID)
		telemetry.InjectHeaders(ctx, c.Writer.Header())
		h.bffMetrics.IncRequest()

		c.Next()

		elapsed := time.Since(started)
		h.bffMetrics.ObserveHTTPRequestWithTrace(c.FullPath(), c.Request.URL.Path, c.Writer.Status(), elapsed, traceID)
		h.logger.Info(
			"http_request",
			"method", c.Request.Method,
			"path", c.Request.URL.Path,
			"status", c.Writer.Status(),
			"latency_ms", elapsed.Milliseconds(),
			"request_id", reqID,
			"trace_id", traceID,
			"span_id", spanID,
		)
	}
}

func classifySpanRoute(fullPath, rawPath string) string {
	switch {
	case fullPath == "/healthz":
		return "healthz"
	case fullPath == "/readyz":
		return "readyz"
	case fullPath == "/metrics":
		return "metrics"
	case strings.HasPrefix(fullPath, "/api/auth/") || strings.HasPrefix(fullPath, "/api/v1/auth/") || strings.HasPrefix(fullPath, "/auth/"):
		return "auth"
	case strings.HasPrefix(fullPath, "/api/search") || strings.HasPrefix(fullPath, "/api/v1/search"):
		return "search"
	case strings.HasPrefix(fullPath, "/api/kb") || strings.HasPrefix(fullPath, "/api/v1/kb"):
		return "kb"
	case strings.HasPrefix(fullPath, "/api/audit"):
		return "audit"
	case strings.HasPrefix(fullPath, "/api/quota") || strings.HasPrefix(fullPath, "/api/v1/quota"):
		return "quota"
	case strings.HasPrefix(fullPath, "/api/ops"):
		return "ops"
	case strings.HasPrefix(fullPath, "/api/eval"):
		return "eval"
	case strings.HasPrefix(fullPath, "/api/admin") || strings.HasPrefix(fullPath, "/api/v1/admin"):
		return "admin"
	case strings.HasPrefix(fullPath, "/api/traces"):
		return "traces"
	case fullPath == "" && !strings.HasPrefix(rawPath, "/api/") && !strings.HasPrefix(rawPath, "/auth/"):
		return "spa"
	default:
		return "other"
	}
}

func (h *Handler) concurrencyMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		select {
		case h.semaphore <- struct{}{}:
			h.bffMetrics.IncInFlight()
			defer func() {
				h.bffMetrics.DecInFlight()
				<-h.semaphore
			}()
			c.Next()
		default:
			c.Header("Cache-Control", "no-store")
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "service_busy"})
		}
	}
}

func (h *Handler) csrfMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			c.Next()
			return
		}
		origin := strings.TrimSpace(c.GetHeader("Origin"))
		if origin == "" {
			c.Header("Cache-Control", "no-store")
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "csrf_origin_required"})
			return
		}
		if _, ok := h.originAllow[origin]; !ok {
			c.Header("Cache-Control", "no-store")
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "csrf_origin_forbidden"})
			return
		}
		if secFetch := strings.TrimSpace(c.GetHeader("Sec-Fetch-Site")); secFetch != "" &&
			secFetch != "same-origin" && secFetch != "none" {
			c.Header("Cache-Control", "no-store")
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "csrf_cross_site_forbidden"})
			return
		}
		cookieToken, err := c.Cookie(h.cfg.Auth.CSRFCookieName)
		headerToken := strings.TrimSpace(c.GetHeader(csrfHeaderName))
		if err != nil || cookieToken == "" || headerToken == "" ||
			subtle.ConstantTimeCompare([]byte(cookieToken), []byte(headerToken)) != 1 {
			c.Header("Cache-Control", "no-store")
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "csrf_token_mismatch"})
			return
		}
		c.Next()
	}
}
