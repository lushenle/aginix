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

	"aginix/search-gateway/internal/telemetry"
)

func (h *Handler) connectionAgeMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if h.cfg.MaxConnectionAge > 0 {
			if started, ok := ConnStartTime(c.Request.Context()); ok && time.Since(started) >= h.cfg.MaxConnectionAge {
				c.Header("Connection", "close")
			}
		}
		c.Next()
	}
}

func (h *Handler) accessLogMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		started := time.Now()
		routeName := classifyRoute(c)
		ctx, reqID, invalidTP := telemetry.ExtractRequestContext(c.Request.Context(), c.Request.Header)
		if h.telemetry != nil {
			var span trace.Span
			ctx, span = h.telemetry.Tracer().Start(
				ctx,
				"search-gateway.http."+routeName,
				trace.WithSpanKind(trace.SpanKindServer),
				trace.WithAttributes(
					attribute.String("http.method", c.Request.Method),
					attribute.String("http.route", routeName),
					attribute.String("aginix.request_id", reqID),
				),
			)
			if invalidTP {
				span.SetAttributes(attribute.Bool("aginix.invalid_traceparent", true))
			}
			defer func() {
				status := c.Writer.Status()
				span.SetAttributes(attribute.Int("http.status_code", status))
				if status >= 400 {
					span.SetStatus(codes.Error, http.StatusText(status))
				}
				span.End()
			}()
		}
		c.Request = c.Request.WithContext(ctx)
		telemetry.InjectResponseHeaders(ctx, c.Writer.Header(), reqID)

		c.Next()
		elapsed := time.Since(started)
		status := c.Writer.Status()
		h.metrics.ObserveHTTPRequest(routeName, status, elapsed)
		reqLogger := telemetry.LoggerWithContext(c.Request.Context(), h.logger)
		reqLogger.Info(
			"http_request",
			"method", c.Request.Method,
			"path", c.Request.URL.Path,
			"status", status,
			"latency_ms", elapsed.Milliseconds(),
		)
	}
}

func classifyRoute(c *gin.Context) string {
	switch c.FullPath() {
	case "/healthz":
		return routeHealthz
	case "/readyz":
		return routeReadyz
	case "/metrics":
		return routeMetrics
	case "/v1/query":
		return routeQuery
	case "/v1/documents":
		if c.Request.Method == http.MethodGet {
			return routeDocumentsList
		}
		return routeDocumentsUpsert
	case "/v1/documents/upload":
		return routeDocumentsUpload
	case "/v1/documents/:id":
		if c.Request.Method == http.MethodGet {
			return routeDocumentsGet
		}
		return routeDocumentsDelete
	case "/v1/documents/:id/chunks":
		return routeDocumentsGet
	case "/v1/document-stats":
		return routeDocumentsStats
	case "/v1/documents/:id/location":
		return routeDocumentsUpsert
	case "/internal/v1/audit":
		return routeInternalAudit
	case "/internal/v1/audit/events":
		return routeInternalAuditList
	case "/internal/v1/traces/batch", "/internal/v1/traces", "/internal/v1/traces/:trace_id":
		return routeInternalTraces
	case "/internal/v1/control-plane/snapshot":
		return routeInternalCPSnap
	case "/internal/v1/usage/batch", "/internal/v1/usage/summary":
		return routeInternalUsage
	default:
		if strings.HasPrefix(c.FullPath(), "/v1/spaces") {
			return routeDocumentsList
		}
		if strings.HasPrefix(c.FullPath(), "/internal/v1/control-plane/") || strings.HasPrefix(c.FullPath(), "/internal/v1/embedding/") || strings.HasPrefix(c.FullPath(), "/internal/v1/eval/") {
			return routeInternalCP
		}
		return routeOther
	}
}

func (h *Handler) concurrencyLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		select {
		case h.semaphore <- struct{}{}:
			h.metrics.IncInFlightSearch()
			defer func() {
				h.metrics.DecInFlightSearch()
				<-h.semaphore
			}()
			c.Next()
		default:
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "service_busy"})
		}
	}
}

func (h *Handler) auditConcurrencyLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		select {
		case h.auditSemaphore <- struct{}{}:
			h.metrics.IncInFlightAudit()
			defer func() {
				h.metrics.DecInFlightAudit()
				<-h.auditSemaphore
			}()
			c.Next()
		default:
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "service_busy"})
		}
	}
}

func (h *Handler) ingestConcurrencyMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		select {
		case h.ingestSem <- struct{}{}:
			h.metrics.IncInFlightIngest()
			defer func() {
				h.metrics.DecInFlightIngest()
				<-h.ingestSem
			}()
			c.Next()
		default:
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "service_busy"})
		}
	}
}

func (h *Handler) bearerAuthMiddleware(apiKey string) gin.HandlerFunc {
	expected := []byte("Bearer " + apiKey)
	return func(c *gin.Context) {
		provided := []byte(c.GetHeader("Authorization"))
		if subtle.ConstantTimeCompare(provided, expected) != 1 {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		c.Next()
	}
}
