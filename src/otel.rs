//! OpenTelemetry tracing bridge and non-blocking dual-sink span exporter.
//!
//! Edge adapter layer: bridges `tracing` spans into `opentelemetry_sdk` (W3C Trace Context)
//! and asynchronously exports redacted [`TraceSpanRecord`] batches to the built-in
//! `search-gateway` trace store and/or an external OTLP/HTTP JSON collector without ever
//! blocking or failing production search requests.

use std::fmt;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::CancellationToken;
use opentelemetry::propagation::TextMapCompositePropagator;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tokio::sync::mpsc;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::EnvFilter;

use crate::observability::{OperationalMetrics, SpanAttrValue, SpanSink, TraceSpanRecord};
use crate::Result;

const SPAN_QUEUE_CAPACITY: usize = 2048;
const SPAN_BATCH_SIZE: usize = 64;
const SPAN_FLUSH_INTERVAL: Duration = Duration::from_millis(500);
const EXPORT_TIMEOUT: Duration = Duration::from_secs(3);

/// Configuration for the edge-layer dual-sink [`ObservabilityExporter`].
#[derive(Clone)]
pub struct ObservabilityExporterConfig {
    /// Logical service name attached to exported OTLP resourceSpans.
    pub service_name: String,
    /// Optional internal `search-gateway` trace batch endpoint (e.g. `https://search-gateway:8443/internal/v1/traces/batch`).
    pub internal_endpoint: Option<String>,
    /// Bearer credential for `internal_endpoint` (never logged or included in Debug output).
    pub internal_api_key: Option<String>,
    /// Optional PEM CA certificate bytes for verifying `internal_endpoint`.
    pub internal_ca_pem: Option<Vec<u8>>,
    /// Optional standard OTLP/HTTP JSON endpoint (e.g. `http://otel-collector:4318/v1/traces`).
    pub otlp_endpoint: Option<String>,
    /// Sampling ratio in `0.0..=1.0` applied to normal non-error fast spans.
    pub sample_ratio: f64,
    /// Slow-span threshold in milliseconds; spans at or above this duration are always retained.
    pub slow_request_ms: u64,
}

impl fmt::Debug for ObservabilityExporterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservabilityExporterConfig")
            .field("service_name", &self.service_name)
            .field("internal_endpoint", &self.internal_endpoint)
            .field(
                "internal_api_key",
                &self.internal_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field("otlp_endpoint", &self.otlp_endpoint)
            .field("sample_ratio", &self.sample_ratio)
            .field("slow_request_ms", &self.slow_request_ms)
            .finish()
    }
}

/// Non-blocking dual-sink [`SpanSink`] exporting redacted spans to built-in PG trace store and/or OTLP.
pub struct ObservabilityExporter {
    tx: mpsc::Sender<TraceSpanRecord>,
    sample_ratio_bits: AtomicU64,
    slow_threshold_us: AtomicI64,
    has_internal: bool,
    has_otlp: bool,
    metrics: Arc<OperationalMetrics>,
    shutdown: CancellationToken,
}

impl fmt::Debug for ObservabilityExporter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservabilityExporter")
            .field("sample_ratio", &self.sample_ratio())
            .field("slow_threshold_us", &self.slow_threshold_us())
            .finish()
    }
}

impl ObservabilityExporter {
    /// Starts a bounded background Tokio exporter task and returns a shareable non-blocking handle.
    pub fn spawn(
        config: ObservabilityExporterConfig,
        metrics: Arc<OperationalMetrics>,
    ) -> Result<Arc<Self>> {
        let internal_client = if config.internal_endpoint.is_some() {
            let mut builder = reqwest::Client::builder()
                .timeout(EXPORT_TIMEOUT)
                .connect_timeout(Duration::from_secs(2))
                .redirect(reqwest::redirect::Policy::none());
            if let Some(pem) = &config.internal_ca_pem {
                let cert = reqwest::Certificate::from_pem(pem).map_err(|err| {
                    crate::AginixError::Component(format!("invalid trace CA certificate: {err}"))
                })?;
                builder = builder.add_root_certificate(cert);
            }
            Some(builder.build().map_err(|err| {
                crate::AginixError::Component(format!("failed to build trace HTTP client: {err}"))
            })?)
        } else {
            None
        };

        let otlp_client = if config.otlp_endpoint.is_some() {
            Some(
                reqwest::Client::builder()
                    .timeout(EXPORT_TIMEOUT)
                    .connect_timeout(Duration::from_secs(2))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .map_err(|err| {
                        crate::AginixError::Component(format!(
                            "failed to build OTLP HTTP client: {err}"
                        ))
                    })?,
            )
        } else {
            None
        };

        let (tx, rx) = mpsc::channel::<TraceSpanRecord>(SPAN_QUEUE_CAPACITY);
        let shutdown = CancellationToken::new();
        let sample_ratio = config.sample_ratio.clamp(0.0, 1.0);
        let slow_threshold_us =
            i64::try_from(config.slow_request_ms.saturating_mul(1_000)).unwrap_or(1_000_000);
        let has_internal = internal_client.is_some();
        let has_otlp = otlp_client.is_some();

        let worker_metrics = Arc::clone(&metrics);
        let worker_shutdown = shutdown.clone();
        tokio::spawn(run_export_worker(
            rx,
            config,
            internal_client,
            otlp_client,
            worker_metrics,
            worker_shutdown,
        ));

        Ok(Arc::new(Self {
            tx,
            sample_ratio_bits: AtomicU64::new(sample_ratio.to_bits()),
            slow_threshold_us: AtomicI64::new(slow_threshold_us),
            has_internal,
            has_otlp,
            metrics,
            shutdown,
        }))
    }

    /// Returns the currently active trace sampling ratio in `0.0..=1.0`.
    pub fn sample_ratio(&self) -> f64 {
        f64::from_bits(self.sample_ratio_bits.load(Ordering::Relaxed))
    }

    /// Returns the currently active slow-span threshold in microseconds.
    pub fn slow_threshold_us(&self) -> i64 {
        self.slow_threshold_us.load(Ordering::Relaxed)
    }

    /// Atomically updates the trace sampling ratio (`0.0..=1.0`) and slow-span threshold (`50..=60_000` ms).
    pub fn update_sampling(&self, sample_ratio: f64, slow_request_ms: u64) {
        let clamped_ratio = if sample_ratio.is_finite() {
            sample_ratio.clamp(0.0, 1.0)
        } else {
            1.0
        };
        let clamped_ms = slow_request_ms.clamp(50, 60_000);
        let threshold_us = i64::try_from(clamped_ms.saturating_mul(1_000)).unwrap_or(60_000_000);
        self.sample_ratio_bits
            .store(clamped_ratio.to_bits(), Ordering::Relaxed);
        self.slow_threshold_us
            .store(threshold_us, Ordering::Relaxed);
    }

    /// Triggers graceful drain of the background exporter worker.
    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    /// Returns the cancellation token that gracefully drains the background exporter worker.
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    fn should_retain(&self, span: &TraceSpanRecord) -> bool {
        let slow_threshold_us = self.slow_threshold_us();
        if span.status_code != "ok" || span.duration_us >= slow_threshold_us {
            return true;
        }
        let sample_ratio = self.sample_ratio();
        if sample_ratio >= 1.0 {
            return true;
        }
        if sample_ratio <= 0.0 {
            return false;
        }
        let tail = span
            .trace_id
            .get(span.trace_id.len().saturating_sub(8)..)
            .unwrap_or("0");
        let bucket = u32::from_str_radix(tail, 16).unwrap_or(0);
        let ratio = f64::from(bucket) / f64::from(u32::MAX);
        ratio <= sample_ratio
    }
}

impl SpanSink for ObservabilityExporter {
    fn try_record(&self, span: TraceSpanRecord) -> bool {
        if !self.should_retain(&span) {
            return false;
        }
        match self.tx.try_send(span) {
            Ok(()) => true,
            Err(_) => {
                self.metrics.observe_telemetry_drop();
                if self.has_internal {
                    self.metrics
                        .observe_trace_span_export("internal", "dropped");
                }
                if self.has_otlp {
                    self.metrics.observe_trace_span_export("otlp", "dropped");
                }
                false
            }
        }
    }
}

async fn run_export_worker(
    mut rx: mpsc::Receiver<TraceSpanRecord>,
    config: ObservabilityExporterConfig,
    internal_client: Option<reqwest::Client>,
    otlp_client: Option<reqwest::Client>,
    metrics: Arc<OperationalMetrics>,
    shutdown: CancellationToken,
) {
    let mut batch: Vec<TraceSpanRecord> = Vec::with_capacity(SPAN_BATCH_SIZE);
    let mut interval = tokio::time::interval(SPAN_FLUSH_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                while let Ok(sp) = rx.try_recv() {
                    batch.push(sp);
                    if batch.len() >= SPAN_BATCH_SIZE {
                        flush_batch(&batch, &config, internal_client.as_ref(), otlp_client.as_ref(), &metrics).await;
                        batch.clear();
                    }
                }
                if !batch.is_empty() {
                    flush_batch(&batch, &config, internal_client.as_ref(), otlp_client.as_ref(), &metrics).await;
                }
                break;
            }
            maybe_span = rx.recv() => {
                match maybe_span {
                    Some(sp) => {
                        batch.push(sp);
                        if batch.len() >= SPAN_BATCH_SIZE {
                            flush_batch(&batch, &config, internal_client.as_ref(), otlp_client.as_ref(), &metrics).await;
                            batch.clear();
                        }
                    }
                    None => {
                        if !batch.is_empty() {
                            flush_batch(&batch, &config, internal_client.as_ref(), otlp_client.as_ref(), &metrics).await;
                        }
                        break;
                    }
                }
            }
            _ = interval.tick() => {
                if !batch.is_empty() {
                    flush_batch(&batch, &config, internal_client.as_ref(), otlp_client.as_ref(), &metrics).await;
                    batch.clear();
                }
            }
        }
    }
}

async fn flush_batch(
    batch: &[TraceSpanRecord],
    config: &ObservabilityExporterConfig,
    internal_client: Option<&reqwest::Client>,
    otlp_client: Option<&reqwest::Client>,
    metrics: &OperationalMetrics,
) {
    if let (Some(client), Some(endpoint)) = (internal_client, config.internal_endpoint.as_deref()) {
        let payload = serialize_internal_trace_batch(batch);
        let mut req = client
            .post(endpoint)
            .header("Content-Type", "application/json")
            .body(payload);
        if let Some(key) = config.internal_api_key.as_deref() {
            req = req.header("Authorization", format!("Bearer {key}"));
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                metrics.observe_trace_span_export("internal", "ok");
            }
            _ => {
                metrics.observe_trace_span_export("internal", "error");
            }
        }
    }

    if let (Some(client), Some(endpoint)) = (otlp_client, config.otlp_endpoint.as_deref()) {
        let payload = serialize_otlp_json_batch(&config.service_name, batch);
        match client
            .post(endpoint)
            .header("Content-Type", "application/json")
            .body(payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                metrics.observe_trace_span_export("otlp", "ok");
            }
            _ => {
                metrics.observe_trace_span_export("otlp", "error");
            }
        }
    }
}

pub(crate) fn serialize_internal_trace_batch(spans: &[TraceSpanRecord]) -> String {
    let items: Vec<serde_json::Value> = spans
        .iter()
        .map(|s| {
            let mut attrs = serde_json::Map::new();
            for (k, v) in &s.attributes {
                let jv = match v {
                    SpanAttrValue::String(sv) => serde_json::Value::String(sv.clone()),
                    SpanAttrValue::Int(iv) => serde_json::Value::Number((*iv).into()),
                    SpanAttrValue::Bool(bv) => serde_json::Value::Bool(*bv),
                };
                attrs.insert(k.clone(), jv);
            }
            serde_json::json!({
                "trace_id": s.trace_id,
                "span_id": s.span_id,
                "parent_span_id": s.parent_span_id,
                "request_id": s.request_id,
                "service_name": s.service_name,
                "operation_name": s.operation_name,
                "span_kind": s.span_kind,
                "tenant_fp": s.tenant_fp,
                "status_code": s.status_code,
                "http_status": s.http_status,
                "start_time_us": s.start_time_us,
                "duration_us": s.duration_us,
                "attributes": attrs,
            })
        })
        .collect();
    serde_json::json!({ "spans": items }).to_string()
}

pub(crate) fn serialize_otlp_json_batch(service_name: &str, spans: &[TraceSpanRecord]) -> String {
    let otlp_spans: Vec<serde_json::Value> = spans
        .iter()
        .map(|s| {
            let kind = match s.span_kind.as_str() {
                "server" => 2,
                "client" => 3,
                "producer" => 4,
                "consumer" => 5,
                _ => 1,
            };
            let start_ns = i128::from(s.start_time_us.max(0)).saturating_mul(1_000);
            let end_ns =
                start_ns.saturating_add(i128::from(s.duration_us.max(0)).saturating_mul(1_000));
            let mut attrs: Vec<serde_json::Value> = Vec::with_capacity(s.attributes.len() + 2);
            if !s.request_id.is_empty() {
                attrs.push(serde_json::json!({
                    "key": "aginix.request_id",
                    "value": { "stringValue": s.request_id }
                }));
            }
            if !s.tenant_fp.is_empty() {
                attrs.push(serde_json::json!({
                    "key": "aginix.tenant_fp",
                    "value": { "stringValue": s.tenant_fp }
                }));
            }
            for (k, v) in &s.attributes {
                if k == "aginix.request_id" || k == "aginix.tenant_fp" {
                    continue;
                }
                let val = match v {
                    SpanAttrValue::String(sv) => serde_json::json!({ "stringValue": sv }),
                    SpanAttrValue::Int(iv) => serde_json::json!({ "intValue": iv.to_string() }),
                    SpanAttrValue::Bool(bv) => serde_json::json!({ "boolValue": bv }),
                };
                attrs.push(serde_json::json!({ "key": k, "value": val }));
            }
            let status_code = if s.status_code == "ok" { 1 } else { 2 };
            let mut obj = serde_json::Map::new();
            obj.insert(
                "traceId".into(),
                serde_json::Value::String(s.trace_id.clone()),
            );
            obj.insert(
                "spanId".into(),
                serde_json::Value::String(s.span_id.clone()),
            );
            if !s.parent_span_id.is_empty() {
                obj.insert(
                    "parentSpanId".into(),
                    serde_json::Value::String(s.parent_span_id.clone()),
                );
            }
            obj.insert(
                "name".into(),
                serde_json::Value::String(s.operation_name.clone()),
            );
            obj.insert("kind".into(), serde_json::Value::Number(kind.into()));
            obj.insert(
                "startTimeUnixNano".into(),
                serde_json::Value::String(start_ns.to_string()),
            );
            obj.insert(
                "endTimeUnixNano".into(),
                serde_json::Value::String(end_ns.to_string()),
            );
            obj.insert("attributes".into(), serde_json::Value::Array(attrs));
            obj.insert("status".into(), serde_json::json!({ "code": status_code }));
            serde_json::Value::Object(obj)
        })
        .collect();

    serde_json::json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [{
                    "key": "service.name",
                    "value": { "stringValue": service_name }
                }]
            },
            "scopeSpans": [{
                "scope": { "name": "aginix", "version": env!("CARGO_PKG_VERSION") },
                "spans": otlp_spans
            }]
        }]
    })
    .to_string()
}

/// Thread-safe indirection allowing core services built synchronously (e.g. during
/// `--check-config`) to attach a live Tokio [`ObservabilityExporter`] once bound.
#[derive(Default)]
pub struct SwitchableSpanSink {
    inner: std::sync::RwLock<Option<Arc<dyn SpanSink>>>,
}

impl fmt::Debug for SwitchableSpanSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active = self.inner.read().map(|g| g.is_some()).unwrap_or(false);
        f.debug_struct("SwitchableSpanSink")
            .field("active", &active)
            .finish()
    }
}

impl SwitchableSpanSink {
    /// Installs or replaces the live underlying [`SpanSink`].
    pub fn install(&self, sink: Arc<dyn SpanSink>) {
        if let Ok(mut guard) = self.inner.write() {
            *guard = Some(sink);
        }
    }
}

impl SpanSink for SwitchableSpanSink {
    fn try_record(&self, span: TraceSpanRecord) -> bool {
        if let Ok(guard) = self.inner.read() {
            if let Some(sink) = guard.as_ref() {
                return sink.try_record(span);
            }
        }
        false
    }
}

/// Initializes structured JSON logging bridged with an OpenTelemetry W3C `SdkTracerProvider`.
pub fn init_server_tracing(service_name: &'static str) -> SdkTracerProvider {
    opentelemetry::global::set_text_map_propagator(TextMapCompositePropagator::new(vec![
        Box::new(TraceContextPropagator::new()),
    ]));
    let provider = SdkTracerProvider::builder().build();
    opentelemetry::global::set_tracer_provider(provider.clone());
    let tracer = provider.tracer(service_name);
    let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let fmt_layer = tracing_subscriber::fmt::layer()
        .json()
        .with_current_span(true)
        .with_span_list(false)
        .with_target(true);
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(fmt_layer)
        .with(otel_layer)
        .try_init();
    provider
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sample_span() -> TraceSpanRecord {
        let mut sp = TraceSpanRecord {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
            span_id: "00f067aa0ba902b7".into(),
            parent_span_id: String::new(),
            request_id: "req-1234567890abcdef".into(),
            service_name: "aginix".into(),
            operation_name: "aginix.http.search".into(),
            span_kind: "server".into(),
            tenant_fp: "h:abcdef0123456789abcdef0123456789".into(),
            status_code: "ok".into(),
            http_status: Some(200),
            start_time_us: 1_700_000_000_000_000,
            duration_us: 45_000,
            attributes: BTreeMap::new(),
        };
        sp.set_attr("aginix.hit_count", SpanAttrValue::Int(5));
        sp.set_attr("raw_query", SpanAttrValue::String("secret pii".into()));
        sp
    }

    #[test]
    fn otlp_and_internal_serializers_preserve_w3c_ids_and_redact_disallowed_attrs() {
        let sp = sample_span();
        assert!(!sp.attributes.contains_key("raw_query"));
        assert!(sp.attributes.contains_key("aginix.hit_count"));

        let internal = serialize_internal_trace_batch(std::slice::from_ref(&sp));
        assert!(internal.contains("4bf92f3577b34da6a3ce929d0e0e4736"));
        assert!(!internal.contains("secret pii"));

        let otlp = serialize_otlp_json_batch("aginix", &[sp]);
        let parsed: serde_json::Value = serde_json::from_str(&otlp).expect("valid otlp json");
        let span_obj = &parsed["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span_obj["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(span_obj["spanId"], "00f067aa0ba902b7");
        assert_eq!(span_obj["kind"], 2);
        assert_eq!(span_obj["status"]["code"], 1);
    }

    #[test]
    fn queue_drop_reports_only_enabled_otlp_sink() {
        let metrics = Arc::new(OperationalMetrics::default());
        let (tx, rx) = mpsc::channel::<TraceSpanRecord>(1);
        drop(rx);
        let exporter = ObservabilityExporter {
            tx,
            sample_ratio_bits: AtomicU64::new(1.0_f64.to_bits()),
            slow_threshold_us: AtomicI64::new(1_000_000),
            has_internal: false,
            has_otlp: true,
            metrics: Arc::clone(&metrics),
            shutdown: CancellationToken::new(),
        };
        assert!(!exporter.try_record(sample_span()));
        let rendered = metrics.prometheus_text();
        assert!(
            rendered
                .contains(r#"aginix_trace_spans_exported_total{sink="otlp",outcome="dropped"} 1"#)
                || rendered.contains(
                    r#"aginix_trace_spans_exported_total{outcome="dropped",sink="otlp"} 1"#
                )
        );
        assert!(
            rendered.contains(
                r#"aginix_trace_spans_exported_total{sink="internal",outcome="dropped"} 0"#
            ) || rendered.contains(
                r#"aginix_trace_spans_exported_total{outcome="dropped",sink="internal"} 0"#
            )
        );
    }

    #[tokio::test]
    async fn observability_exporter_hot_reloads_sampling_and_slow_threshold() {
        let metrics = Arc::new(OperationalMetrics::default());
        let exporter = ObservabilityExporter::spawn(
            ObservabilityExporterConfig {
                service_name: "aginix".into(),
                internal_endpoint: None,
                internal_api_key: None,
                internal_ca_pem: None,
                otlp_endpoint: None,
                sample_ratio: 1.0,
                slow_request_ms: 1_000,
            },
            metrics,
        )
        .expect("spawn exporter");

        let fast_span = TraceSpanRecord {
            trace_id: "0123456789abcdef0123456789abcdef".into(),
            span_id: "0123456789abcdef".into(),
            parent_span_id: String::new(),
            request_id: "req-1".into(),
            service_name: "aginix".into(),
            operation_name: "aginix.search".into(),
            span_kind: "server".into(),
            tenant_fp: String::new(),
            status_code: "ok".into(),
            http_status: Some(200),
            start_time_us: 1_700_000_000_000_000,
            duration_us: 200_000,
            attributes: std::collections::BTreeMap::new(),
        };
        assert!(exporter.should_retain(&fast_span));

        exporter.update_sampling(0.0, 150);
        assert_eq!(exporter.sample_ratio(), 0.0);
        assert_eq!(exporter.slow_threshold_us(), 150_000);
        assert!(exporter.should_retain(&fast_span));

        exporter.update_sampling(0.0, 500);
        assert!(!exporter.should_retain(&fast_span));
        exporter.shutdown_token().cancel();
    }
}
