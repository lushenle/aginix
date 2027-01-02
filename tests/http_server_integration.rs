#![allow(missing_docs)]

use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use axum::{
    body::Bytes,
    extract::DefaultBodyLimit,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Router,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Notify,
};

use aginix::{
    AdapterPolicy, AsyncAgentRuntime, AuthenticatedIdentity, AuthenticationRequest, AxumServer,
    BoxFuture, CompositeServerRouter, DataGovernancePolicy, DefaultQueryPlanner, DefaultReranker,
    DeliveryAdmissionPolicy, DeliveryEndpoint, DeliveryRequestPolicy, DeliveryService,
    DeliveryServicePolicy, Document, ExecutionContext, HitProvenance, HttpRequest, HttpResponse,
    HttpServerConfig, IdentityProvider, InMemoryQuota, OAuthRouteHandler, OpenAiChatSynthesizer,
    OpenAiHttpRequest, OpenAiHttpResponse, OpenAiHttpSender, OpenAiWireTransport,
    ProductionRetriever, QuotaLimiter, QuotaPolicy, RetrievalBackend, RetrievalBackendRequest,
    RetrievalCapabilities, RetrievalPage, SearchHit, StreamSynthesisChunk, SynthesisConfig,
};

#[tokio::test]
async fn axum_server_reuses_http1_keep_alive_connection_and_accepts_multi_value_headers() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let router = Router::new().route(
        "/echo",
        get(move |headers: HeaderMap| {
            let hits = Arc::clone(&hits_clone);
            async move {
                let count = hits.fetch_add(1, Ordering::AcqRel) + 1;
                let via_count = headers.get_all("via").iter().count();
                format!("count={count};via={via_count}")
            }
        }),
    );
    let config = HttpServerConfig::new("127.0.0.1:0".parse().unwrap());
    let server = AxumServer::bind(config, router, || {}).await.expect("bind");
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());

    // Send two sequential HTTP/1.1 Keep-Alive requests with repeated Via headers over ONE socket.
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let req1 = b"GET /echo HTTP/1.1\r\nHost: localhost\r\nVia: 1.1 proxy-a\r\nVia: 1.1 proxy-b\r\nConnection: keep-alive\r\n\r\n";
    stream.write_all(req1).await.expect("write 1");
    let mut buf1 = [0u8; 512];
    let n1 = stream.read(&mut buf1).await.expect("read 1");
    let resp1 = String::from_utf8_lossy(&buf1[..n1]);
    assert!(resp1.starts_with("HTTP/1.1 200 OK\r\n"), "resp1={resp1:?}");
    assert!(resp1.contains("count=1;via=2"), "resp1={resp1:?}");

    let req2 = b"GET /echo HTTP/1.1\r\nHost: localhost\r\nVia: 1.1 proxy-a\r\nVia: 1.1 proxy-b\r\nConnection: close\r\n\r\n";
    stream.write_all(req2).await.expect("write 2");
    let mut buf2 = Vec::new();
    stream.read_to_end(&mut buf2).await.expect("read 2");
    let resp2 = String::from_utf8_lossy(&buf2);
    assert!(resp2.starts_with("HTTP/1.1 200 OK\r\n"), "resp2={resp2:?}");
    assert!(resp2.contains("count=2;via=2"), "resp2={resp2:?}");

    shutdown.shutdown();
    task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn axum_server_enforces_body_limit_concurrency_cap_and_graceful_drain() {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let entered_clone = Arc::clone(&entered);
    let release_clone = Arc::clone(&release);

    let router = Router::new()
        .route(
            "/slow",
            get(move || {
                let entered = Arc::clone(&entered_clone);
                let release = Arc::clone(&release_clone);
                async move {
                    entered.notify_one();
                    release.notified().await;
                    "drained"
                }
            }),
        )
        .route("/upload", post(|_body: Bytes| async { "ok" }))
        .layer(DefaultBodyLimit::max(16));

    let config = HttpServerConfig::new("127.0.0.1:0".parse().unwrap())
        .with_limits(4096, 16)
        .with_timeouts(
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .with_max_connections(1);
    let server = AxumServer::bind(config, router, || {}).await.expect("bind");
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Oversized body rejected cleanly with 413.
    let oversized = client
        .post(format!("http://{addr}/upload"))
        .body(vec![b'x'; 64])
        .send()
        .await
        .expect("upload response");
    assert_eq!(oversized.status(), 413);

    // Occupy the single concurrency slot, then verify a second concurrent request gets 503.
    let client_slow = client.clone();
    let slow_task = tokio::spawn(async move {
        client_slow
            .get(format!("http://{addr}/slow"))
            .send()
            .await
            .expect("slow response")
    });
    entered.notified().await;

    let saturated = client
        .get(format!("http://{addr}/upload"))
        .send()
        .await
        .expect("saturated response");
    assert_eq!(saturated.status(), 503);

    // Initiate graceful drain while slow request is in flight, then release it.
    shutdown.shutdown();
    release.notify_one();
    let slow_resp = slow_task.await.unwrap();
    assert_eq!(slow_resp.status(), 200);
    assert_eq!(slow_resp.text().await.unwrap(), "drained");

    task.await.unwrap().expect("graceful drain exits ok");
}

#[tokio::test]
async fn axum_server_exits_immediately_when_shutdown_is_called_before_run() {
    let config = HttpServerConfig::new("127.0.0.1:0".parse().unwrap());
    let server = AxumServer::bind(config, Router::new(), || {})
        .await
        .expect("bind");
    let shutdown = server.shutdown_handle();
    shutdown.shutdown();

    let outcome = tokio::time::timeout(Duration::from_secs(1), server.run())
        .await
        .expect("pre-triggered shutdown must not hang");
    outcome.expect("clean shutdown");
}

#[tokio::test]
async fn axum_server_operational_probes_bypass_saturated_max_connections() {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let entered_clone = Arc::clone(&entered);
    let release_clone = Arc::clone(&release);

    let router = Router::new()
        .route("/healthz", get(|| async { "{\"status\":\"ok\"}" }))
        .route("/readyz", get(|| async { "{\"status\":\"ready\"}" }))
        .route("/metrics", get(|| async { "aginix_active_requests 1\n" }))
        .route(
            "/slow",
            get(move || {
                let entered = Arc::clone(&entered_clone);
                let release = Arc::clone(&release_clone);
                async move {
                    entered.notify_one();
                    release.notified().await;
                    "done"
                }
            }),
        )
        .route("/busy", get(|| async { "ok" }));

    let config = HttpServerConfig::new("127.0.0.1:0".parse().unwrap()).with_max_connections(1);
    let server = AxumServer::bind(config, router, || {}).await.expect("bind");
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let client_slow = client.clone();
    let slow_task = tokio::spawn(async move {
        client_slow
            .get(format!("http://{addr}/slow"))
            .send()
            .await
            .expect("slow response")
    });
    entered.notified().await;

    // Another business route is rejected with 503 while the sole slot is occupied.
    let blocked = client
        .get(format!("http://{addr}/busy"))
        .send()
        .await
        .expect("busy response");
    assert_eq!(blocked.status(), 503);

    // Operational probes and metrics must bypass the saturated business semaphore.
    for path in ["/healthz", "/readyz", "/metrics"] {
        let probe = client
            .get(format!("http://{addr}{path}"))
            .send()
            .await
            .expect("probe response");
        assert_eq!(probe.status(), 200, "{path} must bypass max_connections");
    }

    release.notify_one();
    let slow_resp = slow_task.await.unwrap();
    assert_eq!(slow_resp.status(), 200);

    shutdown.shutdown();
    task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn axum_server_pre_drain_delay_marks_unready_immediately_and_serves_during_window() {
    let draining = Arc::new(AtomicBool::new(false));
    let draining_probe = Arc::clone(&draining);
    let draining_cb = Arc::clone(&draining);

    let router = Router::new()
        .route(
            "/readyz",
            get(move || {
                let draining = Arc::clone(&draining_probe);
                async move {
                    if draining.load(Ordering::Acquire) {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            "{\"status\":\"not_ready\"}",
                        )
                    } else {
                        (StatusCode::OK, "{\"status\":\"ready\"}")
                    }
                }
            }),
        )
        .route("/work", get(|| async { "served-during-pre-drain" }));

    let pre_drain = Duration::from_millis(200);
    let config = HttpServerConfig::new("127.0.0.1:0".parse().unwrap())
        .with_pre_drain_delay(pre_drain)
        .with_timeouts(
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );
    let server = AxumServer::bind(config, router, move || {
        draining_cb.store(true, Ordering::Release);
    })
    .await
    .expect("bind");
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let ready_before = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .expect("readyz before");
    assert_eq!(ready_before.status(), 200);

    let started = Instant::now();
    shutdown.shutdown();

    // Immediately after shutdown(), /readyz returns 503 while the listener remains open.
    let ready_after = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .expect("readyz after shutdown");
    assert_eq!(ready_after.status(), 503);

    // Requests arriving during the pre_drain_delay window still complete with 200.
    let during_window = client
        .get(format!("http://{addr}/work"))
        .send()
        .await
        .expect("work during pre_drain_delay");
    assert_eq!(during_window.status(), 200);
    assert_eq!(
        during_window.text().await.unwrap(),
        "served-during-pre-drain"
    );

    task.await.unwrap().expect("clean shutdown after pre-drain");
    assert!(
        started.elapsed() >= Duration::from_millis(160),
        "server exited earlier than pre_drain_delay: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn axum_server_with_pre_drain_hook_defers_on_drain_until_pre_drain_delay_elapses() {
    use std::sync::atomic::AtomicUsize;

    // 1. Positive pre_drain_delay: on_pre_drain fires immediately, on_drain is deferred until delay ends.
    let pre_drain_calls = Arc::new(AtomicUsize::new(0));
    let drain_calls = Arc::new(AtomicUsize::new(0));
    let pre_drain_cb = Arc::clone(&pre_drain_calls);
    let drain_cb = Arc::clone(&drain_calls);

    let config = HttpServerConfig::new("127.0.0.1:0".parse().unwrap())
        .with_pre_drain_delay(Duration::from_millis(150))
        .with_timeouts(
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );
    let server = AxumServer::bind(config, Router::new(), move || {
        drain_cb.fetch_add(1, Ordering::AcqRel);
    })
    .await
    .expect("bind")
    .with_pre_drain_hook(move || {
        pre_drain_cb.fetch_add(1, Ordering::AcqRel);
    });
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());

    shutdown.shutdown();
    assert_eq!(pre_drain_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        drain_calls.load(Ordering::Acquire),
        0,
        "on_drain must be deferred while pre_drain_delay is active"
    );

    task.await.unwrap().expect("clean shutdown");
    assert_eq!(pre_drain_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        drain_calls.load(Ordering::Acquire),
        1,
        "on_drain must fire exactly once after pre_drain_delay elapses"
    );

    // 2. Zero pre_drain_delay: both on_pre_drain and on_drain fire immediately on shutdown().
    let zero_pre_calls = Arc::new(AtomicUsize::new(0));
    let zero_drain_calls = Arc::new(AtomicUsize::new(0));
    let zero_pre_cb = Arc::clone(&zero_pre_calls);
    let zero_drain_cb = Arc::clone(&zero_drain_calls);

    let zero_config = HttpServerConfig::new("127.0.0.1:0".parse().unwrap()).with_timeouts(
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(2),
    );
    let zero_server = AxumServer::bind(zero_config, Router::new(), move || {
        zero_drain_cb.fetch_add(1, Ordering::AcqRel);
    })
    .await
    .expect("bind zero")
    .with_pre_drain_hook(move || {
        zero_pre_cb.fetch_add(1, Ordering::AcqRel);
    });
    let zero_shutdown = zero_server.shutdown_handle();
    let zero_task = tokio::spawn(zero_server.run());

    zero_shutdown.shutdown();
    assert_eq!(zero_pre_calls.load(Ordering::Acquire), 1);
    assert_eq!(zero_drain_calls.load(Ordering::Acquire), 1);

    zero_task.await.unwrap().expect("clean zero shutdown");
    assert_eq!(zero_pre_calls.load(Ordering::Acquire), 1);
    assert_eq!(zero_drain_calls.load(Ordering::Acquire), 1);
}

#[derive(Debug)]
struct StubIdentity;

impl IdentityProvider for StubIdentity {
    fn authenticate<'a>(
        &'a self,
        request: &'a AuthenticationRequest<'a>,
    ) -> BoxFuture<'a, aginix::Result<AuthenticatedIdentity>> {
        let ok = request.credential == "valid-stream-token";
        Box::pin(async move {
            if !ok {
                return Err(aginix::AginixError::Unauthorized);
            }
            AuthenticatedIdentity::new(
                "user-1",
                "tenant-stream",
                vec!["search:read".into()],
                vec!["kb".into()],
                "stub-auth",
                "v1",
            )
        })
    }
}

#[derive(Debug)]
struct StubOAuth;

impl OAuthRouteHandler for StubOAuth {
    fn handle_oauth<'a>(&'a self, _request: HttpRequest) -> BoxFuture<'a, HttpResponse> {
        Box::pin(async { HttpResponse::json(404, "{\"error\":\"not_found\"}".into()) })
    }
}

#[derive(Debug)]
struct TwoDocSearchBackend;

impl RetrievalBackend for TwoDocSearchBackend {
    fn search_page<'a>(
        &'a self,
        request: &'a RetrievalBackendRequest,
        _context: &'a ExecutionContext,
    ) -> BoxFuture<'a, aginix::Result<RetrievalPage>> {
        let query = request.query.clone();
        Box::pin(async move {
            Ok(RetrievalPage {
                hits: vec![
                    SearchHit {
                        document: Document::new("doc-1", "Refund Guide", "Refund settlement steps"),
                        score: 0.95,
                        matched_query: query.clone(),
                        provenance: HitProvenance {
                            backend: "pg".into(),
                            index_version: Some("v1".into()),
                            matched_queries: vec![query.clone()],
                        },
                    },
                    SearchHit {
                        document: Document::new("doc-2", "Ledger Audit", "Ledger reconciliation"),
                        score: 0.85,
                        matched_query: query.clone(),
                        provenance: HitProvenance {
                            backend: "pg".into(),
                            index_version: Some("v1".into()),
                            matched_queries: vec![query],
                        },
                    },
                ],
                next_page_token: None,
                backend: "pg".into(),
                index_version: Some("v1".into()),
                response_bytes: 256,
            })
        })
    }
}

#[derive(Clone, Copy)]
enum MockStreamScenario {
    HappySplitCitations,
    UngroundedZeroCitations,
    OutOfBoundsCitation,
    HangAfterFirstDelta,
    MidStreamServerError,
    SlowUpstreamTimeout,
}

struct MockStreamingOpenAiSender {
    scenario: MockStreamScenario,
    calls: Arc<AtomicUsize>,
    first_delta_sent: Arc<Notify>,
    upstream_cancelled: Arc<AtomicBool>,
    cancelled_notify: Arc<Notify>,
}

impl OpenAiHttpSender for MockStreamingOpenAiSender {
    fn send<'a>(
        &'a self,
        _request: &'a OpenAiHttpRequest,
    ) -> BoxFuture<'a, aginix::Result<OpenAiHttpResponse>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Box::pin(async {
            Ok(OpenAiHttpResponse::new(
                200,
                r#"{"choices":[{"index":0,"message":{"role":"assistant","content":"{\"answer\":\"Sync answer\",\"citations\":[{\"document_id\":\"doc-1\",\"backend\":\"pg\",\"index_version\":\"v1\"}]}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}"#,
            ))
        })
    }

    fn send_stream<'a>(
        &'a self,
        request: &'a OpenAiHttpRequest,
        execution: &'a ExecutionContext,
        tx: tokio::sync::mpsc::Sender<aginix::Result<StreamSynthesisChunk>>,
    ) -> BoxFuture<'a, aginix::Result<()>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let scenario = self.scenario;
        let body = request.body.clone();
        let first_delta_sent = Arc::clone(&self.first_delta_sent);
        let upstream_cancelled = Arc::clone(&self.upstream_cancelled);
        let cancelled_notify = Arc::clone(&self.cancelled_notify);
        Box::pin(async move {
            let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid stream json");
            assert_eq!(parsed["stream"], serde_json::json!(true));
            assert_eq!(
                parsed["stream_options"]["include_usage"],
                serde_json::json!(true)
            );

            match scenario {
                MockStreamScenario::HappySplitCitations => {
                    for part in ["Refund check [1", "] and ledger [", "2] done."] {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        if tx
                            .send(Ok(StreamSynthesisChunk::Delta(part.into())))
                            .await
                            .is_err()
                        {
                            return Err(aginix::AginixError::Cancelled);
                        }
                    }
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Usage(
                            aginix::ResourceCharge::new(1, 20, 10),
                        )))
                        .await;
                    Ok(())
                }
                MockStreamScenario::UngroundedZeroCitations => {
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Delta(
                            "Plain answer without any citations.".into(),
                        )))
                        .await;
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Usage(
                            aginix::ResourceCharge::new(1, 12, 7),
                        )))
                        .await;
                    Ok(())
                }
                MockStreamScenario::OutOfBoundsCitation => {
                    for part in ["Valid [1] and fabricated [9", "9] claim."] {
                        let _ = tx.send(Ok(StreamSynthesisChunk::Delta(part.into()))).await;
                    }
                    Ok(())
                }
                MockStreamScenario::HangAfterFirstDelta => {
                    struct CancelDropGuard {
                        cancelled: Arc<AtomicBool>,
                        notify: Arc<Notify>,
                        completed: bool,
                    }
                    impl Drop for CancelDropGuard {
                        fn drop(&mut self) {
                            if !self.completed {
                                self.cancelled.store(true, Ordering::Release);
                                self.notify.notify_waiters();
                            }
                        }
                    }
                    let mut drop_guard = CancelDropGuard {
                        cancelled: upstream_cancelled,
                        notify: cancelled_notify,
                        completed: false,
                    };
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Delta("first chunk ".into())))
                        .await;
                    first_delta_sent.notify_one();
                    execution.cancellation().cancelled().await;
                    drop_guard.completed = false;
                    Err(aginix::AginixError::Cancelled)
                }
                MockStreamScenario::MidStreamServerError => {
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Delta("partial text [1] ".into())))
                        .await;
                    Err(aginix::AginixError::AdapterFailure(
                        aginix::AdapterError::new(
                            aginix::AdapterErrorKind::Server,
                            "upstream provider returned 502",
                        ),
                    ))
                }
                MockStreamScenario::SlowUpstreamTimeout => {
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Delta("slow partial ".into())))
                        .await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok(())
                }
            }
        })
    }
}

struct SseEvent {
    event: String,
    data: serde_json::Value,
}

fn parse_sse_events(raw: &str) -> Vec<SseEvent> {
    let mut out = Vec::new();
    for block in raw.split("\n\n") {
        let trimmed = block.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut event_name = String::new();
        let mut data_line = String::new();
        for line in trimmed.lines() {
            if let Some(ev) = line.strip_prefix("event:") {
                event_name = ev.trim().to_owned();
            } else if let Some(d) = line.strip_prefix("data:") {
                data_line = d.trim().to_owned();
            }
        }
        if !event_name.is_empty() {
            let data = serde_json::from_str(&data_line)
                .unwrap_or_else(|e| panic!("invalid SSE json {data_line:?}: {e}"));
            out.push(SseEvent {
                event: event_name,
                data,
            });
        }
    }
    out
}

struct StreamingServerHarness {
    addr: std::net::SocketAddr,
    shutdown: aginix::AxumShutdownHandle,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
    llm_calls: Arc<AtomicUsize>,
    _first_delta_sent: Arc<Notify>,
    upstream_cancelled: Arc<AtomicBool>,
    cancelled_notify: Arc<Notify>,
    quota: InMemoryQuota,
}

impl StreamingServerHarness {
    async fn spawn(
        scenario: MockStreamScenario,
        max_concurrent_requests: usize,
        read_timeout: Duration,
    ) -> Self {
        Self::spawn_with_options(
            scenario,
            max_concurrent_requests,
            read_timeout,
            Duration::from_secs(10),
            false,
            None,
        )
        .await
    }

    async fn spawn_with_options(
        scenario: MockStreamScenario,
        max_concurrent_requests: usize,
        read_timeout: Duration,
        max_timeout: Duration,
        redact_source_ids: bool,
        max_connections: Option<usize>,
    ) -> Self {
        let llm_calls = Arc::new(AtomicUsize::new(0));
        let first_delta_sent = Arc::new(Notify::new());
        let upstream_cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_notify = Arc::new(Notify::new());

        let sender = MockStreamingOpenAiSender {
            scenario,
            calls: Arc::clone(&llm_calls),
            first_delta_sent: Arc::clone(&first_delta_sent),
            upstream_cancelled: Arc::clone(&upstream_cancelled),
            cancelled_notify: Arc::clone(&cancelled_notify),
        };
        let transport = OpenAiWireTransport::new(
            sender,
            "https://model.example.test/v1/chat/completions",
            None,
        )
        .expect("wire transport");
        let synthesizer = OpenAiChatSynthesizer::new_production(
            transport,
            "gpt-stream-test",
            AdapterPolicy::default().with_timeout(Duration::from_secs(5)),
        )
        .expect("synthesizer");

        let mut governance = DataGovernancePolicy::production_strict();
        governance.redact_source_ids = redact_source_ids;
        let retriever = ProductionRetriever::new(
            TwoDocSearchBackend,
            "pg",
            RetrievalCapabilities {
                tenant_filter_pushdown: true,
                data_scope_filter_pushdown: true,
                bounded_pagination: true,
                bounded_response: true,
                provenance: true,
                max_page_items: 25,
                max_response_bytes: 128 * 1024,
            },
        )
        .expect("production retriever");
        let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
            .with_data_governance_policy(governance.clone())
            .expect("governance")
            .with_synthesizer(synthesizer)
            .with_synthesis_config(SynthesisConfig {
                enabled: true,
                max_context_chars: 4096,
                require_grounding: true,
                min_citations: 1,
            })
            .require_production_retriever()
            .expect("require production retriever");

        let quota = InMemoryQuota::new(QuotaPolicy {
            max_requests_per_window: 100,
            window: Duration::from_secs(60),
            max_concurrent_requests,
            max_cost_per_request: 10,
        })
        .expect("quota");
        let policy = DeliveryServicePolicy {
            data_governance: governance,
            admission: DeliveryAdmissionPolicy {
                request: DeliveryRequestPolicy {
                    max_query_bytes: 4096,
                    max_limit: 20,
                    max_timeout,
                },
                max_body_bytes: 64 * 1024,
                max_quota_cost: 10,
            },
            ..DeliveryServicePolicy::default()
        };
        let service = DeliveryService::new(runtime, StubIdentity, quota.clone(), policy)
            .expect("delivery service");
        let endpoint = Arc::new(DeliveryEndpoint::new(service, None).expect("endpoint"));
        let mut composite =
            CompositeServerRouter::new(endpoint, Arc::new(StubOAuth), 64 * 1024, None)
                .expect("composite")
                .with_read_timeout(read_timeout)
                .expect("read timeout");
        if let Some(limit) = max_connections {
            composite = composite
                .with_max_connections(limit)
                .expect("max connections");
        }
        let config = HttpServerConfig::new("127.0.0.1:0".parse().unwrap()).with_timeouts(
            read_timeout,
            Duration::from_secs(5),
            Duration::from_secs(2),
        );
        let server = AxumServer::bind(config, composite.into_axum_router(), || {})
            .await
            .expect("bind");
        let addr = server.local_addr();
        let shutdown = server.shutdown_handle();
        let task = tokio::spawn(server.run());
        Self {
            addr,
            shutdown,
            task,
            llm_calls,
            _first_delta_sent: first_delta_sent,
            upstream_cancelled,
            cancelled_notify,
            quota,
        }
    }

    async fn shutdown(self) {
        self.shutdown.shutdown();
        self.task.await.unwrap().expect("clean shutdown");
    }
}

#[tokio::test]
async fn search_stream_happy_path_emits_meta_hits_deltas_done_and_preserves_sync_search() {
    // Short read_timeout (80ms) proves body read_timeout does NOT truncate a ~200ms SSE stream.
    let harness = StreamingServerHarness::spawn(
        MockStreamScenario::HappySplitCitations,
        4,
        Duration::from_millis(80),
    )
    .await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let resp = client
        .post(format!("http://{}/v1/search/stream", harness.addr))
        .header("authorization", "Bearer valid-stream-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund ledger","limit":5,"timeout_ms":5000,"answer_mode":true}"#)
        .send()
        .await
        .expect("stream response");
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream; charset=utf-8")
    );
    assert_eq!(
        resp.headers()
            .get("x-accel-buffering")
            .and_then(|v| v.to_str().ok()),
        Some("no")
    );
    assert!(resp.headers().contains_key("x-request-id"));
    assert!(resp.headers().contains_key("x-trace-id"));
    assert!(resp.headers().contains_key("traceparent"));

    let body = resp.text().await.expect("sse text");
    let events = parse_sse_events(&body);
    assert!(
        events.len() >= 4,
        "expected meta+hits+delta+done, got {}",
        events.len()
    );
    assert_eq!(events[0].event, "meta");
    assert!(events[0].data["request_id"].is_string());
    assert_eq!(events[0].data["trace_id"].as_str().unwrap().len(), 32);
    assert_eq!(events[1].event, "hits");
    let hits = events[1].data["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0]["id"], "doc-1");
    assert_eq!(hits[1]["id"], "doc-2");

    let mut combined_deltas = String::new();
    for ev in &events[2..events.len() - 1] {
        assert_eq!(ev.event, "delta");
        combined_deltas.push_str(ev.data["text"].as_str().unwrap());
    }
    assert_eq!(combined_deltas, "Refund check [1] and ledger [2] done.");

    let done = events.last().unwrap();
    assert_eq!(done.event, "done");
    assert_eq!(done.data["status"], "completed");
    assert_eq!(done.data["grounding"], "grounded");
    assert_eq!(done.data["fallback_used"], false);
    assert_eq!(done.data["budget_degraded"], false);
    let citations = done.data["citations"].as_array().unwrap();
    assert_eq!(citations.len(), 2);
    assert_eq!(citations[0]["document_id"], "doc-1");
    assert_eq!(citations[1]["document_id"], "doc-2");
    assert_eq!(done.data["resource_usage"]["input_tokens"], 20);
    assert_eq!(done.data["resource_usage"]["output_tokens"], 10);

    // Sync POST /v1/search JSON contract remains unchanged.
    let sync_resp = client
        .post(format!("http://{}/v1/search", harness.addr))
        .header("authorization", "Bearer valid-stream-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund ledger","limit":5,"timeout_ms":5000,"answer_mode":true}"#)
        .send()
        .await
        .expect("sync response");
    assert_eq!(sync_resp.status(), 200);
    let sync_body = sync_resp.text().await.expect("sync text");
    let sync_json: serde_json::Value = serde_json::from_str(&sync_body).expect("sync json");
    assert_eq!(sync_json["answer"], "Sync answer");
    assert_eq!(sync_json["grounding"], "grounded");

    harness.shutdown().await;
}

#[tokio::test]
async fn search_data_scopes_subset_and_rejection() {
    struct MultiScopeIdentity;
    impl IdentityProvider for MultiScopeIdentity {
        fn authenticate<'a>(
            &'a self,
            request: &'a AuthenticationRequest<'a>,
        ) -> BoxFuture<'a, aginix::Result<AuthenticatedIdentity>> {
            let ok = request.credential == "valid-scope-token";
            Box::pin(async move {
                if !ok {
                    return Err(aginix::AginixError::Unauthorized);
                }
                AuthenticatedIdentity::new(
                    "user-scope",
                    "tenant-scope",
                    vec!["search:read".into()],
                    vec!["docs".into(), "wiki".into()],
                    "stub-auth",
                    "v1",
                )
            })
        }
    }

    #[derive(Debug)]
    struct ScopeCapturingBackend {
        seen_scopes: Arc<std::sync::Mutex<Vec<Vec<String>>>>,
    }
    impl RetrievalBackend for ScopeCapturingBackend {
        fn search_page<'a>(
            &'a self,
            request: &'a RetrievalBackendRequest,
            _context: &'a ExecutionContext,
        ) -> BoxFuture<'a, aginix::Result<RetrievalPage>> {
            let query = request.query.clone();
            let scopes = request.data_scopes.clone();
            self.seen_scopes.lock().unwrap().push(scopes);
            Box::pin(async move {
                Ok(RetrievalPage {
                    hits: vec![SearchHit {
                        document: Document::new("doc-scope-1", "Scope Doc", "Scoped content"),
                        score: 0.9,
                        matched_query: query.clone(),
                        provenance: HitProvenance {
                            backend: "pg".into(),
                            index_version: Some("v1".into()),
                            matched_queries: vec![query],
                        },
                    }],
                    next_page_token: None,
                    backend: "pg".into(),
                    index_version: Some("v1".into()),
                    response_bytes: 128,
                })
            })
        }
    }

    let seen_scopes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let backend = ScopeCapturingBackend {
        seen_scopes: Arc::clone(&seen_scopes),
    };
    let retriever = ProductionRetriever::new(
        backend,
        "pg",
        RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 25,
            max_response_bytes: 128 * 1024,
        },
    )
    .expect("production retriever");
    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .require_production_retriever()
        .expect("require production retriever");
    let quota = InMemoryQuota::new(QuotaPolicy::default()).expect("quota");
    let service = DeliveryService::new(
        runtime,
        MultiScopeIdentity,
        quota,
        DeliveryServicePolicy::default(),
    )
    .expect("delivery");
    let endpoint = Arc::new(DeliveryEndpoint::new(service, None).expect("endpoint"));
    let router = CompositeServerRouter::new(endpoint, Arc::new(StubOAuth), 64 * 1024, None)
        .expect("composite")
        .into_axum_router();
    let server = AxumServer::bind(
        HttpServerConfig::new("127.0.0.1:0".parse().unwrap()),
        router,
        || {},
    )
    .await
    .expect("bind");
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Valid subset ["docs"] narrows backend retrieval to ["docs"] only.
    let ok_resp = client
        .post(format!("http://{addr}/v1/search"))
        .header("authorization", "Bearer valid-scope-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund","limit":5,"answer_mode":false,"data_scopes":["docs"]}"#)
        .send()
        .await
        .expect("ok response");
    assert_eq!(ok_resp.status(), 200);
    let captured = seen_scopes.lock().unwrap().clone();
    assert!(!captured.is_empty(), "backend must have been called");
    assert!(
        captured.iter().all(|s| s == &vec!["docs".to_owned()]),
        "expected narrowed data_scopes [\"docs\"], got {captured:?}"
    );

    // 2. Unauthorized scope returns 403.
    let forbidden = client
        .post(format!("http://{addr}/v1/search"))
        .header("authorization", "Bearer valid-scope-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund","limit":5,"answer_mode":false,"data_scopes":["secret-scope"]}"#)
        .send()
        .await
        .expect("forbidden response");
    assert_eq!(forbidden.status(), 403);

    // 3. Empty array returns 400.
    let empty = client
        .post(format!("http://{addr}/v1/search"))
        .header("authorization", "Bearer valid-scope-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund","limit":5,"answer_mode":false,"data_scopes":[]}"#)
        .send()
        .await
        .expect("empty response");
    assert_eq!(empty.status(), 400);

    // 4. Non-string array element returns 400.
    let non_str = client
        .post(format!("http://{addr}/v1/search"))
        .header("authorization", "Bearer valid-scope-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund","limit":5,"answer_mode":false,"data_scopes":[123]}"#)
        .send()
        .await
        .expect("non-string response");
    assert_eq!(non_str.status(), 400);

    shutdown.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn search_stream_emits_hits_then_deltas_and_rejects_ungrounded_answers() {
    let harness = StreamingServerHarness::spawn(
        MockStreamScenario::UngroundedZeroCitations,
        4,
        Duration::from_secs(2),
    )
    .await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let resp = client
        .post(format!("http://{}/v1/search/stream", harness.addr))
        .header("authorization", "Bearer valid-stream-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund","limit":5,"timeout_ms":5000,"answer_mode":true}"#)
        .send()
        .await
        .expect("stream response");
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("x-accel-buffering").unwrap(), "no");

    let events = parse_sse_events(&resp.text().await.unwrap());
    assert_eq!(events[0].event, "meta");
    assert_eq!(events[1].event, "hits");
    assert!(events.iter().any(|e| e.event == "delta"));
    let last = events.last().unwrap();
    assert_eq!(last.event, "grounding_rejected");
    assert_eq!(last.data["reason"], "insufficient_citations");
    assert_eq!(last.data["grounding"], "no_evidence");

    harness.shutdown().await;
}

#[tokio::test]
async fn search_stream_intercepts_and_rejects_out_of_bounds_fabricated_citation() {
    let harness = StreamingServerHarness::spawn(
        MockStreamScenario::OutOfBoundsCitation,
        4,
        Duration::from_secs(2),
    )
    .await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let resp = client
        .post(format!("http://{}/v1/search/stream", harness.addr))
        .header("authorization", "Bearer valid-stream-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund","limit":5,"timeout_ms":5000,"answer_mode":true}"#)
        .send()
        .await
        .expect("stream response");
    assert_eq!(resp.status(), 200);
    let events = parse_sse_events(&resp.text().await.unwrap());
    assert_eq!(events[0].event, "meta");
    assert_eq!(events[1].event, "hits");
    let deltas: String = events
        .iter()
        .filter(|e| e.event == "delta")
        .map(|e| e.data["text"].as_str().unwrap())
        .collect();
    assert!(
        deltas.contains("[1]"),
        "valid citation preserved: {deltas:?}"
    );
    assert!(
        !deltas.contains("[99]"),
        "fabricated [99] must be intercepted by InlineCitationGuard: {deltas:?}"
    );
    let last = events.last().unwrap();
    assert_eq!(last.event, "grounding_rejected");
    assert_eq!(last.data["reason"], "out_of_bounds_citation");
    assert_eq!(last.data["grounding"], "no_evidence");

    harness.shutdown().await;
}

#[tokio::test]
async fn search_stream_client_disconnect_cancels_upstream_and_releases_quota_lease() {
    // max_concurrent_requests = 1 so a leaked QuotaLease would immediately block the next request.
    let harness = StreamingServerHarness::spawn(
        MockStreamScenario::HangAfterFirstDelta,
        1,
        Duration::from_secs(2),
    )
    .await;

    let mut stream = TcpStream::connect(harness.addr).await.expect("connect");
    let payload = r#"{"query":"refund","limit":5,"timeout_ms":5000,"answer_mode":true}"#;
    let req = format!(
        "POST /v1/search/stream HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer valid-stream-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    stream.write_all(req.as_bytes()).await.expect("write req");

    let mut received = String::new();
    let mut buf = [0u8; 2048];
    let read_first_delta = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let n = stream.read(&mut buf).await.expect("read");
            assert!(n > 0, "unexpected EOF before first delta: {received:?}");
            received.push_str(&String::from_utf8_lossy(&buf[..n]));
            if received.contains("event: delta") {
                break;
            }
        }
    })
    .await;
    read_first_delta.expect("must receive first delta promptly");
    assert!(received.contains("event: meta"));
    assert!(received.contains("event: hits"));

    // Immediately disconnect the client socket mid-stream.
    drop(stream);

    // Upstream mock must observe cancellation promptly.
    tokio::time::timeout(Duration::from_secs(2), async {
        if !harness.upstream_cancelled.load(Ordering::Acquire) {
            harness.cancelled_notify.notified().await;
        }
    })
    .await
    .expect("upstream LLM must observe cancellation on client disconnect");
    assert!(harness.upstream_cancelled.load(Ordering::Acquire));

    // QuotaLease active count must return to 0 and admit a subsequent request immediately.
    let mut active = usize::MAX;
    for _ in 0..40 {
        if let Some(snap) = harness
            .quota
            .snapshot_with_policy("tenant-stream", None)
            .await
            .unwrap()
        {
            active = snap.active_leases;
            if active == 0 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(active, 0, "QuotaLease active count must drop back to 0");

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let follow_up = client
        .post(format!("http://{}/v1/search/stream", harness.addr))
        .header("authorization", "Bearer valid-stream-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund","limit":5,"timeout_ms":5000,"answer_mode":false}"#)
        .send()
        .await
        .expect("follow-up response");
    assert_eq!(
        follow_up.status(),
        200,
        "subsequent request must succeed after lease release"
    );

    harness.shutdown().await;
}

#[tokio::test]
async fn search_stream_answer_mode_false_skips_llm_and_unauthenticated_returns_403() {
    let harness = StreamingServerHarness::spawn(
        MockStreamScenario::HappySplitCitations,
        4,
        Duration::from_secs(2),
    )
    .await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Unauthenticated request fails BEFORE SSE headers with 403 JSON.
    let unauth = client
        .post(format!("http://{}/v1/search/stream", harness.addr))
        .header("content-type", "application/json")
        .body(r#"{"query":"refund","limit":5,"timeout_ms":5000,"answer_mode":false}"#)
        .send()
        .await
        .expect("unauth response");
    assert_eq!(unauth.status(), 403);

    // answer_mode = false emits meta -> hits -> done cleanly without invoking LLM.
    let resp = client
        .post(format!("http://{}/v1/search/stream", harness.addr))
        .header("authorization", "Bearer valid-stream-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund","limit":5,"timeout_ms":5000,"answer_mode":false}"#)
        .send()
        .await
        .expect("stream response");
    assert_eq!(resp.status(), 200);
    let events = parse_sse_events(&resp.text().await.unwrap());
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].event, "meta");
    assert_eq!(events[1].event, "hits");
    assert_eq!(events[2].event, "done");
    assert_eq!(events[2].data["grounding"], "not_requested");
    assert_eq!(events[2].data["citations"].as_array().unwrap().len(), 0);
    assert_eq!(
        harness.llm_calls.load(Ordering::Acquire),
        0,
        "LLM must not be called when answer_mode=false"
    );

    harness.shutdown().await;
}

#[tokio::test]
async fn search_stream_redacts_source_ids_once_without_double_hashing_citations() {
    let harness = StreamingServerHarness::spawn_with_options(
        MockStreamScenario::HappySplitCitations,
        4,
        Duration::from_secs(2),
        Duration::from_secs(10),
        true,
        None,
    )
    .await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let resp = client
        .post(format!("http://{}/v1/search/stream", harness.addr))
        .header("authorization", "Bearer valid-stream-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund ledger","limit":5,"timeout_ms":5000,"answer_mode":true}"#)
        .send()
        .await
        .expect("stream response");
    assert_eq!(resp.status(), 200);
    let events = parse_sse_events(&resp.text().await.unwrap());
    let hits = events[1].data["hits"].as_array().unwrap();
    let done = events.last().unwrap();
    assert_eq!(done.event, "done");
    let citations = done.data["citations"].as_array().unwrap();
    assert_eq!(citations.len(), 2);
    assert_ne!(hits[0]["id"], "doc-1", "source id must be redacted");
    assert_eq!(
        citations[0]["document_id"], hits[0]["id"],
        "citation document_id must match projected hit id without double-hashing"
    );
    assert_eq!(citations[1]["document_id"], hits[1]["id"]);

    harness.shutdown().await;
}

#[tokio::test]
async fn search_stream_midstream_upstream_5xx_and_timeout_emit_error_event() {
    // 1. Mid-stream upstream 5xx returns `event: error` after hits/delta.
    let err_harness = StreamingServerHarness::spawn(
        MockStreamScenario::MidStreamServerError,
        2,
        Duration::from_secs(2),
    )
    .await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
        .post(format!("http://{}/v1/search/stream", err_harness.addr))
        .header("authorization", "Bearer valid-stream-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund","limit":5,"timeout_ms":5000,"answer_mode":true}"#)
        .send()
        .await
        .expect("stream response");
    assert_eq!(resp.status(), 200);
    let events = parse_sse_events(&resp.text().await.unwrap());
    assert_eq!(events[0].event, "meta");
    assert_eq!(events[1].event, "hits");
    assert!(events.iter().any(|e| e.event == "delta"));
    let last = events.last().unwrap();
    assert_eq!(last.event, "error");
    assert_eq!(last.data["error"]["code"], "dependency_failure");
    assert_eq!(last.data["error"]["retryable"], true);
    err_harness.shutdown().await;

    // 2. Slow upstream exceeding request timeout enforces deadline, emits `event: error`,
    //    and releases QuotaLease promptly.
    let timeout_harness = StreamingServerHarness::spawn_with_options(
        MockStreamScenario::SlowUpstreamTimeout,
        1,
        Duration::from_secs(2),
        Duration::from_millis(300),
        false,
        None,
    )
    .await;
    let start = Instant::now();
    let resp = client
        .post(format!("http://{}/v1/search/stream", timeout_harness.addr))
        .header("authorization", "Bearer valid-stream-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund","limit":5,"answer_mode":true}"#)
        .send()
        .await
        .expect("timeout stream response");
    assert_eq!(resp.status(), 200);
    let events = parse_sse_events(&resp.text().await.unwrap());
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "stream must terminate at request deadline rather than waiting for 5s upstream"
    );
    assert_eq!(events[0].event, "meta");
    assert_eq!(events[1].event, "hits");
    let last = events.last().unwrap();
    assert_eq!(last.event, "error");
    assert_eq!(last.data["error"]["code"], "timeout");
    assert_eq!(last.data["error"]["retryable"], true);

    let mut active = usize::MAX;
    for _ in 0..40 {
        if let Some(snap) = timeout_harness
            .quota
            .snapshot_with_policy("tenant-stream", None)
            .await
            .unwrap()
        {
            active = snap.active_leases;
            if active == 0 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        active, 0,
        "QuotaLease must be released after deadline timeout"
    );
    timeout_harness.shutdown().await;
}

#[tokio::test]
async fn search_stream_holds_connection_semaphore_permit_until_stream_ends() {
    let harness = StreamingServerHarness::spawn_with_options(
        MockStreamScenario::HangAfterFirstDelta,
        4,
        Duration::from_secs(2),
        Duration::from_secs(10),
        false,
        Some(1),
    )
    .await;

    let mut stream = TcpStream::connect(harness.addr).await.expect("connect");
    let payload = r#"{"query":"refund","limit":5,"timeout_ms":5000,"answer_mode":true}"#;
    let req = format!(
        "POST /v1/search/stream HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer valid-stream-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    stream.write_all(req.as_bytes()).await.expect("write req");

    let mut received = String::new();
    let mut buf = [0u8; 2048];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let n = stream.read(&mut buf).await.expect("read");
            assert!(n > 0, "unexpected EOF before first delta");
            received.push_str(&String::from_utf8_lossy(&buf[..n]));
            if received.contains("event: delta") {
                break;
            }
        }
    })
    .await
    .expect("must receive first delta");

    // While SSE stream #1 is open, the single max_connections permit MUST still be held.
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let rejected = client
        .post(format!("http://{}/v1/search", harness.addr))
        .header("authorization", "Bearer valid-stream-token")
        .header("content-type", "application/json")
        .body(r#"{"query":"refund","limit":5,"timeout_ms":5000,"answer_mode":false}"#)
        .send()
        .await
        .expect("second request response");
    assert_eq!(
        rejected.status(),
        503,
        "business semaphore permit must stay held for the entire open SSE stream"
    );

    // Closing the SSE stream releases the permit immediately.
    drop(stream);
    tokio::time::timeout(Duration::from_secs(2), async {
        if !harness.upstream_cancelled.load(Ordering::Acquire) {
            harness.cancelled_notify.notified().await;
        }
    })
    .await
    .expect("disconnect must cancel stream");

    let mut admitted = false;
    for _ in 0..40 {
        let retry = client
            .post(format!("http://{}/v1/search", harness.addr))
            .header("authorization", "Bearer valid-stream-token")
            .header("content-type", "application/json")
            .body(r#"{"query":"refund","limit":5,"timeout_ms":5000,"answer_mode":false}"#)
            .send()
            .await
            .expect("retry response");
        if retry.status() == 200 {
            admitted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        admitted,
        "connection semaphore permit must be released promptly after SSE disconnect"
    );

    harness.shutdown().await;
}
