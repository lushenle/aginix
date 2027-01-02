//! Asynchronous JSON-RPC 2.0 adapter (`aginix.v1.Search`) over [`DeliveryEndpoint`].

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

use axum::http::HeaderMap;

use crate::{
    endpoint::{EndpointBody, EndpointMethod, EndpointRequest, EndpointResponseBody},
    http_server::{build_security_context, parse_search_request, HttpResponse, TrustedProxyPolicy},
    wire::{parse_json, JsonValue},
    CancellationToken, DeliveryEndpoint, PublicErrorCode, TransportProtocol,
};

/// JSON-RPC method exposed by the built-in RPC adapter.
pub const SEARCH_METHOD: &str = "aginix.v1.Search";

/// Asynchronous JSON-RPC-over-HTTP adapter for [`DeliveryEndpoint`].
pub struct JsonRpcDeliveryHandler<I, Q> {
    endpoint: Arc<DeliveryEndpoint<I, Q>>,
    max_body_bytes: usize,
    trusted_proxy: Option<TrustedProxyPolicy>,
}

impl<I, Q> std::fmt::Debug for JsonRpcDeliveryHandler<I, Q> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("JsonRpcDeliveryHandler")
            .field("endpoint", &"<redacted>")
            .field("max_body_bytes", &self.max_body_bytes)
            .finish()
    }
}

impl<I, Q> JsonRpcDeliveryHandler<I, Q> {
    /// Creates the RPC adapter with a bounded request body.
    pub fn new(endpoint: DeliveryEndpoint<I, Q>, max_body_bytes: usize) -> crate::Result<Self> {
        Self::from_shared(Arc::new(endpoint), max_body_bytes)
    }

    /// Creates the RPC adapter sharing an endpoint with other wire adapters.
    pub fn from_shared(
        endpoint: Arc<DeliveryEndpoint<I, Q>>,
        max_body_bytes: usize,
    ) -> crate::Result<Self> {
        if max_body_bytes == 0 {
            return Err(crate::AginixError::InvalidRequest(
                "RPC body limit must be positive".into(),
            ));
        }
        Ok(Self {
            endpoint,
            max_body_bytes,
            trusted_proxy: None,
        })
    }

    /// Enables optional reverse-proxy transport trust for this RPC handler.
    pub fn with_trusted_proxy(mut self, policy: TrustedProxyPolicy) -> crate::Result<Self> {
        policy
            .validate()
            .map_err(|error| crate::AginixError::InvalidRequest(error.to_string()))?;
        self.trusted_proxy = Some(policy);
        Ok(self)
    }

    /// Returns the wrapped endpoint for lifecycle wiring.
    pub fn endpoint(&self) -> &DeliveryEndpoint<I, Q> {
        &self.endpoint
    }
}

impl<I, Q> JsonRpcDeliveryHandler<I, Q>
where
    I: crate::IdentityProvider + 'static,
    Q: crate::QuotaLimiter + 'static,
{
    /// Handles one `POST /rpc` JSON-RPC 2.0 request asynchronously.
    pub async fn handle_rpc(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        peer_addr: Option<SocketAddr>,
        cancellation: CancellationToken,
    ) -> HttpResponse {
        if body.len() > self.max_body_bytes {
            return HttpResponse::json(413, rpc_error(None, -32600, "request is invalid"));
        }
        let security = match build_security_context(headers, peer_addr, self.trusted_proxy.as_ref())
        {
            Ok(context) => context,
            Err(_) => {
                return HttpResponse::json(
                    403,
                    rpc_error(None, -32001, "request is not authorized"),
                )
            }
        };
        if self.endpoint.check_transport_security(&security).is_err() {
            return HttpResponse::json(403, rpc_error(None, -32001, "request is not authorized"));
        }
        let value = match parse_json(body, 8) {
            Ok(value) => value,
            Err(_) => return HttpResponse::json(400, rpc_error(None, -32700, "parse error")),
        };
        let object = match value {
            JsonValue::Object(object) => object,
            _ => return HttpResponse::json(400, rpc_error(None, -32600, "request is invalid")),
        };
        let id = match object.get("id") {
            None => None,
            Some(value) if valid_rpc_id(value) => Some(value.clone()),
            Some(_) => {
                return HttpResponse::json(200, rpc_error(None, -32600, "request is invalid"))
            }
        };
        if !matches!(object.get("jsonrpc"), Some(JsonValue::String(version)) if version == "2.0") {
            return rpc_response(&id, rpc_error(id.as_ref(), -32600, "request is invalid"));
        }
        if !matches!(object.get("method"), Some(JsonValue::String(method)) if method == SEARCH_METHOD)
        {
            return rpc_response(&id, rpc_error(id.as_ref(), -32601, "method not found"));
        }
        let params = match object.get("params") {
            Some(JsonValue::Object(params)) => params,
            _ => return rpc_response(&id, rpc_error(id.as_ref(), -32602, "params are invalid")),
        };
        let params_body = json_object(params);
        let service = self.endpoint.service();
        let search = match parse_search_request(
            headers,
            &params_body,
            service.max_timeout(),
            service.max_limit(),
            cancellation,
        ) {
            Ok(search) => search,
            Err(error) => {
                return rpc_response(
                    &id,
                    rpc_error(
                        id.as_ref(),
                        error_code(error.public_error().code),
                        "request is invalid",
                    ),
                )
            }
        };
        let response = self
            .endpoint
            .handle(EndpointRequest {
                protocol: TransportProtocol::Rpc,
                method: EndpointMethod::Post,
                path: "/v1/search".into(),
                security,
                body: EndpointBody::Search(Box::new(search)),
            })
            .await;
        match response.body {
            EndpointResponseBody::Search(search) => rpc_response(
                &id,
                rpc_result(
                    id.as_ref(),
                    crate::http_server::search_response_json(&search),
                ),
            ),
            EndpointResponseBody::Error(error) => rpc_response(
                &id,
                rpc_error(id.as_ref(), error_code(error.code), "request rejected"),
            ),
            _ => rpc_response(&id, rpc_error(id.as_ref(), -32603, "internal failure")),
        }
    }
}

fn error_code(code: PublicErrorCode) -> i32 {
    match code {
        PublicErrorCode::InvalidRequest | PublicErrorCode::InvalidToolCall => -32602,
        PublicErrorCode::Unauthorized => -32001,
        PublicErrorCode::BudgetExceeded => -32029,
        PublicErrorCode::Timeout => -32004,
        PublicErrorCode::DependencyFailure => -32003,
        PublicErrorCode::Cancelled => -32009,
        PublicErrorCode::InternalFailure => -32603,
    }
}

fn rpc_result(id: Option<&JsonValue>, result: String) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}",
        id.map_or_else(|| "null".into(), JsonValue::to_json),
        result
    )
}

fn valid_rpc_id(value: &JsonValue) -> bool {
    matches!(value, JsonValue::String(_) | JsonValue::Null) || value.is_number()
}

fn rpc_response(id: &Option<JsonValue>, body: String) -> HttpResponse {
    match id {
        Some(_) => HttpResponse::json(200, body),
        None => HttpResponse {
            status: 204,
            headers: Vec::new(),
            body: Vec::new(),
        },
    }
}

fn rpc_error(id: Option<&JsonValue>, code: i32, message: &str) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(&JsonValue::Null),
        "error": {
            "code": code,
            "message": message,
        }
    })
    .to_string()
}

fn json_object(object: &BTreeMap<String, JsonValue>) -> Vec<u8> {
    serde_json::to_vec(object).unwrap_or_else(|_| b"{}".to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    use crate::{
        AsyncAgentRuntime, AsyncRetriever, AuthenticatedIdentity, AuthenticationRequest, BoxFuture,
        DataGovernancePolicy, DeliveryService, DeliveryServicePolicy, Document, HitProvenance,
        IdentityProvider, InMemoryQuota, RetrievalCapabilities, RetrievalPage, SearchHit,
    };

    struct TestIdentity;

    impl IdentityProvider for TestIdentity {
        fn authenticate<'a>(
            &'a self,
            _request: &'a AuthenticationRequest<'a>,
        ) -> BoxFuture<'a, crate::Result<AuthenticatedIdentity>> {
            Box::pin(async {
                AuthenticatedIdentity::new(
                    "subject-1",
                    "tenant-a",
                    vec!["search:read".into()],
                    vec!["documents".into()],
                    "test-issuer",
                    "policy-v1",
                )
            })
        }
    }

    #[derive(Debug)]
    struct TestRetriever;

    impl AsyncRetriever for TestRetriever {
        fn capabilities(&self) -> RetrievalCapabilities {
            RetrievalCapabilities {
                tenant_filter_pushdown: true,
                data_scope_filter_pushdown: true,
                bounded_pagination: true,
                bounded_response: true,
                provenance: true,
                max_page_items: 16,
                max_response_bytes: 64 * 1024,
            }
        }

        fn search<'a>(
            &'a self,
            _request: &'a crate::SearchRequest,
            _token: &'a CancellationToken,
        ) -> BoxFuture<'a, crate::Result<Vec<SearchHit>>> {
            Box::pin(async { Err(crate::AginixError::Unauthorized) })
        }

        fn search_page<'a>(
            &'a self,
            request: &'a crate::SearchRequest,
            _scope: &'a crate::AccessScope,
            _context: &'a crate::ExecutionContext,
            _page_size: usize,
        ) -> BoxFuture<'a, crate::Result<RetrievalPage>> {
            Box::pin(async move {
                Ok(RetrievalPage {
                    hits: vec![SearchHit {
                        document: Document::new("doc-1", "Rust", "async rpc"),
                        score: 1.0,
                        matched_query: request.query.clone(),
                        provenance: HitProvenance {
                            backend: "test".into(),
                            index_version: Some("v1".into()),
                            matched_queries: vec![request.query.clone()],
                        },
                    }],
                    next_page_token: None,
                    backend: "test".into(),
                    index_version: Some("v1".into()),
                    response_bytes: 32,
                })
            })
        }
    }

    #[tokio::test]
    async fn json_rpc_handles_direct_search_with_auto_ids_and_short_timeout() {
        let runtime = AsyncAgentRuntime::new(
            crate::DefaultQueryPlanner,
            TestRetriever,
            crate::DefaultReranker,
        )
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .unwrap()
        .require_production_retriever()
        .unwrap();
        let mut policy = DeliveryServicePolicy::default();
        policy.admission.request.max_timeout = std::time::Duration::from_secs(5);
        let service =
            DeliveryService::new(runtime, TestIdentity, InMemoryQuota::default(), policy).unwrap();
        let endpoint = DeliveryEndpoint::new(service, None).unwrap();
        let handler = JsonRpcDeliveryHandler::new(endpoint, 16 * 1024).unwrap();

        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer sess-ok"));
        let body =
            br#"{"jsonrpc":"2.0","id":7,"method":"aginix.v1.Search","params":{"query":"rust"}}"#;

        let resp = handler
            .handle_rpc(&headers, body, None, CancellationToken::new())
            .await;
        assert_eq!(resp.status, 200);
        let text = String::from_utf8(resp.body).unwrap();
        assert!(text.contains("\"id\":7"));
        assert!(text.contains("\"request_id\":\"req-"));
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        let tid = parsed["result"]["trace_id"].as_str().unwrap_or("");
        assert!(crate::observability::is_valid_w3c_hex_id(tid, 32));
    }
}
