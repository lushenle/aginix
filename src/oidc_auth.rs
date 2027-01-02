//! Standard OpenID Connect (OIDC) SSO authentication with Discovery, PKCE (S256),
//! `nonce` validation, cached JWKS with rate-limited unknown-`kid` refresh, and
//! strict asymmetric JWT verification (`RS256`, `ES256`, `EdDSA`) using `ring`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use reqwest::Url;
use ring::signature;

use crate::{
    control_plane::DynamicPolicyStore,
    http_clients::load_ca_certificates,
    secrets::SecretRef,
    wire::{parse_json, JsonValue},
    AdapterError, AdapterErrorKind, AginixError, AuthenticatedIdentity, BoxFuture,
    GitHubAccessToken, GitHubSecretProvider, GitHubSessionCredential, GitHubSessionStore,
    OAuthStateProtector, Result,
};

const MAX_OIDC_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_ID_TOKEN_BYTES: usize = 32 * 1024;
const MAX_JWKS_KEYS: usize = 128;
const MAX_GROUP_CLAIMS: usize = 256;
const MAX_GROUP_BYTES: usize = 256;
const MAX_SUBJECT_BYTES: usize = 256;
const MAX_CLAIM_PATH_SEGMENTS: usize = 8;
const MIN_RSA_MODULUS_BYTES: usize = 256; // 2048 bits
const MAX_RSA_MODULUS_BYTES: usize = 1024; // 8192 bits
const DEFAULT_STATE_TTL_SECS: u64 = 300;
const DEFAULT_SELECTION_TTL_SECS: u64 = 300;
const DEFAULT_JWKS_CACHE_TTL_SECS: u64 = 300;
const DEFAULT_JWKS_REFRESH_COOLDOWN_SECS: u64 = 30;
const DEFAULT_CLOCK_SKEW_SECS: u64 = 60;
const OIDC_SESSION_TOKEN_PREFIX: &str = "oidc-v1:";
const MAX_OIDC_SESSION_MARKER_BYTES: usize = 16 * 1024;

/// Supported asymmetric JWT signature algorithms for OIDC ID Token verification.
///
/// Symmetric (`HS*`) and unsigned (`none`) algorithms are strictly forbidden to prevent
/// algorithm-confusion attacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcJwtAlgorithm {
    /// RSASSA-PKCS1-v1_5 using SHA-256 (minimum 2048-bit modulus).
    Rs256,
    /// ECDSA using P-256 and SHA-256 (fixed 64-byte `R || S` signature).
    Es256,
    /// EdDSA using Ed25519.
    EdDsa,
}

impl OidcJwtAlgorithm {
    fn from_header_str(value: &str) -> Option<Self> {
        match value {
            "RS256" => Some(Self::Rs256),
            "ES256" => Some(Self::Es256),
            "EdDSA" => Some(Self::EdDsa),
            _ => None,
        }
    }
}

/// Validated OIDC identity provider configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct OidcProviderConfig {
    /// Unique URL-safe provider identifier (e.g. `"okta"`, `"keycloak"`, `"entra"`).
    pub provider_id: String,
    /// Human-readable display name shown on the login UI.
    pub display_name: String,
    /// Exact expected `iss` claim and HTTPS issuer URL.
    pub issuer: String,
    /// Exact HTTPS OIDC discovery URL (`/.well-known/openid-configuration`).
    pub discovery_url: String,
    /// Exact lowercase DNS hosts or IP literals permitted for discovery, JWKS, and token egress.
    pub allowed_hosts: Vec<String>,
    /// Registered OIDC client identifier.
    pub client_id: String,
    /// Secret reference (`env:` or `file:`) for the OIDC client secret.
    pub client_secret_ref: String,
    /// Exact registered HTTPS callback URI (`https://<authority>/auth/oidc/<provider_id>/callback`).
    pub redirect_uri: String,
    /// Requested OIDC scopes (must include `"openid"`).
    pub scopes: Vec<String>,
    /// Dot-separated claim path containing group/role memberships (e.g. `"groups"` or `"org.teams"`).
    pub groups_claim: String,
    /// Optional PEM CA certificate file trusted for internal/private IdPs.
    pub ca_cert_path: Option<String>,
    /// Cache TTL for discovery and JWKS documents.
    pub jwks_cache_ttl: Duration,
    /// Minimum cooldown between forced JWKS refreshes on unknown `kid`.
    pub jwks_refresh_cooldown: Duration,
    /// Maximum accepted length for `state`, `nonce`, `code_verifier`, `code`, and cookie binding.
    pub max_parameter_bytes: usize,
    /// Allowed clock skew when validating `exp` and `nbf`.
    pub clock_skew: Duration,
}

impl fmt::Debug for OidcProviderConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcProviderConfig")
            .field("provider_id", &self.provider_id)
            .field("display_name", &self.display_name)
            .field("issuer", &self.issuer)
            .field("discovery_url", &self.discovery_url)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("client_id", &self.client_id)
            .field("client_secret_ref", &"<redacted>")
            .field("redirect_uri", &self.redirect_uri)
            .field("scopes", &self.scopes)
            .field("groups_claim", &self.groups_claim)
            .field("ca_cert_path", &self.ca_cert_path)
            .field("jwks_cache_ttl", &self.jwks_cache_ttl)
            .field("jwks_refresh_cooldown", &self.jwks_refresh_cooldown)
            .field("max_parameter_bytes", &self.max_parameter_bytes)
            .field("clock_skew", &self.clock_skew)
            .finish()
    }
}

impl OidcProviderConfig {
    /// Creates an OIDC provider configuration with hardened defaults.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        provider_id: impl Into<String>,
        display_name: impl Into<String>,
        issuer: impl Into<String>,
        discovery_url: impl Into<String>,
        allowed_hosts: Vec<String>,
        client_id: impl Into<String>,
        client_secret_ref: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            provider_id: provider_id.into(),
            display_name: display_name.into(),
            issuer: issuer.into(),
            discovery_url: discovery_url.into(),
            allowed_hosts,
            client_id: client_id.into(),
            client_secret_ref: client_secret_ref.into(),
            redirect_uri: redirect_uri.into(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            groups_claim: "groups".into(),
            ca_cert_path: None,
            jwks_cache_ttl: Duration::from_secs(DEFAULT_JWKS_CACHE_TTL_SECS),
            jwks_refresh_cooldown: Duration::from_secs(DEFAULT_JWKS_REFRESH_COOLDOWN_SECS),
            max_parameter_bytes: 256,
            clock_skew: Duration::from_secs(DEFAULT_CLOCK_SKEW_SECS),
        }
    }

    /// Validates all endpoints, host allowlists, redirect URI, secret reference, and bounds.
    pub fn validate(&self) -> Result<()> {
        validate_oidc_provider_id(&self.provider_id)?;
        if self.display_name.trim().is_empty()
            || self.display_name.len() > 128
            || self.display_name.bytes().any(|b| b.is_ascii_control())
        {
            return Err(AginixError::InvalidRequest(
                "OIDC display_name must be non-empty without control characters".into(),
            ));
        }
        validate_exact_allowed_hosts(&self.allowed_hosts)?;
        self.validate_outbound_url(&self.issuer, "OIDC issuer")?;
        self.validate_outbound_url(&self.discovery_url, "OIDC discovery_url")?;
        if self.client_id.trim().is_empty()
            || self.client_id.len() > 256
            || self.client_id.bytes().any(|b| {
                b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#')
            })
        {
            return Err(AginixError::InvalidRequest(
                "OIDC client_id is invalid".into(),
            ));
        }
        let _ = SecretRef::parse(&self.client_secret_ref)?;
        validate_oidc_redirect_uri(&self.redirect_uri, &self.provider_id)?;
        if self.scopes.is_empty()
            || !self.scopes.iter().any(|s| s == "openid")
            || self.scopes.iter().any(|s| {
                s.trim().is_empty()
                    || s.len() > 128
                    || s.bytes()
                        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            })
        {
            return Err(AginixError::InvalidRequest(
                "OIDC scopes must be non-empty, valid, and include \"openid\"".into(),
            ));
        }
        validate_groups_claim_path(&self.groups_claim)?;
        if let Some(ca_path) = &self.ca_cert_path {
            if ca_path.trim().is_empty()
                || ca_path.len() > 4096
                || ca_path.bytes().any(|b| b.is_ascii_control())
            {
                return Err(AginixError::InvalidRequest(
                    "OIDC ca_cert_path is invalid".into(),
                ));
            }
        }
        if self.jwks_cache_ttl.is_zero()
            || self.jwks_refresh_cooldown.is_zero()
            || self.max_parameter_bytes == 0
            || self.max_parameter_bytes > 2048
            || self.clock_skew > Duration::from_secs(300)
        {
            return Err(AginixError::InvalidRequest(
                "OIDC cache TTL, refresh cooldown, parameter limit, or clock skew is out of bounds"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Validates an outbound OIDC URL against HTTPS, exact host allowlist, and credential/fragment bans.
    pub fn validate_outbound_url(&self, raw_url: &str, label: &str) -> Result<Url> {
        validate_https_allowed_url(raw_url, &self.allowed_hosts, label)
    }

    /// Builds the bounded OIDC authorization redirect URL using `response_type=code`, PKCE `S256`,
    /// `state`, and `nonce`.
    pub fn authorization_url(
        &self,
        authorization_endpoint: &str,
        state: &str,
        nonce: &str,
        code_challenge: &str,
    ) -> Result<String> {
        self.validate()?;
        let authorization_endpoint = authorization_endpoint.trim();
        self.validate_outbound_url(authorization_endpoint, "OIDC authorization_endpoint")?;
        validate_parameter(state, self.max_parameter_bytes, "OIDC state")?;
        validate_parameter(nonce, self.max_parameter_bytes, "OIDC nonce")?;
        validate_parameter(
            code_challenge,
            self.max_parameter_bytes,
            "OIDC PKCE challenge",
        )?;
        let separator = if authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        Ok(format!(
            "{authorization_endpoint}{separator}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            form_encode(&self.client_id),
            form_encode(&self.redirect_uri),
            form_encode(&self.scopes.join(" ")),
            form_encode(state),
            form_encode(nonce),
            form_encode(code_challenge),
        ))
    }
}

/// Validated OIDC Discovery metadata (`/.well-known/openid-configuration`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcDiscoveryDocument {
    /// Issuer identifier declared by the IdP.
    pub issuer: String,
    /// Authorization endpoint URL.
    pub authorization_endpoint: String,
    /// Token endpoint URL.
    pub token_endpoint: String,
    /// JSON Web Key Set (JWKS) endpoint URL.
    pub jwks_uri: String,
}

impl OidcDiscoveryDocument {
    /// Parses an OIDC discovery JSON document using Aginix's strict bounded JSON parser.
    pub fn parse_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_OIDC_RESPONSE_BYTES {
            return Err(AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::PayloadTooLarge,
                "OIDC discovery document exceeds size limit",
            )));
        }
        let root = parse_json(bytes, 16).map_err(|_| {
            AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::Protocol,
                "OIDC discovery response is not valid JSON",
            ))
        })?;
        let obj = root.as_object().ok_or_else(|| {
            AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::Protocol,
                "OIDC discovery document must be a JSON object",
            ))
        })?;
        let issuer = required_json_string(obj, "issuer", "OIDC discovery")?;
        let authorization_endpoint =
            required_json_string(obj, "authorization_endpoint", "OIDC discovery")?;
        let token_endpoint = required_json_string(obj, "token_endpoint", "OIDC discovery")?;
        let jwks_uri = required_json_string(obj, "jwks_uri", "OIDC discovery")?;
        Ok(Self {
            issuer,
            authorization_endpoint,
            token_endpoint,
            jwks_uri,
        })
    }

    /// Validates that the discovery document matches the configured issuer and exact host allowlist.
    pub fn validate_against(&self, config: &OidcProviderConfig) -> Result<()> {
        if self.issuer != config.issuer {
            return Err(AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::Protocol,
                "OIDC discovery issuer does not match configured issuer",
            )));
        }
        config
            .validate_outbound_url(&self.authorization_endpoint, "OIDC authorization_endpoint")?;
        config.validate_outbound_url(&self.token_endpoint, "OIDC token_endpoint")?;
        config.validate_outbound_url(&self.jwks_uri, "OIDC jwks_uri")?;
        Ok(())
    }
}

/// Public key material extracted from one JWK entry ready for `ring::signature::UnparsedPublicKey`.
#[derive(Clone, PartialEq, Eq)]
pub enum JwkPublicKeyMaterial {
    /// ASN.1 DER PKCS#1 `RSAPublicKey` (`SEQUENCE { INTEGER n, INTEGER e }`) for `RS256`.
    RsaPkcs1Der(Vec<u8>),
    /// Uncompressed SEC1 P-256 point (`0x04 || x(32) || y(32)`) for `ES256`.
    EcP256Uncompressed([u8; 65]),
    /// Raw 32-byte Ed25519 public key for `EdDSA`.
    Ed25519([u8; 32]),
}

impl fmt::Debug for JwkPublicKeyMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RsaPkcs1Der(der) => write!(formatter, "RsaPkcs1Der({} bytes)", der.len()),
            Self::EcP256Uncompressed(_) => write!(formatter, "EcP256Uncompressed(65 bytes)"),
            Self::Ed25519(_) => write!(formatter, "Ed25519(32 bytes)"),
        }
    }
}

/// One parsed signature verification JWK entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwkKey {
    /// Optional Key ID (`kid`).
    pub kid: Option<String>,
    /// Optional algorithm restriction declared on the JWK (`RS256`, `ES256`, or `EdDSA`).
    pub alg: Option<OidcJwtAlgorithm>,
    /// Public key material in `ring`-compatible encoding.
    pub material: JwkPublicKeyMaterial,
}

impl JwkKey {
    /// Constructs an `RS256` JWK from raw modulus `n` and public exponent `e` bytes.
    pub fn from_rsa_components(kid: Option<String>, n: &[u8], e: &[u8]) -> Result<Self> {
        let der = encode_rsa_public_key_der(n, e)?;
        Ok(Self {
            kid,
            alg: Some(OidcJwtAlgorithm::Rs256),
            material: JwkPublicKeyMaterial::RsaPkcs1Der(der),
        })
    }

    /// Constructs an `ES256` JWK from P-256 coordinates `(x, y)`.
    pub fn from_ec_p256_coordinates(kid: Option<String>, x: &[u8], y: &[u8]) -> Result<Self> {
        let point = encode_ec_p256_uncompressed(x, y)?;
        Ok(Self {
            kid,
            alg: Some(OidcJwtAlgorithm::Es256),
            material: JwkPublicKeyMaterial::EcP256Uncompressed(point),
        })
    }

    /// Constructs an `EdDSA` JWK from a 32-byte Ed25519 public key `x`.
    pub fn from_ed25519_bytes(kid: Option<String>, x: &[u8]) -> Result<Self> {
        if x.len() != 32 {
            return Err(AginixError::InvalidRequest(
                "Ed25519 JWK public key must be 32 bytes".into(),
            ));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(x);
        Ok(Self {
            kid,
            alg: Some(OidcJwtAlgorithm::EdDsa),
            material: JwkPublicKeyMaterial::Ed25519(bytes),
        })
    }

    fn matches_algorithm(&self, alg: OidcJwtAlgorithm) -> bool {
        if let Some(declared) = self.alg {
            if declared != alg {
                return false;
            }
        }
        matches!(
            (alg, &self.material),
            (
                OidcJwtAlgorithm::Rs256,
                JwkPublicKeyMaterial::RsaPkcs1Der(_)
            ) | (
                OidcJwtAlgorithm::Es256,
                JwkPublicKeyMaterial::EcP256Uncompressed(_)
            ) | (OidcJwtAlgorithm::EdDsa, JwkPublicKeyMaterial::Ed25519(_))
        )
    }

    fn verify(&self, alg: OidcJwtAlgorithm, signing_input: &[u8], sig: &[u8]) -> bool {
        match (alg, &self.material) {
            (OidcJwtAlgorithm::Rs256, JwkPublicKeyMaterial::RsaPkcs1Der(der)) => {
                signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, der)
                    .verify(signing_input, sig)
                    .is_ok()
            }
            (OidcJwtAlgorithm::Es256, JwkPublicKeyMaterial::EcP256Uncompressed(point)) => {
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(signing_input, sig)
                    .is_ok()
            }
            (OidcJwtAlgorithm::EdDsa, JwkPublicKeyMaterial::Ed25519(bytes)) => {
                signature::UnparsedPublicKey::new(&signature::ED25519, bytes)
                    .verify(signing_input, sig)
                    .is_ok()
            }
            _ => false,
        }
    }
}

/// Parsed JSON Web Key Set containing supported asymmetric verification keys.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JwksDocument {
    /// Supported signature verification keys parsed from `keys`.
    pub keys: Vec<JwkKey>,
}

impl JwksDocument {
    /// Parses a JWKS JSON response using Aginix's strict bounded JSON parser.
    pub fn parse_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_OIDC_RESPONSE_BYTES {
            return Err(AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::PayloadTooLarge,
                "OIDC JWKS response exceeds size limit",
            )));
        }
        let root = parse_json(bytes, 16).map_err(|_| {
            AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::Protocol,
                "OIDC JWKS response is not valid JSON",
            ))
        })?;
        let obj = root.as_object().ok_or_else(|| {
            AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::Protocol,
                "OIDC JWKS response must be a JSON object",
            ))
        })?;
        let raw_keys = obj
            .get("keys")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Protocol,
                    "OIDC JWKS response must contain a keys array",
                ))
            })?;
        if raw_keys.len() > MAX_JWKS_KEYS {
            return Err(AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::PayloadTooLarge,
                "OIDC JWKS contains too many keys",
            )));
        }
        let mut keys = Vec::with_capacity(raw_keys.len());
        for entry in raw_keys {
            let Some(map) = entry.as_object() else {
                continue;
            };
            if let Some(key) = parse_jwk_entry(map) {
                keys.push(key);
            }
        }
        Ok(Self { keys })
    }
}

fn parse_jwk_entry(map: &BTreeMap<String, JsonValue>) -> Option<JwkKey> {
    if let Some(use_val) = map.get("use") {
        if use_val.as_string()? != "sig" {
            return None;
        }
    }
    if let Some(ops_val) = map.get("key_ops") {
        let ops = ops_val.as_array()?;
        if !ops.iter().all(|op| op.as_string().is_some())
            || !ops
                .iter()
                .any(|op| op.as_string().is_some_and(|s| s == "verify"))
        {
            return None;
        }
    }
    let kid = map
        .get("kid")
        .and_then(JsonValue::as_string)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .map(str::to_owned);
    let alg = match map.get("alg") {
        Some(raw) => Some(OidcJwtAlgorithm::from_header_str(raw.as_string()?)?),
        None => None,
    };
    let kty = map.get("kty").and_then(JsonValue::as_string)?;
    match kty {
        "RSA" => {
            if alg.is_some_and(|a| a != OidcJwtAlgorithm::Rs256) {
                return None;
            }
            let n = decode_b64url(map.get("n").and_then(JsonValue::as_string)?)?;
            let e = decode_b64url(map.get("e").and_then(JsonValue::as_string)?)?;
            let der = encode_rsa_public_key_der(&n, &e).ok()?;
            Some(JwkKey {
                kid,
                alg,
                material: JwkPublicKeyMaterial::RsaPkcs1Der(der),
            })
        }
        "EC" => {
            if alg.is_some_and(|a| a != OidcJwtAlgorithm::Es256) {
                return None;
            }
            if map.get("crv").and_then(JsonValue::as_string) != Some("P-256") {
                return None;
            }
            let x = decode_b64url(map.get("x").and_then(JsonValue::as_string)?)?;
            let y = decode_b64url(map.get("y").and_then(JsonValue::as_string)?)?;
            let point = encode_ec_p256_uncompressed(&x, &y).ok()?;
            Some(JwkKey {
                kid,
                alg,
                material: JwkPublicKeyMaterial::EcP256Uncompressed(point),
            })
        }
        "OKP" => {
            if alg.is_some_and(|a| a != OidcJwtAlgorithm::EdDsa) {
                return None;
            }
            if map.get("crv").and_then(JsonValue::as_string) != Some("Ed25519") {
                return None;
            }
            let x = decode_b64url(map.get("x").and_then(JsonValue::as_string)?)?;
            if x.len() != 32 {
                return None;
            }
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&x);
            Some(JwkKey {
                kid,
                alg,
                material: JwkPublicKeyMaterial::Ed25519(bytes),
            })
        }
        _ => None,
    }
}

/// Verified OIDC ID Token claims. `Debug` redacts raw claim payloads to avoid leaking PII.
#[derive(Clone, PartialEq)]
pub struct OidcIdTokenClaims {
    /// Verified `iss` claim.
    pub iss: String,
    /// Verified `sub` claim.
    pub sub: String,
    /// Verified `aud` claim entries.
    pub aud: Vec<String>,
    /// Verified `exp` Unix timestamp in seconds.
    pub exp: u64,
    /// Optional verified `nbf` Unix timestamp in seconds.
    pub nbf: Option<u64>,
    raw_claims: BTreeMap<String, JsonValue>,
}

impl fmt::Debug for OidcIdTokenClaims {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcIdTokenClaims")
            .field("iss", &self.iss)
            .field("sub", &"<redacted>")
            .field("aud", &self.aud)
            .field("exp", &self.exp)
            .field("nbf", &self.nbf)
            .field("raw_claims", &"<redacted>")
            .finish()
    }
}

#[derive(Debug)]
enum IdTokenVerifyError {
    UnknownKid,
    Unauthorized,
}

/// Verifies an OIDC ID Token signature (strictly `RS256`, `ES256`, or `EdDSA`) and all standard
/// OIDC claims (`iss`, `sub`, `aud`, `azp`, `exp`, `nbf`, `nonce`) using the default 60s clock skew.
pub fn verify_id_token(
    id_token: &str,
    jwks: &JwksDocument,
    expected_issuer: &str,
    expected_client_id: &str,
    expected_nonce: &str,
    now: SystemTime,
) -> Result<OidcIdTokenClaims> {
    verify_id_token_with_skew(
        id_token,
        jwks,
        expected_issuer,
        expected_client_id,
        expected_nonce,
        now,
        Duration::from_secs(DEFAULT_CLOCK_SKEW_SECS),
    )
}

/// Verifies an OIDC ID Token with a caller-specified clock skew tolerance.
pub fn verify_id_token_with_skew(
    id_token: &str,
    jwks: &JwksDocument,
    expected_issuer: &str,
    expected_client_id: &str,
    expected_nonce: &str,
    now: SystemTime,
    clock_skew: Duration,
) -> Result<OidcIdTokenClaims> {
    verify_id_token_internal(
        id_token,
        jwks,
        expected_issuer,
        expected_client_id,
        expected_nonce,
        now,
        clock_skew,
    )
    .map_err(|_| AginixError::Unauthorized)
}

fn verify_id_token_internal(
    id_token: &str,
    jwks: &JwksDocument,
    expected_issuer: &str,
    expected_client_id: &str,
    expected_nonce: &str,
    now: SystemTime,
    clock_skew: Duration,
) -> std::result::Result<OidcIdTokenClaims, IdTokenVerifyError> {
    if id_token.is_empty()
        || id_token.len() > MAX_ID_TOKEN_BYTES
        || expected_issuer.trim().is_empty()
        || expected_client_id.trim().is_empty()
        || expected_nonce.trim().is_empty()
    {
        return Err(IdTokenVerifyError::Unauthorized);
    }

    let mut parts = id_token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(IdTokenVerifyError::Unauthorized);
    };
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(IdTokenVerifyError::Unauthorized);
    }

    let header_bytes = decode_b64url(header_b64).ok_or(IdTokenVerifyError::Unauthorized)?;
    let header_json = parse_json(&header_bytes, 8).map_err(|_| IdTokenVerifyError::Unauthorized)?;
    let header_obj = header_json
        .as_object()
        .ok_or(IdTokenVerifyError::Unauthorized)?;

    // STRICT asymmetric allowlist BEFORE any key lookup or signature verification.
    let alg_str = header_obj
        .get("alg")
        .and_then(JsonValue::as_string)
        .ok_or(IdTokenVerifyError::Unauthorized)?;
    let alg = OidcJwtAlgorithm::from_header_str(alg_str).ok_or(IdTokenVerifyError::Unauthorized)?;

    let kid = match header_obj.get("kid") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if !s.is_empty() && s.len() <= 256 => Some(s.as_str()),
        _ => return Err(IdTokenVerifyError::Unauthorized),
    };

    let sig_bytes = decode_b64url(sig_b64).ok_or(IdTokenVerifyError::Unauthorized)?;
    let signing_input_len = header_b64.len() + 1 + payload_b64.len();
    let signing_input = id_token
        .as_bytes()
        .get(..signing_input_len)
        .ok_or(IdTokenVerifyError::Unauthorized)?;

    let candidates: Vec<&JwkKey> = match kid {
        Some(expected_kid) => {
            let matching: Vec<&JwkKey> = jwks
                .keys
                .iter()
                .filter(|k| k.kid.as_deref() == Some(expected_kid) && k.matches_algorithm(alg))
                .collect();
            if matching.is_empty() {
                return Err(IdTokenVerifyError::UnknownKid);
            }
            matching
        }
        None => {
            let matching: Vec<&JwkKey> = jwks
                .keys
                .iter()
                .filter(|k| k.matches_algorithm(alg))
                .collect();
            if matching.is_empty() {
                return Err(IdTokenVerifyError::Unauthorized);
            }
            matching
        }
    };

    if !candidates
        .iter()
        .any(|key| key.verify(alg, signing_input, &sig_bytes))
    {
        return Err(IdTokenVerifyError::Unauthorized);
    }

    let payload_bytes = decode_b64url(payload_b64).ok_or(IdTokenVerifyError::Unauthorized)?;
    let payload_json =
        parse_json(&payload_bytes, 16).map_err(|_| IdTokenVerifyError::Unauthorized)?;
    let JsonValue::Object(claims_map) = payload_json else {
        return Err(IdTokenVerifyError::Unauthorized);
    };

    // Validate `iss`.
    let iss = claims_map
        .get("iss")
        .and_then(JsonValue::as_string)
        .ok_or(IdTokenVerifyError::Unauthorized)?;
    if iss != expected_issuer {
        return Err(IdTokenVerifyError::Unauthorized);
    }

    // Validate `sub`.
    let sub = claims_map
        .get("sub")
        .and_then(JsonValue::as_string)
        .ok_or(IdTokenVerifyError::Unauthorized)?;
    if sub.trim().is_empty()
        || sub.len() > MAX_SUBJECT_BYTES
        || sub.bytes().any(|b| b.is_ascii_control())
    {
        return Err(IdTokenVerifyError::Unauthorized);
    }

    // Validate `aud` and `azp` per OIDC Core 1.0 §3.1.3.7.
    let aud = match claims_map.get("aud") {
        Some(JsonValue::String(single)) if !single.is_empty() => vec![single.clone()],
        Some(JsonValue::Array(items)) if !items.is_empty() => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_string().ok_or(IdTokenVerifyError::Unauthorized)?;
                if s.is_empty() {
                    return Err(IdTokenVerifyError::Unauthorized);
                }
                out.push(s.to_owned());
            }
            out
        }
        _ => return Err(IdTokenVerifyError::Unauthorized),
    };
    if !aud.iter().any(|entry| entry == expected_client_id) {
        return Err(IdTokenVerifyError::Unauthorized);
    }
    match claims_map.get("azp") {
        Some(JsonValue::String(azp)) => {
            if azp != expected_client_id {
                return Err(IdTokenVerifyError::Unauthorized);
            }
        }
        None | Some(JsonValue::Null) => {
            if aud.len() > 1 {
                return Err(IdTokenVerifyError::Unauthorized);
            }
        }
        _ => return Err(IdTokenVerifyError::Unauthorized),
    }

    // Validate `exp` and optional `nbf`.
    let now_unix = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| IdTokenVerifyError::Unauthorized)?
        .as_secs();
    let skew_secs = clock_skew.as_secs();

    let exp = claims_map
        .get("exp")
        .and_then(JsonValue::as_u64)
        .ok_or(IdTokenVerifyError::Unauthorized)?;
    if exp.saturating_add(skew_secs) <= now_unix {
        return Err(IdTokenVerifyError::Unauthorized);
    }

    let nbf = match claims_map.get("nbf") {
        None | Some(JsonValue::Null) => None,
        Some(val) => {
            let ts = val.as_u64().ok_or(IdTokenVerifyError::Unauthorized)?;
            if ts > now_unix.saturating_add(skew_secs) {
                return Err(IdTokenVerifyError::Unauthorized);
            }
            Some(ts)
        }
    };

    // Validate `nonce` using constant-time byte comparison.
    let nonce = claims_map
        .get("nonce")
        .and_then(JsonValue::as_string)
        .ok_or(IdTokenVerifyError::Unauthorized)?;
    if !constant_time_eq_bytes(nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(IdTokenVerifyError::Unauthorized);
    }

    Ok(OidcIdTokenClaims {
        iss: iss.to_owned(),
        sub: sub.to_owned(),
        aud,
        exp,
        nbf,
        raw_claims: claims_map,
    })
}

/// Extracts group/role values from verified ID Token claims along a dot-separated path
/// (for example `"groups"` or `"org.teams"`).
///
/// Supports either a JSON array of strings or a single comma/whitespace-free string.
/// Missing, malformed, or empty claims return an empty vector so callers fail closed.
pub fn extract_groups_claim(claims: &OidcIdTokenClaims, groups_claim_path: &str) -> Vec<String> {
    if validate_groups_claim_path(groups_claim_path).is_err() {
        return Vec::new();
    }
    let mut segments = groups_claim_path.split('.');
    let Some(first) = segments.next() else {
        return Vec::new();
    };
    let mut current = match claims.raw_claims.get(first) {
        Some(value) => value,
        None => return Vec::new(),
    };
    for segment in segments {
        current = match current.as_object().and_then(|map| map.get(segment)) {
            Some(value) => value,
            None => return Vec::new(),
        };
    }

    let mut groups = Vec::new();
    let mut seen = BTreeSet::new();
    match current {
        JsonValue::Array(items) => {
            for item in items.iter().take(MAX_GROUP_CLAIMS) {
                let Some(raw) = item.as_string() else {
                    continue;
                };
                let trimmed = raw.trim();
                if !trimmed.is_empty()
                    && trimmed.len() <= MAX_GROUP_BYTES
                    && !trimmed.bytes().any(|b| b.is_ascii_control())
                    && seen.insert(trimmed.to_owned())
                {
                    groups.push(trimmed.to_owned());
                }
            }
        }
        JsonValue::String(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty()
                && trimmed.len() <= MAX_GROUP_BYTES
                && !trimmed
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b',')
            {
                groups.push(trimmed.to_owned());
            }
        }
        _ => {}
    }
    groups
}

/// One short-lived OIDC login state record bound to a specific `provider_id`.
pub struct OidcStateRecord {
    provider_id: String,
    state_key: [u8; 32],
    session_binding_key: [u8; 32],
    code_verifier: String,
    nonce: String,
    expires_at: SystemTime,
}

impl fmt::Debug for OidcStateRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcStateRecord")
            .field("provider_id", &self.provider_id)
            .field("state_key", &"<redacted>")
            .field("session_binding_key", &"<redacted>")
            .field("code_verifier", &"<redacted>")
            .field("nonce", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl OidcStateRecord {
    /// Constructs a new OIDC state record.
    pub fn new(
        provider_id: impl Into<String>,
        state_key: [u8; 32],
        session_binding_key: [u8; 32],
        code_verifier: impl Into<String>,
        nonce: impl Into<String>,
        expires_at: SystemTime,
    ) -> Self {
        Self {
            provider_id: provider_id.into(),
            state_key,
            session_binding_key,
            code_verifier: code_verifier.into(),
            nonce: nonce.into(),
            expires_at,
        }
    }

    /// Returns the OIDC provider identifier bound into the state record.
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    /// Returns the hashed state lookup key.
    pub fn state_key(&self) -> [u8; 32] {
        self.state_key
    }

    /// Returns the hashed browser/session binding key.
    pub fn session_binding_key(&self) -> [u8; 32] {
        self.session_binding_key
    }

    /// Returns the PKCE code verifier.
    pub fn code_verifier(&self) -> &str {
        &self.code_verifier
    }

    /// Returns the OIDC `nonce` value.
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// Returns the absolute expiry timestamp.
    pub fn expires_at(&self) -> SystemTime {
        self.expires_at
    }
}

/// Shared persistence boundary for isolated short-lived OIDC login state.
pub trait OidcStateStore: Send + Sync {
    /// Inserts a new OIDC state record and rejects duplicate keys.
    fn create(&self, record: OidcStateRecord) -> BoxFuture<'_, Result<()>>;

    /// Atomically consumes a state record for `provider_id` after verifying AAD,
    /// `session_binding_key` (constant-time), and expiry.
    fn consume<'a>(
        &'a self,
        provider_id: &'a str,
        state_key: [u8; 32],
        session_binding_key: [u8; 32],
        now: SystemTime,
    ) -> BoxFuture<'a, Result<OidcStateRecord>>;

    /// Reports whether the store is ready to serve requests.
    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }
}

impl<St> OidcStateStore for std::sync::Arc<St>
where
    St: OidcStateStore + ?Sized,
{
    fn create(&self, record: OidcStateRecord) -> BoxFuture<'_, Result<()>> {
        (**self).create(record)
    }

    fn consume<'a>(
        &'a self,
        provider_id: &'a str,
        state_key: [u8; 32],
        session_binding_key: [u8; 32],
        now: SystemTime,
    ) -> BoxFuture<'a, Result<OidcStateRecord>> {
        (**self).consume(provider_id, state_key, session_binding_key, now)
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        (**self).readiness()
    }
}

/// OIDC authorization-code token exchange request with redacted `Debug`.
pub struct OidcTokenRequest {
    /// Validated HTTPS token endpoint URL from discovery.
    pub token_endpoint: String,
    /// OIDC client identifier.
    pub client_id: String,
    /// Resolved OIDC client secret.
    pub client_secret: String,
    /// One-time callback authorization code.
    pub code: String,
    /// Exact registered redirect URI.
    pub redirect_uri: String,
    /// PKCE code verifier.
    pub code_verifier: String,
}

impl fmt::Debug for OidcTokenRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcTokenRequest")
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("code", &"<redacted>")
            .field("redirect_uri", &self.redirect_uri)
            .field("code_verifier", &"<redacted>")
            .finish()
    }
}

/// OIDC token endpoint response holding the raw `id_token` with redacted `Debug`.
#[derive(Clone)]
pub struct OidcTokenResponse {
    id_token: String,
    access_token: Option<String>,
}

impl fmt::Debug for OidcTokenResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcTokenResponse")
            .field("id_token", &"<redacted>")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl OidcTokenResponse {
    /// Constructs a validated token response from a verified transport.
    pub fn from_verified_transport(
        id_token: impl Into<String>,
        access_token: Option<String>,
    ) -> Result<Self> {
        let id_token = id_token.into();
        if id_token.trim().is_empty() || id_token.len() > MAX_ID_TOKEN_BYTES {
            return Err(AginixError::Unauthorized);
        }
        Ok(Self {
            id_token,
            access_token,
        })
    }

    /// Returns the raw JWT ID Token for signature and claim verification.
    pub fn id_token(&self) -> &str {
        &self.id_token
    }

    /// Returns the optional OAuth access token returned by the IdP.
    pub fn access_token(&self) -> Option<&str> {
        self.access_token.as_deref()
    }
}

/// OIDC callback query and browser binding parameters with redacted `Debug`.
pub struct OidcCallback {
    /// Provider identifier from the route path (`/auth/oidc/:provider/callback`).
    pub provider_id: String,
    /// Callback `state` parameter.
    pub state: String,
    /// Browser binding cookie value (`aginix_oidc_binding`).
    pub session_binding: String,
    /// Callback `code` parameter.
    pub code: String,
}

impl fmt::Debug for OidcCallback {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcCallback")
            .field("provider_id", &self.provider_id)
            .field("state", &"<redacted>")
            .field("session_binding", &"<redacted>")
            .field("code", &"<redacted>")
            .finish()
    }
}

/// Verified OIDC identity extracted after state consumption and ID Token signature/claim verification.
pub struct OidcVerifiedCallback {
    /// Provider identifier.
    pub provider_id: String,
    /// Verified `sub` claim.
    pub sub: String,
    /// Stable Aginix subject identifier (`oidc:<provider_id>:<sub>`).
    pub subject_id: String,
    /// Extracted group/role claims along `groups_claim`.
    pub groups: Vec<String>,
}

impl fmt::Debug for OidcVerifiedCallback {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcVerifiedCallback")
            .field("provider_id", &self.provider_id)
            .field("sub", &"<redacted>")
            .field("subject_id", &"<redacted>")
            .field("group_count", &self.groups.len())
            .finish()
    }
}

/// Outcome of an OIDC callback after claim mapping.
pub enum OidcCallbackOutcome {
    /// User mapped to exactly one authorized tenant; a v2 encrypted session has been issued.
    Session {
        /// Issued bearer session credential.
        credential: GitHubSessionCredential,
        /// Verified single-tenant identity.
        identity: AuthenticatedIdentity,
    },
    /// User mapped to multiple distinct tenants; explicit tenant selection is required.
    TenantSelectionRequired {
        /// One-time opaque selection token.
        selection_token: String,
        /// Distinct authorized tenant candidates.
        candidates: Vec<AuthenticatedIdentity>,
        /// Selection token lifetime in seconds.
        expires_in_secs: u64,
    },
}

impl fmt::Debug for OidcCallbackOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session { identity, .. } => formatter
                .debug_struct("OidcCallbackOutcome::Session")
                .field("credential", &"<redacted>")
                .field("tenant_id", &identity.tenant_id())
                .finish(),
            Self::TenantSelectionRequired {
                candidates,
                expires_in_secs,
                ..
            } => {
                let tenant_ids: Vec<&str> = candidates.iter().map(|c| c.tenant_id()).collect();
                formatter
                    .debug_struct("OidcCallbackOutcome::TenantSelectionRequired")
                    .field("selection_token", &"<redacted>")
                    .field("tenant_ids", &tenant_ids)
                    .field("expires_in_secs", expires_in_secs)
                    .finish()
            }
        }
    }
}

/// HTTPS transport boundary for OIDC discovery, JWKS retrieval, and token exchange.
pub trait OidcTransport: Send + Sync {
    /// Fetches and parses the OIDC discovery document.
    fn fetch_discovery<'a>(
        &'a self,
        discovery_url: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<OidcDiscoveryDocument>>;

    /// Fetches and parses the JWKS document.
    fn fetch_jwks<'a>(
        &'a self,
        jwks_uri: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<JwksDocument>>;

    /// Exchanges an authorization code and PKCE verifier for an OIDC token response.
    fn exchange_code<'a>(
        &'a self,
        request: &'a OidcTokenRequest,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<OidcTokenResponse>>;

    /// Reports whether the transport is ready.
    fn readiness(&self) -> bool {
        true
    }
}

/// Production `reqwest` + `rustls` OIDC transport enforcing HTTPS, exact `allowed_hosts`,
/// zero redirects, optional custom CA certificates, and bounded response sizes.
pub struct ReqwestOidcTransport {
    client: reqwest::Client,
    allowed_hosts: Vec<String>,
    public_dns_only: bool,
}

impl fmt::Debug for ReqwestOidcTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReqwestOidcTransport")
            .field("allowed_hosts", &self.allowed_hosts)
            .finish()
    }
}

impl ReqwestOidcTransport {
    /// Builds a hardened HTTPS OIDC transport for `config`.
    pub fn new(config: &OidcProviderConfig) -> Result<Self> {
        Self::new_internal(config, false)
    }

    /// Builds a hardened HTTPS OIDC transport for dynamically configured providers, enforcing
    /// public external hosts and blocking DNS rebinding to private, loopback, or metadata IPs.
    pub(crate) fn new_public_only(config: &OidcProviderConfig) -> Result<Self> {
        if !config
            .allowed_hosts
            .iter()
            .all(|h| crate::http_clients::is_public_dynamic_provider_host(h))
        {
            return Err(AginixError::InvalidRequest(
                "dynamic OIDC provider requires public external allowed_hosts".into(),
            ));
        }
        Self::new_internal(config, true)
    }

    fn new_internal(config: &OidcProviderConfig, public_dns_only: bool) -> Result<Self> {
        config.validate()?;
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .use_rustls_tls();
        if let Some(ca_path) = &config.ca_cert_path {
            for cert in load_ca_certificates(ca_path)? {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder.build().map_err(|_| {
            AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::InvalidRequest,
                "failed to build OIDC HTTPS client",
            ))
        })?;
        Ok(Self {
            client,
            allowed_hosts: config.allowed_hosts.clone(),
            public_dns_only,
        })
    }

    async fn client_for_url(&self, url: &str, timeout: Duration) -> Result<reqwest::Client> {
        if self.public_dns_only {
            crate::http_clients::build_public_pinned_https_client(url, None, timeout).await
        } else {
            Ok(self.client.clone())
        }
    }

    async fn read_bounded(
        mut response: reqwest::Response,
        max_bytes: usize,
        label: &str,
    ) -> Result<Vec<u8>> {
        if let Some(len) = response.content_length() {
            if len > max_bytes as u64 {
                return Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::PayloadTooLarge,
                    format!("{label} response exceeded size limit"),
                )));
            }
        }
        let mut buf = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|err| {
            if err.is_timeout() {
                AginixError::Timeout
            } else {
                AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Transport,
                    format!("{label} response read failed"),
                ))
            }
        })? {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::PayloadTooLarge,
                    format!("{label} response exceeded size limit"),
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }
}

impl OidcTransport for ReqwestOidcTransport {
    fn fetch_discovery<'a>(
        &'a self,
        discovery_url: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<OidcDiscoveryDocument>> {
        Box::pin(async move {
            let parsed =
                validate_https_allowed_url(discovery_url, &self.allowed_hosts, "OIDC discovery")?;
            let client = self.client_for_url(parsed.as_str(), timeout).await?;
            let response = client
                .get(parsed)
                .header(reqwest::header::ACCEPT, "application/json")
                .timeout(timeout)
                .send()
                .await
                .map_err(map_reqwest_error)?;
            let status = response.status();
            if !status.is_success() {
                return Err(map_oidc_http_status(status.as_u16(), "OIDC discovery"));
            }
            let bytes =
                Self::read_bounded(response, MAX_OIDC_RESPONSE_BYTES, "OIDC discovery").await?;
            OidcDiscoveryDocument::parse_json(&bytes)
        })
    }

    fn fetch_jwks<'a>(
        &'a self,
        jwks_uri: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<JwksDocument>> {
        Box::pin(async move {
            let parsed = validate_https_allowed_url(jwks_uri, &self.allowed_hosts, "OIDC JWKS")?;
            let client = self.client_for_url(parsed.as_str(), timeout).await?;
            let response = client
                .get(parsed)
                .header(reqwest::header::ACCEPT, "application/json")
                .timeout(timeout)
                .send()
                .await
                .map_err(map_reqwest_error)?;
            let status = response.status();
            if !status.is_success() {
                return Err(map_oidc_http_status(status.as_u16(), "OIDC JWKS"));
            }
            let bytes = Self::read_bounded(response, MAX_OIDC_RESPONSE_BYTES, "OIDC JWKS").await?;
            JwksDocument::parse_json(&bytes)
        })
    }

    fn exchange_code<'a>(
        &'a self,
        request: &'a OidcTokenRequest,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<OidcTokenResponse>> {
        Box::pin(async move {
            let parsed = validate_https_allowed_url(
                &request.token_endpoint,
                &self.allowed_hosts,
                "OIDC token",
            )?;
            let form_body = format!(
                "grant_type=authorization_code&client_id={}&client_secret={}&code={}&redirect_uri={}&code_verifier={}",
                form_encode(&request.client_id),
                form_encode(&request.client_secret),
                form_encode(&request.code),
                form_encode(&request.redirect_uri),
                form_encode(&request.code_verifier),
            );
            let client = self.client_for_url(parsed.as_str(), timeout).await?;
            let response = client
                .post(parsed)
                .header(
                    reqwest::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .header(reqwest::header::ACCEPT, "application/json")
                .timeout(timeout)
                .body(form_body)
                .send()
                .await
                .map_err(map_reqwest_error)?;
            let status = response.status();
            if !status.is_success() {
                return Err(map_oidc_http_status(status.as_u16(), "OIDC token"));
            }
            let bytes = Self::read_bounded(response, MAX_OIDC_RESPONSE_BYTES, "OIDC token").await?;
            let root = parse_json(&bytes, 16).map_err(|_| {
                AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Protocol,
                    "OIDC token response is not valid JSON",
                ))
            })?;
            let obj = root.as_object().ok_or_else(|| {
                AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Protocol,
                    "OIDC token response must be a JSON object",
                ))
            })?;
            let id_token = obj
                .get("id_token")
                .and_then(JsonValue::as_string)
                .ok_or(AginixError::Unauthorized)?;
            let access_token = obj
                .get("access_token")
                .and_then(JsonValue::as_string)
                .map(str::to_owned);
            OidcTokenResponse::from_verified_transport(id_token, access_token)
        })
    }
}

#[derive(Debug, Default)]
struct JwksCacheState {
    discovery: Option<(OidcDiscoveryDocument, SystemTime)>,
    jwks: Option<(JwksDocument, SystemTime)>,
    last_refresh_attempt: Option<SystemTime>,
}

/// TTL-bounded cache for OIDC Discovery and JWKS documents with rate-limited refresh on unknown `kid`.
pub struct JwksCache {
    ttl: Duration,
    refresh_cooldown: Duration,
    state: Mutex<JwksCacheState>,
}

impl fmt::Debug for JwksCache {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JwksCache")
            .field("ttl", &self.ttl)
            .field("refresh_cooldown", &self.refresh_cooldown)
            .finish()
    }
}

impl JwksCache {
    /// Creates a new discovery/JWKS cache with explicit TTL and unknown-`kid` refresh cooldown.
    pub fn new(ttl: Duration, refresh_cooldown: Duration) -> Result<Self> {
        if ttl.is_zero() || refresh_cooldown.is_zero() {
            return Err(AginixError::InvalidRequest(
                "JWKS cache TTL and refresh cooldown must be positive".into(),
            ));
        }
        Ok(Self {
            ttl,
            refresh_cooldown,
            state: Mutex::new(JwksCacheState::default()),
        })
    }

    /// Returns a cached validated discovery document or fetches a fresh one when expired.
    pub async fn get_or_fetch_discovery<T: OidcTransport>(
        &self,
        config: &OidcProviderConfig,
        transport: &T,
        timeout: Duration,
        now: SystemTime,
    ) -> Result<OidcDiscoveryDocument> {
        if let Some(doc) = self.cached_discovery(now) {
            return Ok(doc);
        }
        let doc = transport
            .fetch_discovery(&config.discovery_url, timeout)
            .await?;
        doc.validate_against(config)?;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.discovery = Some((doc.clone(), now));
        Ok(doc)
    }

    /// Returns a cached JWKS document or fetches a fresh one when expired.
    pub async fn get_or_fetch_jwks<T: OidcTransport>(
        &self,
        jwks_uri: &str,
        transport: &T,
        timeout: Duration,
        now: SystemTime,
    ) -> Result<JwksDocument> {
        if let Some(jwks) = self.cached_jwks(now) {
            return Ok(jwks);
        }
        let jwks = transport.fetch_jwks(jwks_uri, timeout).await?;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.jwks = Some((jwks.clone(), now));
        guard.last_refresh_attempt = Some(now);
        Ok(jwks)
    }

    /// Forces a JWKS refresh on unknown `kid`, rate-limited to at most once per `refresh_cooldown`.
    /// Returns `Ok(None)` when a refresh attempt occurred within the cooldown window.
    pub async fn refresh_for_unknown_kid<T: OidcTransport>(
        &self,
        jwks_uri: &str,
        transport: &T,
        timeout: Duration,
        now: SystemTime,
    ) -> Result<Option<JwksDocument>> {
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(last) = guard.last_refresh_attempt {
                if !is_elapsed(last, self.refresh_cooldown, now) {
                    return Ok(None);
                }
            }
            guard.last_refresh_attempt = Some(now);
        }
        let jwks = transport.fetch_jwks(jwks_uri, timeout).await?;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.jwks = Some((jwks.clone(), now));
        Ok(Some(jwks))
    }

    fn cached_discovery(&self, now: SystemTime) -> Option<OidcDiscoveryDocument> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (doc, fetched_at) = guard.discovery.as_ref()?;
        if !is_elapsed(*fetched_at, self.ttl, now) {
            Some(doc.clone())
        } else {
            None
        }
    }

    fn cached_jwks(&self, now: SystemTime) -> Option<JwksDocument> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (jwks, fetched_at) = guard.jwks.as_ref()?;
        if !is_elapsed(*fetched_at, self.ttl, now) {
            Some(jwks.clone())
        } else {
            None
        }
    }
}

/// Complete OIDC Authorization Code + PKCE (`S256`) + `nonce` + JWKS verification flow for one provider.
pub struct OidcAuthFlow<T, S, St, C> {
    config: OidcProviderConfig,
    transport: T,
    secrets: S,
    states: St,
    protector: C,
    cache: JwksCache,
    timeout: Duration,
    state_ttl: Duration,
    tenant_selection_ttl: Duration,
}

impl<T, S, St, C> fmt::Debug for OidcAuthFlow<T, S, St, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcAuthFlow")
            .field("config", &self.config)
            .field("timeout", &self.timeout)
            .field("state_ttl", &self.state_ttl)
            .field("tenant_selection_ttl", &self.tenant_selection_ttl)
            .finish_non_exhaustive()
    }
}

impl<T, S, St, C> OidcAuthFlow<T, S, St, C>
where
    T: OidcTransport,
    S: GitHubSecretProvider,
    St: OidcStateStore,
    C: OAuthStateProtector,
{
    /// Creates a validated OIDC auth flow for one configured provider.
    pub fn new(
        config: OidcProviderConfig,
        transport: T,
        secrets: S,
        states: St,
        protector: C,
        timeout: Duration,
    ) -> Result<Self> {
        config.validate()?;
        if timeout.is_zero() {
            return Err(AginixError::InvalidRequest(
                "OIDC flow timeout must be positive".into(),
            ));
        }
        let cache = JwksCache::new(config.jwks_cache_ttl, config.jwks_refresh_cooldown)?;
        Ok(Self {
            config,
            transport,
            secrets,
            states,
            protector,
            cache,
            timeout,
            state_ttl: Duration::from_secs(DEFAULT_STATE_TTL_SECS),
            tenant_selection_ttl: Duration::from_secs(DEFAULT_SELECTION_TTL_SECS),
        })
    }

    /// Configures the short-lived OIDC login state TTL.
    pub fn with_state_ttl(mut self, ttl: Duration) -> Result<Self> {
        if ttl.is_zero() || ttl > Duration::from_secs(3600) {
            return Err(AginixError::InvalidRequest(
                "OIDC state TTL must be between 1s and 3600s".into(),
            ));
        }
        self.state_ttl = ttl;
        Ok(self)
    }

    /// Configures the short-lived multi-tenant selection token TTL.
    pub fn with_tenant_selection_ttl(mut self, ttl: Duration) -> Result<Self> {
        if ttl.is_zero() || ttl > Duration::from_secs(3600) {
            return Err(AginixError::InvalidRequest(
                "OIDC tenant selection TTL must be between 1s and 3600s".into(),
            ));
        }
        self.tenant_selection_ttl = ttl;
        Ok(self)
    }

    /// Returns the provider configuration.
    pub fn config(&self) -> &OidcProviderConfig {
        &self.config
    }

    /// Reports whether transport, secrets, state store, and state protector are ready.
    pub async fn readiness(&self) -> bool {
        self.transport.readiness()
            && self.secrets.readiness()
            && self.protector.readiness()
            && self.states.readiness().await
    }

    /// Persists an isolated OIDC login state record (bound to `provider_id`, `session_binding`,
    /// PKCE `code_verifier`, and `nonce`) and returns the IdP authorization redirect URL.
    pub async fn start_login(
        &self,
        state: &str,
        code_verifier: &str,
        nonce: &str,
        session_binding: &str,
        now: SystemTime,
    ) -> Result<String> {
        let max_bytes = self.config.max_parameter_bytes;
        validate_parameter(state, max_bytes, "OIDC state")?;
        validate_parameter(code_verifier, max_bytes, "OIDC PKCE verifier")?;
        validate_parameter(nonce, max_bytes, "OIDC nonce")?;
        validate_parameter(session_binding, max_bytes, "OIDC session binding")?;

        let discovery = self
            .cache
            .get_or_fetch_discovery(&self.config, &self.transport, self.timeout, now)
            .await?;

        let expires_at = now
            .checked_add(self.state_ttl)
            .ok_or_else(|| AginixError::InvalidRequest("OIDC state expiry overflow".into()))?;
        let challenge = self.protector.pkce_challenge(code_verifier);
        let url = self.config.authorization_url(
            &discovery.authorization_endpoint,
            state,
            nonce,
            &challenge,
        )?;
        let record = OidcStateRecord::new(
            self.config.provider_id.clone(),
            self.protector.state_key(state),
            self.protector.state_key(session_binding),
            code_verifier,
            nonce,
            expires_at,
        );
        self.states.create(record).await?;
        Ok(url)
    }

    /// Atomically consumes the OIDC state, exchanges the authorization code, verifies the ID Token
    /// signature (with rate-limited JWKS refresh on unknown `kid`) and standard claims, and extracts
    /// group claims along `groups_claim`.
    pub async fn authenticate_callback(
        &self,
        callback: &OidcCallback,
        now: SystemTime,
    ) -> Result<OidcVerifiedCallback> {
        if callback.provider_id != self.config.provider_id {
            return Err(AginixError::Unauthorized);
        }
        let max_bytes = self.config.max_parameter_bytes;
        validate_parameter(&callback.state, max_bytes, "OIDC state")
            .map_err(|_| AginixError::Unauthorized)?;
        validate_parameter(&callback.session_binding, max_bytes, "OIDC session binding")
            .map_err(|_| AginixError::Unauthorized)?;
        validate_parameter(&callback.code, max_bytes, "OIDC authorization code")
            .map_err(|_| AginixError::Unauthorized)?;

        let state_record = self
            .states
            .consume(
                &self.config.provider_id,
                self.protector.state_key(&callback.state),
                self.protector.state_key(&callback.session_binding),
                now,
            )
            .await?;

        let discovery = self
            .cache
            .get_or_fetch_discovery(&self.config, &self.transport, self.timeout, now)
            .await?;

        let client_secret = self.secrets.resolve(&self.config.client_secret_ref)?;
        let token_request = OidcTokenRequest {
            token_endpoint: discovery.token_endpoint.clone(),
            client_id: self.config.client_id.clone(),
            client_secret,
            code: callback.code.clone(),
            redirect_uri: self.config.redirect_uri.clone(),
            code_verifier: state_record.code_verifier().to_owned(),
        };
        let token_response = self
            .transport
            .exchange_code(&token_request, self.timeout)
            .await?;

        let jwks = self
            .cache
            .get_or_fetch_jwks(&discovery.jwks_uri, &self.transport, self.timeout, now)
            .await?;

        let claims = match verify_id_token_internal(
            token_response.id_token(),
            &jwks,
            &self.config.issuer,
            &self.config.client_id,
            state_record.nonce(),
            now,
            self.config.clock_skew,
        ) {
            Ok(claims) => claims,
            Err(IdTokenVerifyError::UnknownKid) => {
                let Some(refreshed) = self
                    .cache
                    .refresh_for_unknown_kid(
                        &discovery.jwks_uri,
                        &self.transport,
                        self.timeout,
                        now,
                    )
                    .await?
                else {
                    return Err(AginixError::Unauthorized);
                };
                verify_id_token_with_skew(
                    token_response.id_token(),
                    &refreshed,
                    &self.config.issuer,
                    &self.config.client_id,
                    state_record.nonce(),
                    now,
                    self.config.clock_skew,
                )?
            }
            Err(IdTokenVerifyError::Unauthorized) => return Err(AginixError::Unauthorized),
        };

        let groups = extract_groups_claim(&claims, &self.config.groups_claim);
        let subject_id = format!("oidc:{}:{}", self.config.provider_id, claims.sub);
        Ok(OidcVerifiedCallback {
            provider_id: self.config.provider_id.clone(),
            sub: claims.sub,
            subject_id,
            groups,
        })
    }

    /// Maps verified OIDC callback claims via [`DynamicPolicyStore::map_provider_groups`] and issues
    /// either a v2 encrypted session (single tenant) or a one-time `selection_token` (multi-tenant).
    pub async fn issue_from_verified<SS>(
        &self,
        verified: &OidcVerifiedCallback,
        policy_store: &DynamicPolicyStore,
        sessions: &SS,
        now: SystemTime,
    ) -> Result<OidcCallbackOutcome>
    where
        SS: GitHubSessionStore,
    {
        let (mut candidates, matched_groups) = policy_store.map_provider_groups_with_matched(
            &verified.provider_id,
            &verified.subject_id,
            &verified.groups,
        )?;
        let session_marker = encode_oidc_session_token(&verified.provider_id, &matched_groups)?;
        if candidates.len() == 1 {
            let identity = candidates.pop().ok_or(AginixError::Unauthorized)?;
            let credential = sessions
                .issue(session_marker, identity.clone(), now)
                .await?;
            return Ok(OidcCallbackOutcome::Session {
                credential,
                identity,
            });
        }
        let selection_token = sessions
            .issue_tenant_selection(
                session_marker,
                candidates.clone(),
                self.tenant_selection_ttl,
                now,
            )
            .await?;
        Ok(OidcCallbackOutcome::TenantSelectionRequired {
            selection_token,
            candidates,
            expires_in_secs: self.tenant_selection_ttl.as_secs(),
        })
    }

    /// Runs the full OIDC callback exchange, ID Token verification, dynamic claim mapping, and
    /// session / tenant-selection issuance.
    pub async fn exchange_callback_with_tenant_selection<SS>(
        &self,
        callback: &OidcCallback,
        policy_store: &DynamicPolicyStore,
        sessions: &SS,
        now: SystemTime,
    ) -> Result<OidcCallbackOutcome>
    where
        SS: GitHubSessionStore,
    {
        let verified = self.authenticate_callback(callback, now).await?;
        self.issue_from_verified(&verified, policy_store, sessions, now)
            .await
    }
}

/// Encodes OIDC provider and verified group claims into an encrypted-at-rest session marker
/// stored in [`GitHubSessionStore`].
///
/// Deduplicates groups and bounds the total encoded marker safely within
/// `MAX_OIDC_SESSION_MARKER_BYTES` (16 KiB) so large enterprise group sets never fail session
/// issuance or get misreported as `403 unmapped_groups_forbidden`.
pub(crate) fn encode_oidc_session_token(
    provider_id: &str,
    groups: &[String],
) -> Result<GitHubAccessToken> {
    validate_oidc_provider_id(provider_id)?;
    let mut raw = format!("{OIDC_SESSION_TOKEN_PREFIX}{provider_id}|");
    let mut seen = BTreeSet::new();
    let mut first = true;
    for group in groups {
        let trimmed = group.trim();
        if trimmed.is_empty() || !seen.insert(trimmed) {
            continue;
        }
        let encoded = URL_SAFE_NO_PAD.encode(trimmed.as_bytes());
        let sep_len = usize::from(!first);
        if raw
            .len()
            .saturating_add(sep_len)
            .saturating_add(encoded.len())
            > MAX_OIDC_SESSION_MARKER_BYTES
        {
            break;
        }
        if !first {
            raw.push('.');
        }
        raw.push_str(&encoded);
        first = false;
    }
    GitHubAccessToken::from_verified_transport(raw)
        .map_err(|_| AginixError::Component("OIDC session marker encoding failed".into()))
}

/// Returns `true` if a stored session token belongs to an OIDC session rather than GitHub OAuth.
pub(crate) fn is_oidc_session_token(token: &str) -> bool {
    token.starts_with(OIDC_SESSION_TOKEN_PREFIX)
}

/// Decodes `(provider_id, groups)` from an OIDC session marker stored in [`GitHubSessionStore`].
pub(crate) fn decode_oidc_session_token(token: &str) -> Result<(String, Vec<String>)> {
    let rest = token
        .strip_prefix(OIDC_SESSION_TOKEN_PREFIX)
        .ok_or(AginixError::Unauthorized)?;
    let (provider_id, encoded_groups) = rest.split_once('|').ok_or(AginixError::Unauthorized)?;
    validate_oidc_provider_id(provider_id).map_err(|_| AginixError::Unauthorized)?;
    let mut groups = Vec::new();
    if !encoded_groups.is_empty() {
        for part in encoded_groups.split('.') {
            let bytes = decode_b64url(part).ok_or(AginixError::Unauthorized)?;
            let text = String::from_utf8(bytes).map_err(|_| AginixError::Unauthorized)?;
            if !text.is_empty() {
                groups.push(text);
            }
        }
    }
    Ok((provider_id.to_owned(), groups))
}

/// Validates an OIDC `provider_id` (`1..=64` ASCII alphanumeric/`-`/`_`, never `"github"`).
pub(crate) fn validate_oidc_provider_id(provider_id: &str) -> Result<()> {
    if provider_id.is_empty()
        || provider_id.len() > 64
        || provider_id.eq_ignore_ascii_case("github")
        || !provider_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(AginixError::InvalidRequest(
            "OIDC provider_id must be 1..=64 ASCII alphanumeric, '-', or '_' characters and cannot be \"github\""
                .into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_groups_claim_path(path: &str) -> Result<()> {
    if path.is_empty() || path.len() > 256 {
        return Err(AginixError::InvalidRequest(
            "OIDC groups_claim path must be non-empty".into(),
        ));
    }
    let segments: Vec<&str> = path.split('.').collect();
    if segments.is_empty() || segments.len() > MAX_CLAIM_PATH_SEGMENTS {
        return Err(AginixError::InvalidRequest(
            "OIDC groups_claim path has an invalid number of segments".into(),
        ));
    }
    for segment in segments {
        if segment.trim().is_empty()
            || segment.len() > 64
            || segment
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(AginixError::InvalidRequest(
                "OIDC groups_claim path contains an invalid segment".into(),
            ));
        }
    }
    Ok(())
}

fn validate_exact_allowed_hosts(hosts: &[String]) -> Result<()> {
    if hosts.is_empty()
        || hosts.iter().any(|host| {
            host.trim().is_empty()
                || host.contains('*')
                || host.bytes().any(|b| {
                    b.is_ascii_whitespace()
                        || b.is_ascii_control()
                        || matches!(b, b'/' | b'?' | b'#' | b'@')
                })
        })
    {
        return Err(AginixError::InvalidRequest(
            "OIDC allowed_hosts must contain exact non-empty hosts without wildcards".into(),
        ));
    }
    Ok(())
}

fn validate_https_allowed_url(raw_url: &str, allowed_hosts: &[String], label: &str) -> Result<Url> {
    if raw_url.trim().is_empty() || raw_url.bytes().any(|b| b.is_ascii_control()) {
        return Err(AginixError::InvalidRequest(format!(
            "{label} URL must be non-empty without control characters"
        )));
    }
    let parsed = Url::parse(raw_url.trim())
        .map_err(|_| AginixError::InvalidRequest(format!("{label} URL is invalid")))?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(AginixError::InvalidRequest(format!(
            "{label} URL must use https:// without embedded credentials or fragments"
        )));
    }
    let host = parsed
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .ok_or_else(|| AginixError::InvalidRequest(format!("{label} URL must include a host")))?;
    if !allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&host))
    {
        return Err(AginixError::InvalidRequest(format!(
            "{label} URL host is not in allowed_hosts"
        )));
    }
    Ok(parsed)
}

fn validate_oidc_redirect_uri(redirect_uri: &str, provider_id: &str) -> Result<()> {
    if redirect_uri.trim().is_empty() || redirect_uri.bytes().any(|b| b.is_ascii_control()) {
        return Err(AginixError::InvalidRequest(
            "OIDC redirect_uri must be non-empty without control characters".into(),
        ));
    }
    let parsed = Url::parse(redirect_uri.trim())
        .map_err(|_| AginixError::InvalidRequest("OIDC redirect_uri is invalid".into()))?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(AginixError::InvalidRequest(
            "OIDC redirect_uri must use https:// without credentials, query, or fragment".into(),
        ));
    }
    let expected_path = format!("/auth/oidc/{provider_id}/callback");
    if parsed.path() != expected_path {
        return Err(AginixError::InvalidRequest(format!(
            "OIDC redirect_uri path must be {expected_path}"
        )));
    }
    Ok(())
}

fn validate_parameter(value: &str, max_bytes: usize, label: &str) -> Result<()> {
    if value.trim().is_empty()
        || value.len() > max_bytes
        || value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(AginixError::InvalidRequest(format!("{label} is invalid")));
    }
    Ok(())
}

fn required_json_string(
    map: &BTreeMap<String, JsonValue>,
    field: &str,
    label: &str,
) -> Result<String> {
    map.get(field)
        .and_then(JsonValue::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::Protocol,
                format!("{label} missing required string field {field}"),
            ))
        })
}

fn decode_b64url(input: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(input.as_bytes()).ok()
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_nonzero..]
}

fn push_der_length(out: &mut Vec<u8>, len: usize) -> Result<()> {
    if len < 0x80 {
        out.push(len as u8);
        Ok(())
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
        Ok(())
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
        Ok(())
    } else {
        Err(AginixError::InvalidRequest(
            "DER element length exceeds supported bounds".into(),
        ))
    }
}

fn push_der_positive_integer(out: &mut Vec<u8>, unsigned_be: &[u8]) -> Result<()> {
    let trimmed = strip_leading_zeros(unsigned_be);
    if trimmed.is_empty() {
        return Err(AginixError::InvalidRequest(
            "RSA JWK integer component must be positive".into(),
        ));
    }
    let needs_sign_byte = (trimmed[0] & 0x80) != 0;
    let total_len = trimmed.len() + usize::from(needs_sign_byte);
    out.push(0x02);
    push_der_length(out, total_len)?;
    if needs_sign_byte {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    Ok(())
}

/// Encodes RSA `(n, e)` into ASN.1 DER PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
fn encode_rsa_public_key_der(n: &[u8], e: &[u8]) -> Result<Vec<u8>> {
    let n_trimmed = strip_leading_zeros(n);
    let e_trimmed = strip_leading_zeros(e);
    if n_trimmed.len() < MIN_RSA_MODULUS_BYTES || n_trimmed.len() > MAX_RSA_MODULUS_BYTES {
        return Err(AginixError::InvalidRequest(
            "RSA JWK modulus must be between 2048 and 8192 bits".into(),
        ));
    }
    if e_trimmed.is_empty()
        || e_trimmed.len() > 8
        || (e_trimmed[e_trimmed.len() - 1] & 1) == 0
        || (e_trimmed.len() == 1 && e_trimmed[0] < 3)
    {
        return Err(AginixError::InvalidRequest(
            "RSA JWK public exponent is invalid".into(),
        ));
    }
    let mut seq_body = Vec::with_capacity(n_trimmed.len() + e_trimmed.len() + 16);
    push_der_positive_integer(&mut seq_body, n_trimmed)?;
    push_der_positive_integer(&mut seq_body, e_trimmed)?;

    let mut der = Vec::with_capacity(seq_body.len() + 4);
    der.push(0x30);
    push_der_length(&mut der, seq_body.len())?;
    der.extend_from_slice(&seq_body);
    Ok(der)
}

/// Encodes P-256 `(x, y)` coordinates into uncompressed SEC1 point `0x04 || pad32(x) || pad32(y)`.
fn encode_ec_p256_uncompressed(x: &[u8], y: &[u8]) -> Result<[u8; 65]> {
    if x.is_empty() || x.len() > 32 || y.is_empty() || y.len() > 32 {
        return Err(AginixError::InvalidRequest(
            "EC P-256 JWK coordinates must each be 1..=32 bytes".into(),
        ));
    }
    let mut point = [0u8; 65];
    point[0] = 0x04;
    point[1 + (32 - x.len())..33].copy_from_slice(x);
    point[33 + (32 - y.len())..65].copy_from_slice(y);
    Ok(point)
}

#[allow(deprecated)] // ring 0.17 deprecated `verify_slices_are_equal` without an in-crate replacement.
pub(crate) fn constant_time_eq_bytes(left: &[u8], right: &[u8]) -> bool {
    ring::constant_time::verify_slices_are_equal(left, right).is_ok()
}

fn is_elapsed(since: SystemTime, ttl: Duration, now: SystemTime) -> bool {
    match now.duration_since(since) {
        Ok(elapsed) => elapsed >= ttl,
        // Clock moved backwards relative to cached timestamp: treat as expired/stale safely.
        Err(_) => true,
    }
}

fn form_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn map_reqwest_error(error: reqwest::Error) -> AginixError {
    if error.is_timeout() {
        AginixError::Timeout
    } else {
        AginixError::AdapterFailure(AdapterError::new(
            AdapterErrorKind::Transport,
            "OIDC HTTPS request failed",
        ))
    }
}

fn map_oidc_http_status(status: u16, label: &str) -> AginixError {
    match status {
        400 => AginixError::AdapterFailure(AdapterError::new(
            AdapterErrorKind::InvalidRequest,
            format!("{label} rejected request"),
        )),
        401 | 403 => AginixError::Unauthorized,
        429 => AginixError::AdapterFailure(AdapterError::new(
            AdapterErrorKind::RateLimited,
            format!("{label} rate limited"),
        )),
        500..=599 => AginixError::AdapterFailure(AdapterError::new(
            AdapterErrorKind::Server,
            format!("{label} returned server failure"),
        )),
        _ => AginixError::AdapterFailure(AdapterError::new(
            AdapterErrorKind::Protocol,
            format!("{label} returned unexpected status"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, OnceLock,
    };

    use base64::engine::general_purpose::STANDARD;
    use hmac::{Hmac, Mac as _};
    use ring::{
        rand::SystemRandom,
        signature::{
            EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair,
            ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_SHA256,
        },
    };
    use sha2::Sha256;

    use crate::{
        control_plane::{
            DynamicOrgMapping, DynamicPolicySnapshot, DynamicTenant, GlobalHardCeilings,
        },
        GitHubClaimMapper, HmacSessionTokenProtector, InMemoryGitHubSessionStore,
        InMemoryOidcStateStore, Sha256OAuthStateProtector,
    };

    /// Generates an ephemeral 2048-bit RSA key DER at test runtime (zero hardcoded key material).
    ///
    /// Uses PEM output rather than `-outform DER` because OpenSSL 3.0 emits PKCS#1 DER for
    /// `genpkey -outform DER` while OpenSSL 4.x emits PKCS#8 DER; decoding PEM and accepting both
    /// PKCS#8 and PKCS#1 in `parse_ephemeral_rsa_keypair` works identically across OpenSSL 1.1/3/4
    /// and LibreSSL.
    fn ephemeral_test_rsa_2048_key_der() -> &'static [u8] {
        static KEY_DER: OnceLock<Vec<u8>> = OnceLock::new();
        KEY_DER.get_or_init(|| {
            let output = std::process::Command::new("openssl")
                .args([
                    "genpkey",
                    "-algorithm",
                    "RSA",
                    "-pkeyopt",
                    "rsa_keygen_bits:2048",
                ])
                .output()
                .expect("run openssl genpkey for ephemeral RSA test key");
            assert!(
                output.status.success() && !output.stdout.is_empty(),
                "openssl genpkey failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let pem = String::from_utf8(output.stdout).expect("openssl PEM output is UTF-8");
            let mut in_block = false;
            let mut b64 = String::new();
            for line in pem.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("PRIVATE KEY-----") {
                    in_block = true;
                    continue;
                }
                if trimmed.starts_with("-----END ") && trimmed.ends_with("PRIVATE KEY-----") {
                    break;
                }
                if in_block {
                    b64.push_str(trimmed);
                }
            }
            STANDARD
                .decode(b64.as_bytes())
                .expect("decode ephemeral RSA PEM key")
        })
    }

    fn parse_ephemeral_rsa_keypair(der: &[u8]) -> RsaKeyPair {
        RsaKeyPair::from_pkcs8(der)
            .or_else(|_| RsaKeyPair::from_der(der))
            .expect("parse ephemeral RSA keypair (PKCS#8 or PKCS#1 DER)")
    }

    struct Es256Fixture {
        kid: String,
        key_pair: EcdsaKeyPair,
        jwks: JwksDocument,
    }

    impl Es256Fixture {
        fn new(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .expect("generate P-256 pkcs8");
            let key_pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                    .expect("parse P-256 keypair");
            let pub_bytes = key_pair.public_key().as_ref();
            let jwk = JwkKey::from_ec_p256_coordinates(
                Some(kid.to_owned()),
                &pub_bytes[1..33],
                &pub_bytes[33..65],
            )
            .expect("build ES256 JWK");
            Self {
                kid: kid.to_owned(),
                key_pair,
                jwks: JwksDocument { keys: vec![jwk] },
            }
        }

        fn sign_raw(&self, header_json: &str, payload_json: &str) -> String {
            let rng = SystemRandom::new();
            let header_b64 = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
            let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
            let signing_input = format!("{header_b64}.{payload_b64}");
            let sig = self
                .key_pair
                .sign(&rng, signing_input.as_bytes())
                .expect("sign ES256");
            format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        }

        fn sign_id_token(
            &self,
            iss: &str,
            aud: &str,
            nonce: &str,
            exp_offset_secs: i64,
            groups: &[&str],
        ) -> String {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("unix time")
                .as_secs() as i64;
            let exp = (now + exp_offset_secs).max(0) as u64;
            let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{}"}}"#, self.kid);
            let groups_json: Vec<String> = groups.iter().map(|g| format!(r#""{g}""#)).collect();
            let payload = format!(
                r#"{{"iss":"{iss}","sub":"user-123","aud":"{aud}","exp":{exp},"nonce":"{nonce}","groups":[{}]}}"#,
                groups_json.join(",")
            );
            self.sign_raw(&header, &payload)
        }
    }

    struct Rs256Fixture {
        kid: String,
        key_pair: RsaKeyPair,
        jwks: JwksDocument,
    }

    /// Extracts unsigned big-endian `(n, e)` from a DER-encoded PKCS#1 `RSAPublicKey`.
    fn extract_rsa_pkcs1_n_e(der: &[u8]) -> (&[u8], &[u8]) {
        fn read_tlv(input: &[u8], expected_tag: u8) -> (&[u8], &[u8]) {
            assert!(
                !input.is_empty() && input[0] == expected_tag,
                "unexpected DER tag"
            );
            let (len, rest) = if input[1] & 0x80 == 0 {
                (usize::from(input[1]), &input[2..])
            } else {
                let len_bytes = usize::from(input[1] & 0x7f);
                let mut len = 0usize;
                for &b in &input[2..2 + len_bytes] {
                    len = (len << 8) | usize::from(b);
                }
                (len, &input[2 + len_bytes..])
            };
            (&rest[..len], &rest[len..])
        }
        let (seq, trailing) = read_tlv(der, 0x30);
        assert!(trailing.is_empty(), "trailing bytes in RSAPublicKey DER");
        let (n_raw, rest) = read_tlv(seq, 0x02);
        let (e_raw, rest) = read_tlv(rest, 0x02);
        assert!(rest.is_empty(), "extra elements in RSAPublicKey DER");
        (
            n_raw.strip_prefix(&[0]).unwrap_or(n_raw),
            e_raw.strip_prefix(&[0]).unwrap_or(e_raw),
        )
    }

    impl Rs256Fixture {
        fn new(kid: &str) -> Self {
            let key_pair = parse_ephemeral_rsa_keypair(ephemeral_test_rsa_2048_key_der());
            let (n, e) = extract_rsa_pkcs1_n_e(key_pair.public_key().as_ref());
            let n_b64url = URL_SAFE_NO_PAD.encode(n);
            let e_b64url = URL_SAFE_NO_PAD.encode(e);
            // Round-trip through JWKS JSON parser to verify base64url + ASN.1 DER encoding.
            let jwks_json = format!(
                r#"{{"keys":[{{"kty":"RSA","use":"sig","alg":"RS256","kid":"{kid}","n":"{n_b64url}","e":"{e_b64url}"}}]}}"#,
            );
            let jwks = JwksDocument::parse_json(jwks_json.as_bytes()).expect("parse RSA JWKS");
            // Confirm our pure-Rust ASN.1 DER PKCS#1 RSAPublicKey matches ring's public key bytes!
            match &jwks.keys[0].material {
                JwkPublicKeyMaterial::RsaPkcs1Der(encoded_der) => {
                    assert_eq!(encoded_der.as_slice(), key_pair.public_key().as_ref());
                }
                _ => panic!("expected RSA DER key material"),
            }
            Self {
                kid: kid.to_owned(),
                key_pair,
                jwks,
            }
        }

        fn sign_id_token(&self, iss: &str, aud: &str, nonce: &str, exp: u64) -> String {
            let rng = SystemRandom::new();
            let header = format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{}"}}"#, self.kid);
            let payload = format!(
                r#"{{"iss":"{iss}","sub":"rsa-user-7","aud":"{aud}","exp":{exp},"nonce":"{nonce}","groups":"single-group"}}"#
            );
            let header_b64 = URL_SAFE_NO_PAD.encode(header.as_bytes());
            let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
            let signing_input = format!("{header_b64}.{payload_b64}");
            let mut sig = vec![0u8; self.key_pair.public().modulus_len()];
            self.key_pair
                .sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
                .expect("sign RS256");
            format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&sig))
        }
    }

    struct EdDsaFixture {
        kid: String,
        key_pair: Ed25519KeyPair,
        jwks: JwksDocument,
    }

    impl EdDsaFixture {
        fn new(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate Ed25519 pkcs8");
            let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse Ed25519");
            let jwks_json = format!(
                r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","use":"sig","alg":"EdDSA","kid":"{kid}","x":"{}"}}]}}"#,
                URL_SAFE_NO_PAD.encode(key_pair.public_key().as_ref()),
            );
            let jwks = JwksDocument::parse_json(jwks_json.as_bytes()).expect("parse EdDSA JWKS");
            Self {
                kid: kid.to_owned(),
                key_pair,
                jwks,
            }
        }

        fn sign_id_token(&self, iss: &str, aud: &str, nonce: &str, exp: u64) -> String {
            let header = format!(r#"{{"alg":"EdDSA","typ":"JWT","kid":"{}"}}"#, self.kid);
            let payload = format!(
                r#"{{"iss":"{iss}","sub":"ed-user-1","aud":["{aud}","other-aud"],"azp":"{aud}","exp":{exp},"nonce":"{nonce}","org":{{"teams":["platform","sec"]}}}}"#
            );
            let header_b64 = URL_SAFE_NO_PAD.encode(header.as_bytes());
            let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
            let signing_input = format!("{header_b64}.{payload_b64}");
            let sig = self.key_pair.sign(signing_input.as_bytes());
            format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        }
    }

    struct StaticSecretProvider(String);

    impl GitHubSecretProvider for StaticSecretProvider {
        fn resolve(&self, _secret_ref: &str) -> Result<String> {
            Ok(self.0.clone())
        }
    }

    struct FakeOidcTransport {
        discovery: OidcDiscoveryDocument,
        jwks_responses: Mutex<Vec<JwksDocument>>,
        id_token: Mutex<String>,
        jwks_fetch_count: AtomicUsize,
    }

    impl OidcTransport for FakeOidcTransport {
        fn fetch_discovery<'a>(
            &'a self,
            _discovery_url: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<OidcDiscoveryDocument>> {
            let doc = self.discovery.clone();
            Box::pin(async move { Ok(doc) })
        }

        fn fetch_jwks<'a>(
            &'a self,
            _jwks_uri: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<JwksDocument>> {
            self.jwks_fetch_count.fetch_add(1, Ordering::SeqCst);
            let doc = {
                let mut list = self.jwks_responses.lock().expect("jwks lock");
                if list.len() > 1 {
                    list.remove(0)
                } else {
                    list.first().cloned().unwrap_or_default()
                }
            };
            Box::pin(async move { Ok(doc) })
        }

        fn exchange_code<'a>(
            &'a self,
            _request: &'a OidcTokenRequest,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<OidcTokenResponse>> {
            let token = self.id_token.lock().expect("token lock").clone();
            Box::pin(async move { OidcTokenResponse::from_verified_transport(token, None) })
        }
    }

    fn test_policy_store(mappings: Vec<DynamicOrgMapping>) -> DynamicPolicyStore {
        let store = DynamicPolicyStore::new(
            GlobalHardCeilings {
                max_iterations: 4,
                max_tasks: 8,
                max_candidates: 64,
                max_limit: 20,
                quota_window_secs: 60,
                quota_max_requests: 100,
                quota_max_active: 10,
                require_grounding: true,
            },
            BTreeMap::new(),
            GitHubClaimMapper::new(Vec::new(), "v1").expect("empty seed mapper"),
            "v1",
        );
        let tenants = mappings
            .iter()
            .map(|m| DynamicTenant {
                tenant_id: m.tenant_id.clone(),
                display_name: m.tenant_id.clone(),
                status: "active".into(),
                revision: 1,
            })
            .collect();
        store
            .apply_snapshot(DynamicPolicySnapshot {
                revision: 1,
                tenants,
                org_mappings: mappings,
                ..Default::default()
            })
            .expect("apply snapshot");
        store
    }

    #[test]
    fn oidc_verifier_accepts_rs256_es256_eddsa_and_rejects_alg_confusion_and_bad_claims() {
        let now = SystemTime::now();
        let future_exp = now.duration_since(UNIX_EPOCH).expect("unix").as_secs() + 300;

        // 1. Valid ES256
        let es = Es256Fixture::new("es-k1");
        let valid_es = es.sign_id_token(
            "https://idp.example.test",
            "client-1",
            "nonce-ok",
            300,
            &["eng"],
        );
        let claims = verify_id_token(
            &valid_es,
            &es.jwks,
            "https://idp.example.test",
            "client-1",
            "nonce-ok",
            now,
        )
        .expect("valid ES256 id_token must verify");
        assert_eq!(extract_groups_claim(&claims, "groups"), vec!["eng"]);

        // 2. Valid RS256 (with single-string groups_claim)
        let rs = Rs256Fixture::new("rs-k1");
        let valid_rs = rs.sign_id_token(
            "https://idp.example.test",
            "client-1",
            "nonce-rs",
            future_exp,
        );
        let rs_claims = verify_id_token(
            &valid_rs,
            &rs.jwks,
            "https://idp.example.test",
            "client-1",
            "nonce-rs",
            now,
        )
        .expect("valid RS256 id_token must verify");
        assert_eq!(rs_claims.sub, "rsa-user-7");
        assert_eq!(
            extract_groups_claim(&rs_claims, "groups"),
            vec!["single-group"]
        );

        // 3. Valid EdDSA (with multi-aud + azp + nested dot-path groups_claim)
        let ed = EdDsaFixture::new("ed-k1");
        let valid_ed = ed.sign_id_token(
            "https://idp.example.test",
            "client-1",
            "nonce-ed",
            future_exp,
        );
        let ed_claims = verify_id_token(
            &valid_ed,
            &ed.jwks,
            "https://idp.example.test",
            "client-1",
            "nonce-ed",
            now,
        )
        .expect("valid EdDSA id_token must verify");
        assert_eq!(
            extract_groups_claim(&ed_claims, "org.teams"),
            vec!["platform", "sec"]
        );

        // 4. Reject alg: none
        let none_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(
            format!(
                r#"{{"iss":"https://idp.example.test","sub":"u1","aud":"client-1","exp":{future_exp},"nonce":"nonce-ok"}}"#
            )
            .as_bytes(),
        );
        let alg_none = format!("{none_header}.{payload}.sig");
        assert_eq!(
            verify_id_token(
                &alg_none,
                &es.jwks,
                "https://idp.example.test",
                "client-1",
                "nonce-ok",
                now
            ),
            Err(AginixError::Unauthorized)
        );

        // 5. Reject alg: HS256 confusion even if HMAC-signed with the public key bytes
        let hs_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT","kid":"es-k1"}"#);
        let hs_input = format!("{hs_header}.{payload}");
        let mut mac =
            Hmac::<Sha256>::new_from_slice(es.key_pair.public_key().as_ref()).expect("hmac init");
        mac.update(hs_input.as_bytes());
        let hs_token = format!(
            "{hs_input}.{}",
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        );
        assert_eq!(
            verify_id_token(
                &hs_token,
                &es.jwks,
                "https://idp.example.test",
                "client-1",
                "nonce-ok",
                now
            ),
            Err(AginixError::Unauthorized)
        );

        // 6. Reject tampered signature
        let mut tampered_parts: Vec<&str> = valid_es.split('.').collect();
        let mut sig_bytes = decode_b64url(tampered_parts[2]).expect("sig");
        sig_bytes[0] ^= 0xff;
        let bad_sig = URL_SAFE_NO_PAD.encode(&sig_bytes);
        tampered_parts[2] = &bad_sig;
        let tampered = tampered_parts.join(".");
        assert_eq!(
            verify_id_token(
                &tampered,
                &es.jwks,
                "https://idp.example.test",
                "client-1",
                "nonce-ok",
                now
            ),
            Err(AginixError::Unauthorized)
        );

        // 7. Reject wrong nonce, wrong iss, wrong aud, expired exp, future nbf, missing azp on multi-aud
        assert_eq!(
            verify_id_token(
                &valid_es,
                &es.jwks,
                "https://idp.example.test",
                "client-1",
                "nonce-wrong",
                now
            ),
            Err(AginixError::Unauthorized)
        );
        assert_eq!(
            verify_id_token(
                &valid_es,
                &es.jwks,
                "https://other.example.test",
                "client-1",
                "nonce-ok",
                now
            ),
            Err(AginixError::Unauthorized)
        );
        assert_eq!(
            verify_id_token(
                &valid_es,
                &es.jwks,
                "https://idp.example.test",
                "other-client",
                "nonce-ok",
                now
            ),
            Err(AginixError::Unauthorized)
        );
        let expired = es.sign_id_token(
            "https://idp.example.test",
            "client-1",
            "nonce-ok",
            -120,
            &["eng"],
        );
        assert_eq!(
            verify_id_token(
                &expired,
                &es.jwks,
                "https://idp.example.test",
                "client-1",
                "nonce-ok",
                now
            ),
            Err(AginixError::Unauthorized)
        );

        let multi_aud_no_azp = es.sign_raw(
            r#"{"alg":"ES256","kid":"es-k1"}"#,
            &format!(
                r#"{{"iss":"https://idp.example.test","sub":"u1","aud":["client-1","other"],"exp":{future_exp},"nonce":"nonce-ok"}}"#
            ),
        );
        assert_eq!(
            verify_id_token(
                &multi_aud_no_azp,
                &es.jwks,
                "https://idp.example.test",
                "client-1",
                "nonce-ok",
                now
            ),
            Err(AginixError::Unauthorized)
        );
    }

    #[tokio::test]
    async fn oidc_flow_rate_limits_unknown_kid_refresh_and_merges_or_selects_tenants() {
        let now = SystemTime::now();
        let old_es = Es256Fixture::new("old-kid");
        let new_es = Es256Fixture::new("new-kid");

        let config = OidcProviderConfig::new(
            "okta",
            "Okta SSO",
            "https://idp.example.test",
            "https://idp.example.test/.well-known/openid-configuration",
            vec!["idp.example.test".into()],
            "client-1",
            "env:OIDC_SECRET",
            "https://aginix.example.test/auth/oidc/okta/callback",
        );
        let discovery = OidcDiscoveryDocument {
            issuer: "https://idp.example.test".into(),
            authorization_endpoint: "https://idp.example.test/oauth2/authorize".into(),
            token_endpoint: "https://idp.example.test/oauth2/token".into(),
            jwks_uri: "https://idp.example.test/oauth2/jwks".into(),
        };
        let transport = Arc::new(FakeOidcTransport {
            discovery,
            jwks_responses: Mutex::new(vec![old_es.jwks.clone(), new_es.jwks.clone()]),
            id_token: Mutex::new(String::new()),
            jwks_fetch_count: AtomicUsize::new(0),
        });
        struct SharedTransport(Arc<FakeOidcTransport>);
        impl OidcTransport for SharedTransport {
            fn fetch_discovery<'a>(
                &'a self,
                url: &'a str,
                t: Duration,
            ) -> BoxFuture<'a, Result<OidcDiscoveryDocument>> {
                self.0.fetch_discovery(url, t)
            }
            fn fetch_jwks<'a>(
                &'a self,
                url: &'a str,
                t: Duration,
            ) -> BoxFuture<'a, Result<JwksDocument>> {
                self.0.fetch_jwks(url, t)
            }
            fn exchange_code<'a>(
                &'a self,
                req: &'a OidcTokenRequest,
                t: Duration,
            ) -> BoxFuture<'a, Result<OidcTokenResponse>> {
                self.0.exchange_code(req, t)
            }
        }

        let states = InMemoryOidcStateStore::default();
        let flow = OidcAuthFlow::new(
            config,
            SharedTransport(Arc::clone(&transport)),
            StaticSecretProvider("super-secret-oidc-value".into()),
            states,
            Sha256OAuthStateProtector::new([7u8; 32]),
            Duration::from_secs(5),
        )
        .expect("build flow");

        let sessions = InMemoryGitHubSessionStore::new(
            HmacSessionTokenProtector::new([9u8; 32]),
            Duration::from_secs(3600),
        )
        .expect("sessions");
        let policy_store = test_policy_store(vec![
            DynamicOrgMapping {
                provider: "okta".into(),
                organization: "eng".into(),
                tenant_id: "tenant-a".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
                enabled: true,
            },
            DynamicOrgMapping {
                provider: "okta".into(),
                organization: "admin".into(),
                tenant_id: "tenant-a".into(),
                permissions: vec!["policy:read".into()],
                data_scopes: vec!["internal".into()],
                enabled: true,
            },
            DynamicOrgMapping {
                provider: "okta".into(),
                organization: "ops".into(),
                tenant_id: "tenant-b".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["ops".into()],
                enabled: true,
            },
        ]);

        // Prime cache with old_es at t0, then immediately attempt unknown kid at t0 + 5s -> rate limited!
        let url1 = flow
            .start_login("st-1", "ver-1", "nonce-1", "bind-1", now)
            .await
            .expect("start 1");
        assert!(url1.contains("code_challenge_method=S256"));
        assert!(url1.contains("nonce=nonce-1"));
        *transport.id_token.lock().expect("tok") = old_es.sign_id_token(
            "https://idp.example.test",
            "client-1",
            "nonce-1",
            300,
            &["eng", "admin"],
        );
        let outcome = flow
            .exchange_callback_with_tenant_selection(
                &OidcCallback {
                    provider_id: "okta".into(),
                    state: "st-1".into(),
                    session_binding: "bind-1".into(),
                    code: "code-1".into(),
                },
                &policy_store,
                &sessions,
                now,
            )
            .await
            .expect("first login merges same-tenant permissions");
        match outcome {
            OidcCallbackOutcome::Session { identity, .. } => {
                assert_eq!(identity.tenant_id(), "tenant-a");
                assert_eq!(identity.permissions(), &["search:read", "policy:read"]);
                assert_eq!(identity.data_scopes(), &["docs", "internal"]);
            }
            _ => panic!("expected merged single-tenant session"),
        }
        assert_eq!(transport.jwks_fetch_count.load(Ordering::SeqCst), 1);

        // Within 30s cooldown: unknown kid MUST NOT trigger refresh
        let t_within_cooldown = now + Duration::from_secs(5);
        flow.start_login("st-2", "ver-2", "nonce-2", "bind-2", t_within_cooldown)
            .await
            .expect("start 2");
        *transport.id_token.lock().expect("tok") = new_es.sign_id_token(
            "https://idp.example.test",
            "client-1",
            "nonce-2",
            300,
            &["eng"],
        );
        let err = flow
            .exchange_callback_with_tenant_selection(
                &OidcCallback {
                    provider_id: "okta".into(),
                    state: "st-2".into(),
                    session_binding: "bind-2".into(),
                    code: "code-2".into(),
                },
                &policy_store,
                &sessions,
                t_within_cooldown,
            )
            .await
            .expect_err("unknown kid inside cooldown must fail without hammering JWKS");
        assert_eq!(err, AginixError::Unauthorized);
        assert_eq!(transport.jwks_fetch_count.load(Ordering::SeqCst), 1);

        // After 31s cooldown: unknown kid triggers one refresh and succeeds with multi-tenant selection!
        let t_after_cooldown = now + Duration::from_secs(31);
        flow.start_login("st-3", "ver-3", "nonce-3", "bind-3", t_after_cooldown)
            .await
            .expect("start 3");
        *transport.id_token.lock().expect("tok") = new_es.sign_id_token(
            "https://idp.example.test",
            "client-1",
            "nonce-3",
            300,
            &["eng", "ops"],
        );
        let outcome = flow
            .exchange_callback_with_tenant_selection(
                &OidcCallback {
                    provider_id: "okta".into(),
                    state: "st-3".into(),
                    session_binding: "bind-3".into(),
                    code: "code-3".into(),
                },
                &policy_store,
                &sessions,
                t_after_cooldown,
            )
            .await
            .expect("rotated key succeeds after cooldown");
        match outcome {
            OidcCallbackOutcome::TenantSelectionRequired { candidates, .. } => {
                assert_eq!(candidates.len(), 2);
            }
            _ => panic!("expected multi-tenant selection"),
        }
        assert_eq!(transport.jwks_fetch_count.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn oidc_debug_redacts_all_sensitive_fields() {
        let cfg = OidcProviderConfig::new(
            "okta",
            "Okta",
            "https://idp.example.test",
            "https://idp.example.test/.well-known/openid-configuration",
            vec!["idp.example.test".into()],
            "client-1",
            "env:TOP_SECRET_REF",
            "https://aginix.example.test/auth/oidc/okta/callback",
        );
        assert!(!format!("{cfg:?}").contains("TOP_SECRET_REF"));

        let req = OidcTokenRequest {
            token_endpoint: "https://idp.example.test/token".into(),
            client_id: "client-1".into(),
            client_secret: "plain-client-secret-999".into(),
            code: "auth-code-888".into(),
            redirect_uri: "https://aginix.example.test/auth/oidc/okta/callback".into(),
            code_verifier: "pkce-verifier-777".into(),
        };
        let req_dbg = format!("{req:?}");
        assert!(!req_dbg.contains("plain-client-secret-999"));
        assert!(!req_dbg.contains("auth-code-888"));
        assert!(!req_dbg.contains("pkce-verifier-777"));

        let resp = OidcTokenResponse::from_verified_transport(
            "header.payload.signature-secret-666",
            Some("access-token-555".into()),
        )
        .expect("token resp");
        let resp_dbg = format!("{resp:?}");
        assert!(!resp_dbg.contains("signature-secret-666"));
        assert!(!resp_dbg.contains("access-token-555"));

        let cb = OidcCallback {
            provider_id: "okta".into(),
            state: "state-secret-444".into(),
            session_binding: "binding-secret-333".into(),
            code: "code-secret-222".into(),
        };
        let cb_dbg = format!("{cb:?}");
        assert!(!cb_dbg.contains("state-secret-444"));
        assert!(!cb_dbg.contains("binding-secret-333"));
        assert!(!cb_dbg.contains("code-secret-222"));

        let identity_a = AuthenticatedIdentity::new(
            "oidc:okta:pii-subject-111",
            "tenant-a",
            vec!["search:read".into()],
            vec!["docs".into()],
            "oidc:okta",
            "v1",
        )
        .expect("identity a");
        let identity_b = AuthenticatedIdentity::new(
            "oidc:okta:pii-subject-111",
            "tenant-b",
            vec!["search:read".into()],
            vec!["docs".into()],
            "oidc:okta",
            "v1",
        )
        .expect("identity b");

        let session_outcome = OidcCallbackOutcome::Session {
            credential: GitHubSessionCredential::new("session-cred-secret-000".into())
                .expect("session cred"),
            identity: identity_a.clone(),
        };
        let session_dbg = format!("{session_outcome:?}");
        assert!(session_dbg.contains("OidcCallbackOutcome::Session"));
        assert!(session_dbg.contains("<redacted>"));
        assert!(session_dbg.contains("tenant-a"));
        assert!(!session_dbg.contains("session-cred-secret-000"));
        assert!(!session_dbg.contains("pii-subject-111"));

        let selection_outcome = OidcCallbackOutcome::TenantSelectionRequired {
            selection_token: "selection-token-secret-999".into(),
            candidates: vec![identity_a, identity_b],
            expires_in_secs: 180,
        };
        let selection_dbg = format!("{selection_outcome:?}");
        assert!(selection_dbg.contains("OidcCallbackOutcome::TenantSelectionRequired"));
        assert!(selection_dbg.contains("<redacted>"));
        assert!(selection_dbg.contains("tenant-a"));
        assert!(selection_dbg.contains("tenant-b"));
        assert!(!selection_dbg.contains("selection-token-secret-999"));
        assert!(!selection_dbg.contains("pii-subject-111"));
    }

    #[test]
    fn oidc_verifier_rejects_future_nbf_bad_azp_missing_claims_weak_rsa_and_malformed_jwk_types() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let exp = 1_700_000_300u64;
        let es = Es256Fixture::new("es-neg");
        let header = r#"{"alg":"ES256","kid":"es-neg","typ":"JWT"}"#;

        // 1. Future nbf beyond clock skew (60s) must fail; within skew succeeds.
        let future_nbf_tok = es.sign_raw(
            header,
            &format!(
                r#"{{"iss":"https://idp.example.internal","sub":"u1","aud":"client-1","exp":{exp},"nbf":{},"nonce":"nonce-1"}}"#,
                1_700_000_000 + 61
            ),
        );
        assert_eq!(
            verify_id_token(
                &future_nbf_tok,
                &es.jwks,
                "https://idp.example.internal",
                "client-1",
                "nonce-1",
                now,
            ),
            Err(AginixError::Unauthorized)
        );
        let within_skew_nbf_tok = es.sign_raw(
            header,
            &format!(
                r#"{{"iss":"https://idp.example.internal","sub":"u1","aud":"client-1","exp":{exp},"nbf":{},"nonce":"nonce-1"}}"#,
                1_700_000_000 + 30
            ),
        );
        assert!(verify_id_token(
            &within_skew_nbf_tok,
            &es.jwks,
            "https://idp.example.internal",
            "client-1",
            "nonce-1",
            now,
        )
        .is_ok());

        // 2. Multi-aud requires matching azp; wrong azp or missing azp must fail.
        let wrong_azp_tok = es.sign_raw(
            header,
            &format!(
                r#"{{"iss":"https://idp.example.internal","sub":"u1","aud":["client-1","other-app"],"azp":"other-app","exp":{exp},"nonce":"nonce-1"}}"#
            ),
        );
        assert_eq!(
            verify_id_token(
                &wrong_azp_tok,
                &es.jwks,
                "https://idp.example.internal",
                "client-1",
                "nonce-1",
                now,
            ),
            Err(AginixError::Unauthorized)
        );
        let missing_azp_tok = es.sign_raw(
            header,
            &format!(
                r#"{{"iss":"https://idp.example.internal","sub":"u1","aud":["client-1","other-app"],"exp":{exp},"nonce":"nonce-1"}}"#
            ),
        );
        assert_eq!(
            verify_id_token(
                &missing_azp_tok,
                &es.jwks,
                "https://idp.example.internal",
                "client-1",
                "nonce-1",
                now,
            ),
            Err(AginixError::Unauthorized)
        );
        let matching_azp_tok = es.sign_raw(
            header,
            &format!(
                r#"{{"iss":"https://idp.example.internal","sub":"u1","aud":["client-1","other-app"],"azp":"client-1","exp":{exp},"nonce":"nonce-1"}}"#
            ),
        );
        assert!(verify_id_token(
            &matching_azp_tok,
            &es.jwks,
            "https://idp.example.internal",
            "client-1",
            "nonce-1",
            now,
        )
        .is_ok());

        // 3. Missing nonce, exp, or sub must fail closed.
        let missing_nonce = es.sign_raw(
            header,
            &format!(
                r#"{{"iss":"https://idp.example.internal","sub":"u1","aud":"client-1","exp":{exp}}}"#
            ),
        );
        assert_eq!(
            verify_id_token(
                &missing_nonce,
                &es.jwks,
                "https://idp.example.internal",
                "client-1",
                "nonce-1",
                now,
            ),
            Err(AginixError::Unauthorized)
        );
        let missing_exp = es.sign_raw(
            header,
            r#"{"iss":"https://idp.example.internal","sub":"u1","aud":"client-1","nonce":"nonce-1"}"#,
        );
        assert_eq!(
            verify_id_token(
                &missing_exp,
                &es.jwks,
                "https://idp.example.internal",
                "client-1",
                "nonce-1",
                now,
            ),
            Err(AginixError::Unauthorized)
        );
        let missing_sub = es.sign_raw(
            header,
            &format!(
                r#"{{"iss":"https://idp.example.internal","aud":"client-1","exp":{exp},"nonce":"nonce-1"}}"#
            ),
        );
        assert_eq!(
            verify_id_token(
                &missing_sub,
                &es.jwks,
                "https://idp.example.internal",
                "client-1",
                "nonce-1",
                now,
            ),
            Err(AginixError::Unauthorized)
        );

        // 4. RSA modulus < 2048 bits (e.g. 1024-bit = 128 bytes) must be rejected.
        let mut weak_n = vec![0xA5u8; 128];
        weak_n[0] = 0xC1;
        let weak_n_b64 = URL_SAFE_NO_PAD.encode(&weak_n);
        let e_b64 = URL_SAFE_NO_PAD.encode([0x01u8, 0x00, 0x01]);
        let weak_jwks_json = format!(
            r#"{{"keys":[{{"kty":"RSA","kid":"weak-rsa","alg":"RS256","use":"sig","n":"{weak_n_b64}","e":"{e_b64}"}}]}}"#
        );
        let parsed_weak = JwksDocument::parse_json(weak_jwks_json.as_bytes()).expect("parse jwks");
        assert!(
            parsed_weak.keys.is_empty(),
            "RSA JWK with < 2048-bit modulus must be rejected"
        );

        // 5. Malformed JWK field types for "use", "key_ops", and "alg" must be rejected.
        let ed_x = URL_SAFE_NO_PAD.encode([7u8; 32]);
        for bad_jwk in [
            format!(
                r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","use":123,"x":"{ed_x}"}}]}}"#
            ),
            format!(
                r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k2","key_ops":"verify","x":"{ed_x}"}}]}}"#
            ),
            format!(
                r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k3","key_ops":["verify",42],"x":"{ed_x}"}}]}}"#
            ),
            format!(
                r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k4","alg":256,"x":"{ed_x}"}}]}}"#
            ),
        ] {
            let doc = JwksDocument::parse_json(bad_jwk.as_bytes()).expect("parse jwks");
            assert!(
                doc.keys.is_empty(),
                "JWK with non-string/non-array metadata must be rejected: {bad_jwk}"
            );
        }
    }

    #[test]
    fn discovery_validation_blocks_ssrf_non_https_issuer_mismatch_and_trims_authorize_url() {
        let cfg = OidcProviderConfig::new(
            "okta",
            "Okta SSO",
            "https://idp.example.internal",
            "https://idp.example.internal/.well-known/openid-configuration",
            vec!["idp.example.internal".into()],
            "client-1",
            "env:OIDC_SECRET",
            "https://search.example.com/auth/oidc/okta/callback",
        );
        cfg.validate().expect("valid config");

        let valid_doc = OidcDiscoveryDocument {
            issuer: "https://idp.example.internal".into(),
            authorization_endpoint: "https://idp.example.internal/authorize".into(),
            token_endpoint: "https://idp.example.internal/token".into(),
            jwks_uri: "https://idp.example.internal/jwks".into(),
        };
        assert!(valid_doc.validate_against(&cfg).is_ok());

        // Issuer mismatch
        let bad_issuer = OidcDiscoveryDocument {
            issuer: "https://evil.example.internal".into(),
            ..valid_doc.clone()
        };
        assert!(bad_issuer.validate_against(&cfg).is_err());

        // SSRF: token_endpoint or jwks_uri pointing outside allowed_hosts
        let ssrf_token = OidcDiscoveryDocument {
            token_endpoint: "https://169.254.169.254/latest/meta-data".into(),
            ..valid_doc.clone()
        };
        assert!(ssrf_token.validate_against(&cfg).is_err());

        let ssrf_jwks = OidcDiscoveryDocument {
            jwks_uri: "https://attacker.example.com/jwks".into(),
            ..valid_doc.clone()
        };
        assert!(ssrf_jwks.validate_against(&cfg).is_err());

        // Non-HTTPS endpoint
        let non_https = OidcDiscoveryDocument {
            authorization_endpoint: "http://idp.example.internal/authorize".into(),
            ..valid_doc
        };
        assert!(non_https.validate_against(&cfg).is_err());

        // Trimmed authorization_endpoint in authorization_url
        let auth_url = cfg
            .authorization_url(
                "  https://idp.example.internal/authorize  ",
                "state-123",
                "nonce-123",
                "challenge-123",
            )
            .expect("trimmed authorization url");
        assert!(auth_url.starts_with("https://idp.example.internal/authorize?response_type=code"));
    }

    #[tokio::test]
    async fn oidc_session_marker_stores_only_matched_groups_and_bounds_16kib_overflow() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let es = Es256Fixture::new("es-overflow");
        let cfg = OidcProviderConfig::new(
            "okta",
            "Okta SSO",
            "https://idp.example.internal",
            "https://idp.example.internal/.well-known/openid-configuration",
            vec!["idp.example.internal".into()],
            "client-1",
            "env:OIDC_SECRET",
            "https://search.example.com/auth/oidc/okta/callback",
        );
        let transport = FakeOidcTransport {
            discovery: OidcDiscoveryDocument {
                issuer: "https://idp.example.internal".into(),
                authorization_endpoint: "https://idp.example.internal/authorize".into(),
                token_endpoint: "https://idp.example.internal/token".into(),
                jwks_uri: "https://idp.example.internal/jwks".into(),
            },
            jwks_responses: Mutex::new(vec![es.jwks.clone()]),
            id_token: Mutex::new(String::new()),
            jwks_fetch_count: AtomicUsize::new(0),
        };
        let flow = OidcAuthFlow::new(
            cfg,
            transport,
            StaticSecretProvider("secret".into()),
            InMemoryOidcStateStore::default(),
            Sha256OAuthStateProtector::new([9u8; 32]),
            Duration::from_secs(5),
        )
        .expect("flow");
        let sessions = InMemoryGitHubSessionStore::new(
            HmacSessionTokenProtector::new([3u8; 32]),
            Duration::from_secs(3600),
        )
        .expect("sessions");
        let policy_store = test_policy_store(vec![DynamicOrgMapping {
            provider: "okta".into(),
            organization: "eng-matched".into(),
            tenant_id: "tenant-a".into(),
            permissions: vec!["search:read".into()],
            data_scopes: vec!["docs".into()],
            enabled: true,
        }]);

        // Simulate an enterprise user with 200 huge unmapped groups (~30 KiB raw, > 40 KiB b64)
        // plus 1 matched group: must succeed and only store the matched group in the session marker.
        let mut groups: Vec<String> = (0..200)
            .map(|i| format!("unmapped-enterprise-group-{i:04}-{}", "x".repeat(120)))
            .collect();
        groups.push("eng-matched".into());
        let verified = OidcVerifiedCallback {
            provider_id: "okta".into(),
            sub: "user-large-groups".into(),
            subject_id: "oidc:okta:user-large-groups".into(),
            groups,
        };
        let outcome = flow
            .issue_from_verified(&verified, &policy_store, &sessions, now)
            .await
            .expect("large unmapped groups must not overflow session marker");
        let OidcCallbackOutcome::Session { credential, .. } = outcome else {
            panic!("expected single-tenant session");
        };
        let stored = sessions
            .github_token(credential.as_str(), now)
            .await
            .expect("stored marker");
        let (provider_id, decoded_groups) =
            decode_oidc_session_token(stored.as_str()).expect("decode marker");
        assert_eq!(provider_id, "okta");
        assert_eq!(decoded_groups, vec!["eng-matched".to_owned()]);

        // Even if someone directly encodes hundreds of huge groups, encode_oidc_session_token
        // stays safely <= 16 KiB and never fails with Unauthorized.
        let huge_matched: Vec<String> = (0..200)
            .map(|i| format!("matched-group-{i:04}-{}", "y".repeat(120)))
            .collect();
        let bounded =
            encode_oidc_session_token("okta", &huge_matched).expect("bounded marker encoding");
        assert!(bounded.as_str().len() <= MAX_OIDC_SESSION_MARKER_BYTES);
        let (p, decoded_bounded) =
            decode_oidc_session_token(bounded.as_str()).expect("bounded marker decodes cleanly");
        assert_eq!(p, "okta");
        assert!(!decoded_bounded.is_empty());
        assert!(decoded_bounded.len() < huge_matched.len());
    }
}
