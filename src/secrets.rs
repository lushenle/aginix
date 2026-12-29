//! Secret reference parsing and environment/file secret resolution.

use std::{
    collections::BTreeMap, env::VarError, fmt, fs::File, io::Read as _, path::PathBuf, sync::Arc,
};

use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};

use crate::{
    AginixError, GitHubSecretProvider, OpenAiCredentialProvider, RedisSecretProvider, Result,
    SearchCredentialProvider,
};

const MAX_ENV_VAR_BYTES: usize = 256;
const MAX_FILE_PATH_BYTES: usize = 4096;
const MAX_SECRET_BYTES: usize = 16 * 1024;
const MAX_SECRET_FILE_BYTES: u64 = MAX_SECRET_BYTES as u64;

/// Validated secret reference restricted to explicit `env:` or `file:` sources.
///
/// Plaintext secret values are rejected at parse time so callers cannot accidentally embed raw
/// credentials in configuration fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretRef {
    /// Environment variable reference (`env:<VAR>`).
    Env(String),
    /// Filesystem path reference (`file:<PATH>`).
    File(PathBuf),
}

impl SecretRef {
    /// Parses a secret reference requiring an explicit `env:` or `file:` prefix.
    pub fn parse(raw: &str) -> Result<Self> {
        if let Some(var) = raw.strip_prefix("env:") {
            validate_env_var_name(var)?;
            return Ok(Self::Env(var.to_owned()));
        }

        if let Some(path_raw) = raw.strip_prefix("file:") {
            let trimmed = validate_file_path_str(path_raw)?;
            return Ok(Self::File(PathBuf::from(trimmed)));
        }

        Err(AginixError::InvalidRequest(
            "secret reference must use an `env:` or `file:` prefix".to_owned(),
        ))
    }

    /// Returns the canonical string form (`env:<VAR>` or `file:<PATH>`).
    pub fn as_canonical_string(&self) -> String {
        match self {
            Self::Env(var) => format!("env:{var}"),
            Self::File(path) => format!("file:{}", path.to_string_lossy()),
        }
    }
}

/// Resolves `env:` and `file:` secret references with bounded reads and redacted diagnostics.
#[derive(Clone, Default)]
pub struct EnvFileSecretProvider {
    env_overrides: Arc<BTreeMap<String, String>>,
}

impl EnvFileSecretProvider {
    /// Creates a secret provider reading from process environment variables and the filesystem.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a secret provider with in-memory environment overrides checked before `std::env::var`.
    pub fn with_env_overrides<I, K, V>(overrides: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let map = overrides
            .into_iter()
            .map(|(key, value)| (key.into(), value.into()))
            .collect();
        Self {
            env_overrides: Arc::new(map),
        }
    }

    /// Resolves a parsed secret reference to its trimmed UTF-8 secret value.
    pub fn resolve(&self, reference: &SecretRef) -> Result<String> {
        match reference {
            SecretRef::Env(var) => self.resolve_env(var),
            SecretRef::File(path) => resolve_file(path),
        }
    }

    /// Parses a raw secret reference string and resolves its secret value.
    pub fn resolve_ref(&self, raw: &str) -> Result<String> {
        let parsed = SecretRef::parse(raw)?;
        self.resolve(&parsed)
    }

    /// Resolves a parsed secret reference and decodes it as a 32-byte key (64-char hex or base64).
    pub fn resolve_key_32(&self, reference: &SecretRef) -> Result<[u8; 32]> {
        let secret = self.resolve(reference)?;
        decode_key_32(&secret)
    }

    /// Parses a raw secret reference string and decodes its secret as a 32-byte key.
    pub fn resolve_key_32_ref(&self, raw: &str) -> Result<[u8; 32]> {
        let parsed = SecretRef::parse(raw)?;
        self.resolve_key_32(&parsed)
    }

    fn resolve_env(&self, var: &str) -> Result<String> {
        validate_env_var_name(var)?;

        if let Some(value) = self.env_overrides.get(var) {
            return validate_and_trim_secret(value);
        }

        match std::env::var(var) {
            Ok(value) => validate_and_trim_secret(&value),
            Err(VarError::NotPresent) => Err(AginixError::Component(
                "environment secret is not set".to_owned(),
            )),
            Err(VarError::NotUnicode(_)) => Err(AginixError::Component(
                "environment secret is not valid UTF-8".to_owned(),
            )),
        }
    }
}

impl fmt::Debug for EnvFileSecretProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnvFileSecretProvider")
            .field("env_override_count", &self.env_overrides.len())
            .finish()
    }
}

impl SearchCredentialProvider for EnvFileSecretProvider {
    fn resolve(&self, secret_ref: &str) -> Result<String> {
        self.resolve_ref(secret_ref)
    }
}

impl OpenAiCredentialProvider for EnvFileSecretProvider {
    fn resolve(&self, secret_ref: &str) -> Result<String> {
        self.resolve_ref(secret_ref)
    }
}

impl RedisSecretProvider for EnvFileSecretProvider {
    fn resolve(&self, secret_ref: &str) -> Result<String> {
        self.resolve_ref(secret_ref)
    }
}

impl GitHubSecretProvider for EnvFileSecretProvider {
    fn resolve(&self, secret_ref: &str) -> Result<String> {
        self.resolve_ref(secret_ref)
    }
}

fn validate_env_var_name(var: &str) -> Result<()> {
    let bytes = var.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(AginixError::InvalidRequest(
            "environment secret variable name must not be empty".to_owned(),
        ));
    };
    if bytes.len() > MAX_ENV_VAR_BYTES
        || first.is_ascii_digit()
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        return Err(AginixError::InvalidRequest(
            "invalid environment secret variable name".to_owned(),
        ));
    }
    Ok(())
}

fn validate_file_path_str(path_raw: &str) -> Result<&str> {
    if path_raw.bytes().any(|byte| byte <= 0x1f || byte == 0x7f) {
        return Err(AginixError::InvalidRequest(
            "secret file reference must not contain control characters".to_owned(),
        ));
    }
    let trimmed = path_raw.trim();
    if trimmed.is_empty() || path_raw.len() > MAX_FILE_PATH_BYTES {
        return Err(AginixError::InvalidRequest(
            "invalid secret file reference path".to_owned(),
        ));
    }
    Ok(trimmed)
}

fn validate_file_path(path: &std::path::Path) -> Result<()> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() || bytes.len() > MAX_FILE_PATH_BYTES {
        return Err(AginixError::InvalidRequest(
            "invalid secret file reference path".to_owned(),
        ));
    }
    if bytes.iter().any(|&byte| byte <= 0x1f || byte == 0x7f) {
        return Err(AginixError::InvalidRequest(
            "secret file reference must not contain control characters".to_owned(),
        ));
    }
    if let Some(path_str) = path.to_str() {
        if path_str.trim().is_empty() {
            return Err(AginixError::InvalidRequest(
                "invalid secret file reference path".to_owned(),
            ));
        }
    }
    Ok(())
}

fn resolve_file(path: &std::path::Path) -> Result<String> {
    validate_file_path(path)?;

    let file = File::open(path)
        .map_err(|_| AginixError::Component("failed to open secret file".to_owned()))?;
    let metadata = file
        .metadata()
        .map_err(|_| AginixError::Component("failed to inspect secret file".to_owned()))?;
    if !metadata.is_file() {
        return Err(AginixError::Component(
            "secret file path must refer to a regular file".to_owned(),
        ));
    }
    if metadata.len() > MAX_SECRET_FILE_BYTES {
        return Err(AginixError::Component(
            "secret file exceeds maximum allowed size".to_owned(),
        ));
    }

    let initial_capacity = usize::try_from(metadata.len())
        .unwrap_or(0)
        .min(MAX_SECRET_BYTES);
    let mut bytes = Vec::with_capacity(initial_capacity);
    file.take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| AginixError::Component("failed to read secret file".to_owned()))?;

    if bytes.len() > MAX_SECRET_BYTES {
        return Err(AginixError::Component(
            "secret file exceeds maximum allowed size".to_owned(),
        ));
    }

    let raw = String::from_utf8(bytes)
        .map_err(|_| AginixError::Component("secret file is not valid UTF-8".to_owned()))?;
    validate_and_trim_secret(&raw)
}

fn validate_and_trim_secret(raw: &str) -> Result<String> {
    if raw.len() > MAX_SECRET_BYTES {
        return Err(AginixError::Component(
            "secret value exceeds maximum allowed size".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AginixError::Component(
            "secret value must not be empty".to_owned(),
        ));
    }
    if trimmed.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(AginixError::Component(
            "secret value must not contain ASCII control characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn decode_key_32(secret: &str) -> Result<[u8; 32]> {
    if secret.len() == 64 && secret.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut key = [0u8; 32];
        let bytes = secret.as_bytes();
        for (index, slot) in key.iter_mut().enumerate() {
            let hi = decode_hex_nibble(bytes[index * 2])?;
            let lo = decode_hex_nibble(bytes[index * 2 + 1])?;
            *slot = (hi << 4) | lo;
        }
        return Ok(key);
    }

    let decoded = STANDARD
        .decode(secret)
        .or_else(|_| STANDARD_NO_PAD.decode(secret))
        .or_else(|_| URL_SAFE.decode(secret))
        .or_else(|_| URL_SAFE_NO_PAD.decode(secret))
        .map_err(|_| {
            AginixError::Component(
                "secret key must be 64 hex characters or valid base64 encoding 32 bytes".to_owned(),
            )
        })?;

    decoded.try_into().map_err(|_| {
        AginixError::Component("secret key must decode to exactly 32 bytes".to_owned())
    })
}

fn decode_hex_nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(AginixError::Component(
            "secret key contains invalid hexadecimal character".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::*;
    use crate::AginixError;

    struct TempFile {
        path: PathBuf,
    }

    impl TempFile {
        fn write_bytes(label: &str, bytes: &[u8]) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "aginix-secret-test-{}-{}-{id}",
                std::process::id(),
                label
            ));
            fs::write(&path, bytes).expect("write temp secret file");
            Self { path }
        }

        fn secret_ref(&self) -> String {
            format!("file:{}", self.path.display())
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    #[test]
    fn parse_rejects_plaintext_and_malformed_references() {
        let invalid_cases = [
            "ghs_plain_secret",
            "Bearer abc",
            "",
            "env:",
            "env:1BAD",
            "env:BAD-NAME",
            "env:BAD NAME",
            "file:",
            "file:   ",
            "file:\n/tmp/a",
            "file:/tmp/a\0b",
            "file:/tmp/a\rb",
            "file:/tmp/a\x7fb",
        ];

        for raw in invalid_cases {
            let error =
                SecretRef::parse(raw).expect_err(&format!("expected rejection for {raw:?}"));
            assert!(
                matches!(error, AginixError::InvalidRequest(_)),
                "unexpected error variant for {raw:?}: {error:?}"
            );
        }

        let too_long_env = format!("env:{}", "A".repeat(257));
        assert!(matches!(
            SecretRef::parse(&too_long_env),
            Err(AginixError::InvalidRequest(_))
        ));

        let too_long_file = format!("file:/{}", "a".repeat(4096));
        assert!(matches!(
            SecretRef::parse(&too_long_file),
            Err(AginixError::InvalidRequest(_))
        ));
    }

    #[test]
    fn parse_accepts_valid_env_and_file_references_and_formats_canonically() {
        let env_ref = SecretRef::parse("env:_AGINIX_API_KEY_1").expect("valid env ref");
        assert_eq!(env_ref, SecretRef::Env("_AGINIX_API_KEY_1".to_owned()));
        assert_eq!(env_ref.as_canonical_string(), "env:_AGINIX_API_KEY_1");

        let max_env = format!("env:{}", "A".repeat(256));
        assert!(SecretRef::parse(&max_env).is_ok());

        let file_ref = SecretRef::parse("file:/run/secrets/api_key").expect("valid file ref");
        assert_eq!(
            file_ref,
            SecretRef::File(PathBuf::from("/run/secrets/api_key"))
        );
        assert_eq!(file_ref.as_canonical_string(), "file:/run/secrets/api_key");

        let max_file = format!("file:{}", "a".repeat(4096));
        assert!(SecretRef::parse(&max_file).is_ok());
    }

    #[test]
    fn file_secret_resolution_trims_and_enforces_bounds_and_content_rules() {
        let provider = EnvFileSecretProvider::new();

        let valid = TempFile::write_bytes("valid", b"  s3cr3t-token-value\n");
        let resolved = provider
            .resolve_ref(&valid.secret_ref())
            .expect("resolve valid file secret");
        assert_eq!(resolved, "s3cr3t-token-value");

        let empty = TempFile::write_bytes("empty", b"   \n\t  ");
        assert!(provider.resolve_ref(&empty.secret_ref()).is_err());

        let missing_path = std::env::temp_dir().join(format!(
            "aginix-secret-missing-{}-never-exists",
            std::process::id()
        ));
        assert!(provider.resolve(&SecretRef::File(missing_path)).is_err());

        let directory_ref = SecretRef::File(std::env::temp_dir());
        assert!(provider.resolve(&directory_ref).is_err());

        let oversized = TempFile::write_bytes("oversized", &vec![b'a'; 16 * 1024 + 1]);
        assert!(provider.resolve_ref(&oversized.secret_ref()).is_err());

        let exact_max = TempFile::write_bytes("exact-max", &vec![b'a'; 16 * 1024]);
        assert_eq!(
            provider
                .resolve_ref(&exact_max.secret_ref())
                .expect("exact 16 KiB secret should succeed")
                .len(),
            16 * 1024
        );

        let embedded_newline = TempFile::write_bytes("embedded-nl", b"first-line\nsecond-line\n");
        assert!(provider
            .resolve_ref(&embedded_newline.secret_ref())
            .is_err());

        let embedded_cr = TempFile::write_bytes("embedded-cr", b"first-line\rsecond-line");
        assert!(provider.resolve_ref(&embedded_cr.secret_ref()).is_err());

        let embedded_nul = TempFile::write_bytes("embedded-nul", b"first-part\0second-part");
        assert!(provider.resolve_ref(&embedded_nul.secret_ref()).is_err());

        let embedded_bell = TempFile::write_bytes("embedded-bell", b"first-part\x07second-part");
        assert!(provider.resolve_ref(&embedded_bell.secret_ref()).is_err());

        let embedded_tab = TempFile::write_bytes("embedded-tab", b"first-part\tsecond-part");
        assert!(provider.resolve_ref(&embedded_tab.secret_ref()).is_err());

        let embedded_del = TempFile::write_bytes("embedded-del", b"first-part\x7fsecond-part");
        assert!(provider.resolve_ref(&embedded_del.secret_ref()).is_err());

        let invalid_utf8 = TempFile::write_bytes("invalid-utf8", &[0xff, 0xfe, 0xfd]);
        assert!(provider.resolve_ref(&invalid_utf8.secret_ref()).is_err());
    }

    #[test]
    fn env_secret_resolution_trims_and_validates_values() {
        let provider = EnvFileSecretProvider::with_env_overrides([
            ("VALID_SECRET", "  env-secret-value \n".to_owned()),
            ("EMPTY_SECRET", "   \n ".to_owned()),
            ("OVERSIZED_SECRET", "x".repeat(16 * 1024 + 1)),
            ("MULTILINE_SECRET", "line1\nline2".to_owned()),
            ("NUL_SECRET", "abc\0def".to_owned()),
            ("BELL_SECRET", "abc\x07def".to_owned()),
            ("TAB_SECRET", "abc\tdef".to_owned()),
            ("DEL_SECRET", "abc\x7fdef".to_owned()),
        ]);

        assert_eq!(
            provider
                .resolve_ref("env:VALID_SECRET")
                .expect("valid env secret"),
            "env-secret-value"
        );
        assert!(provider.resolve_ref("env:EMPTY_SECRET").is_err());
        assert!(provider.resolve_ref("env:OVERSIZED_SECRET").is_err());
        assert!(provider.resolve_ref("env:MULTILINE_SECRET").is_err());
        assert!(provider.resolve_ref("env:NUL_SECRET").is_err());
        assert!(provider.resolve_ref("env:BELL_SECRET").is_err());
        assert!(provider.resolve_ref("env:TAB_SECRET").is_err());
        assert!(provider.resolve_ref("env:DEL_SECRET").is_err());
        assert!(provider
            .resolve_ref("env:AGINIX_DEFINITELY_UNSET_SECRET_99999")
            .is_err());
    }

    #[test]
    fn resolve_key_32_accepts_hex_and_base64_and_rejects_invalid_keys() {
        let expected: [u8; 32] =
            core::array::from_fn(|index| (index as u8).wrapping_mul(7).wrapping_add(3));
        let hex_lower: String = expected.iter().map(|byte| format!("{byte:02x}")).collect();
        let hex_upper: String = expected.iter().map(|byte| format!("{byte:02X}")).collect();
        let b64_std = STANDARD.encode(expected);
        let b64_url = URL_SAFE.encode(expected);
        let b64_url_no_pad = URL_SAFE_NO_PAD.encode(expected);
        let short_b64 = STANDARD.encode(&expected[..16]);
        let long_b64 = STANDARD.encode([expected.as_slice(), &[1, 2]].concat());

        let provider = EnvFileSecretProvider::with_env_overrides([
            ("KEY_HEX_LOWER", hex_lower),
            ("KEY_HEX_UPPER", hex_upper),
            ("KEY_B64_STD", b64_std),
            ("KEY_B64_URL", b64_url),
            ("KEY_B64_URL_NO_PAD", b64_url_no_pad),
            ("KEY_SHORT_HEX", "ab".repeat(31)),
            ("KEY_LONG_HEX", "ab".repeat(33)),
            ("KEY_SHORT_B64", short_b64),
            ("KEY_LONG_B64", long_b64),
            ("KEY_INVALID", "not-valid-key-material!!!".to_owned()),
        ]);

        assert_eq!(
            provider
                .resolve_key_32_ref("env:KEY_HEX_LOWER")
                .expect("hex lower"),
            expected
        );
        assert_eq!(
            provider
                .resolve_key_32_ref("env:KEY_HEX_UPPER")
                .expect("hex upper"),
            expected
        );
        assert_eq!(
            provider
                .resolve_key_32_ref("env:KEY_B64_STD")
                .expect("b64 std"),
            expected
        );
        assert_eq!(
            provider
                .resolve_key_32_ref("env:KEY_B64_URL")
                .expect("b64 url"),
            expected
        );
        assert_eq!(
            provider
                .resolve_key_32_ref("env:KEY_B64_URL_NO_PAD")
                .expect("b64 url no pad"),
            expected
        );

        let key_file = TempFile::write_bytes(
            "key-32-hex",
            format!(
                "{}\n",
                expected
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            )
            .as_bytes(),
        );
        let key_file_ref = SecretRef::parse(&key_file.secret_ref()).expect("parse key file ref");
        assert_eq!(
            provider
                .resolve_key_32(&key_file_ref)
                .expect("resolve 32-byte key from file"),
            expected
        );

        for invalid_ref in [
            "env:KEY_SHORT_HEX",
            "env:KEY_LONG_HEX",
            "env:KEY_SHORT_B64",
            "env:KEY_LONG_B64",
            "env:KEY_INVALID",
        ] {
            let error = provider
                .resolve_key_32_ref(invalid_ref)
                .expect_err(&format!("expected key rejection for {invalid_ref}"));
            assert!(
                matches!(error, AginixError::Component(_)),
                "expected Component error for {invalid_ref}, got {error:?}"
            );
        }
    }

    #[test]
    fn all_four_credential_provider_traits_resolve_raw_trimmed_secrets() {
        let search_file = TempFile::write_bytes("search", b"search-raw-token\n");
        let provider = EnvFileSecretProvider::with_env_overrides([
            ("OPENAI_KEY", " sk-openai-secret \n".to_owned()),
            ("REDIS_PASS", "redis-acl-pass\r\n".to_owned()),
            ("GITHUB_SECRET", "ghs_oauth_client_secret\n".to_owned()),
        ]);

        let search_provider: &dyn SearchCredentialProvider = &provider;
        let openai_provider: &dyn OpenAiCredentialProvider = &provider;
        let redis_provider: &dyn RedisSecretProvider = &provider;
        let github_provider: &dyn GitHubSecretProvider = &provider;

        assert!(search_provider.readiness());
        assert!(openai_provider.readiness());
        assert!(redis_provider.readiness());
        assert!(github_provider.readiness());

        assert_eq!(
            search_provider
                .resolve(&search_file.secret_ref())
                .expect("search secret"),
            "search-raw-token"
        );
        assert_eq!(
            openai_provider
                .resolve("env:OPENAI_KEY")
                .expect("openai secret"),
            "sk-openai-secret"
        );
        assert_eq!(
            redis_provider
                .resolve("env:REDIS_PASS")
                .expect("redis secret"),
            "redis-acl-pass"
        );
        assert_eq!(
            github_provider
                .resolve("env:GITHUB_SECRET")
                .expect("github secret"),
            "ghs_oauth_client_secret"
        );
    }

    #[test]
    fn debug_and_errors_never_leak_secret_values() {
        let canary_plain = "ghs_super_secret_plaintext_canary_991";
        let canary_override = "sk_live_override_canary_882";
        let canary_bad_key = "bad_key_material_canary_773";
        let canary_multiline = "multiline_canary_664\nsecond_half_664";

        let parse_err = SecretRef::parse(canary_plain).expect_err("reject plaintext");
        assert!(!format!("{parse_err}").contains(canary_plain));
        assert!(!format!("{parse_err:?}").contains(canary_plain));

        let env_ref = SecretRef::parse("env:MY_SECRET_VAR").expect("parse env ref");
        let file_ref = SecretRef::parse("file:/run/secrets/token").expect("parse file ref");
        assert!(format!("{env_ref:?}").contains("MY_SECRET_VAR"));
        assert!(format!("{file_ref:?}").contains("/run/secrets/token"));

        let provider = EnvFileSecretProvider::with_env_overrides([
            ("OVERRIDE_CANARY", canary_override.to_owned()),
            ("BAD_KEY_CANARY", canary_bad_key.to_owned()),
            ("MULTILINE_CANARY", canary_multiline.to_owned()),
        ]);

        let provider_debug = format!("{provider:?}");
        assert!(!provider_debug.contains(canary_override));
        assert!(!provider_debug.contains(canary_bad_key));
        assert!(!provider_debug.contains(canary_multiline));

        let key_err = provider
            .resolve_key_32_ref("env:BAD_KEY_CANARY")
            .expect_err("reject invalid key");
        assert!(!format!("{key_err}").contains(canary_bad_key));
        assert!(!format!("{key_err:?}").contains(canary_bad_key));

        let multiline_err = provider
            .resolve_ref("env:MULTILINE_CANARY")
            .expect_err("reject multiline");
        assert!(!format!("{multiline_err}").contains("multiline_canary_664"));
        assert!(!format!("{multiline_err:?}").contains("second_half_664"));

        let bad_file = TempFile::write_bytes("redaction-file", b"file_canary_555\nline_two_555");
        let file_err = provider
            .resolve_ref(&bad_file.secret_ref())
            .expect_err("reject multiline file");
        assert!(!format!("{file_err}").contains("file_canary_555"));
        assert!(!format!("{file_err:?}").contains("line_two_555"));
    }

    #[test]
    fn unvalidated_secret_refs_are_revalidated_and_never_leak_into_errors() {
        let provider = EnvFileSecretProvider::new();

        let malformed_env_canary = "sk-live-raw-secret-canary-111";
        let malformed_env_err = provider
            .resolve(&SecretRef::Env(malformed_env_canary.to_owned()))
            .expect_err("reject manually constructed invalid env ref");
        assert!(matches!(malformed_env_err, AginixError::InvalidRequest(_)));
        assert!(!format!("{malformed_env_err}").contains(malformed_env_canary));
        assert!(!format!("{malformed_env_err:?}").contains(malformed_env_canary));

        let unset_env_canary = "ghs_plaintext_valid_ident_canary_222";
        let unset_env_err = provider
            .resolve(&SecretRef::Env(unset_env_canary.to_owned()))
            .expect_err("reject manually constructed unset env ref");
        assert!(matches!(unset_env_err, AginixError::Component(_)));
        assert!(!format!("{unset_env_err}").contains(unset_env_canary));
        assert!(!format!("{unset_env_err:?}").contains(unset_env_canary));

        let malformed_file_canary = "/tmp/secret_canary_333\nline_two";
        let malformed_file_err = provider
            .resolve(&SecretRef::File(PathBuf::from(malformed_file_canary)))
            .expect_err("reject manually constructed control-char file ref");
        assert!(matches!(malformed_file_err, AginixError::InvalidRequest(_)));
        assert!(!format!("{malformed_file_err}").contains("secret_canary_333"));
        assert!(!format!("{malformed_file_err:?}").contains("secret_canary_333"));

        let blank_file_err = provider
            .resolve(&SecretRef::File(PathBuf::from("   ")))
            .expect_err("reject manually constructed blank file ref");
        assert!(matches!(blank_file_err, AginixError::InvalidRequest(_)));

        let oversized_file_err = provider
            .resolve(&SecretRef::File(PathBuf::from(format!(
                "/{}",
                "s".repeat(MAX_FILE_PATH_BYTES)
            ))))
            .expect_err("reject manually constructed oversized file ref");
        assert!(matches!(oversized_file_err, AginixError::InvalidRequest(_)));
    }
}
