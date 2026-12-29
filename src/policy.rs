use crate::{AginixError, Result};

/// Resource limits applied to one search request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// Maximum number of planner/retriever iterations.
    pub max_iterations: usize,
    /// Maximum number of tasks that may be started.
    pub max_tasks: usize,
    /// Maximum number of candidates retained by the runtime.
    pub max_candidates: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_iterations: 3,
            max_tasks: 16,
            max_candidates: 100,
        }
    }
}

/// Identity and permission context supplied to local compatibility APIs.
///
/// Credentials and tokens intentionally do not belong in this type. A context created with
/// [`PolicyContext::with_permissions`] is unverified and must not be used as a production trust
/// boundary. Production entry points should accept [`VerifiedPolicyContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyContext {
    subject_id: Option<String>,
    tenant_id: Option<String>,
    permissions: Vec<String>,
    data_scopes: Vec<String>,
    authentication_source: Option<String>,
    policy_version: Option<String>,
    verified: bool,
}

/// Minimal verified scope that a retrieval adapter must push into its backend query.
///
/// The scope deliberately excludes credentials and subject claims that are not needed for index
/// filtering. It can only be created from a verified policy context inside the core boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessScope {
    tenant_id: String,
    data_scopes: Vec<String>,
    policy_version: String,
}

impl AccessScope {
    pub(crate) fn from_context(context: &PolicyContext) -> Result<Self> {
        context.require_verified()?;
        let Some(tenant_id) = context.tenant_id.clone() else {
            return Err(AginixError::Unauthorized);
        };
        let Some(policy_version) = context.policy_version.clone() else {
            return Err(AginixError::Unauthorized);
        };
        Ok(Self {
            tenant_id,
            data_scopes: context.data_scopes.clone(),
            policy_version,
        })
    }

    /// Returns the tenant that the backend query must constrain.
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Returns the approved data scopes for backend filtering.
    pub fn data_scopes(&self) -> &[String] {
        &self.data_scopes
    }

    /// Returns the policy version used to issue this scope.
    pub fn policy_version(&self) -> &str {
        &self.policy_version
    }

    /// Returns whether this scope includes a data domain.
    pub fn permits(&self, scope: &str) -> bool {
        self.data_scopes.iter().any(|item| item == scope)
    }
}

impl PolicyContext {
    /// Creates a context with no subject or permissions.
    pub fn anonymous() -> Self {
        Self {
            subject_id: None,
            tenant_id: None,
            permissions: Vec::new(),
            data_scopes: Vec::new(),
            authentication_source: None,
            policy_version: None,
            verified: false,
        }
    }

    /// Creates an unverified context for local development and tests.
    ///
    /// This method must not be used to establish production identity or authorization. The
    /// resulting context is intentionally marked unverified and can be rejected by strict
    /// adapters and production runtime entry points.
    #[deprecated(note = "use a delivery-issued VerifiedPolicyContext for production access")]
    pub fn with_permissions<I, S>(permissions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::for_local_permissions(permissions)
    }

    /// Creates an explicitly unverified permission context for local fixtures.
    pub fn for_local_permissions<I, S>(permissions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            subject_id: None,
            tenant_id: None,
            permissions: permissions.into_iter().map(Into::into).collect(),
            data_scopes: Vec::new(),
            authentication_source: None,
            policy_version: None,
            verified: false,
        }
    }

    /// Returns whether this context has no authenticated subject.
    pub fn is_anonymous(&self) -> bool {
        self.subject_id.is_none()
    }

    /// Returns the non-sensitive subject identifier, if one was supplied.
    pub fn subject_id(&self) -> Option<&str> {
        self.subject_id.as_deref()
    }

    /// Returns whether this context was issued by the verified policy boundary.
    pub fn is_verified(&self) -> bool {
        self.verified
    }

    /// Fails closed unless this context was issued by the verified policy boundary.
    pub fn require_verified(&self) -> Result<()> {
        if self.verified {
            Ok(())
        } else {
            Err(AginixError::Unauthorized)
        }
    }

    /// Derives the backend-facing access scope, failing closed for local compatibility contexts.
    pub fn access_scope(&self) -> Result<AccessScope> {
        AccessScope::from_context(self)
    }

    /// Returns the authenticated tenant identifier, if present.
    pub fn tenant_id(&self) -> Option<&str> {
        self.tenant_id.as_deref()
    }

    /// Returns whether this context permits access to a data scope.
    pub fn has_data_scope(&self, scope: &str) -> bool {
        self.data_scopes.iter().any(|item| item == scope)
    }

    /// Returns the policy source recorded by the identity boundary.
    pub fn authentication_source(&self) -> Option<&str> {
        self.authentication_source.as_deref()
    }

    /// Returns the policy version used for the authorization decision.
    pub fn policy_version(&self) -> Option<&str> {
        self.policy_version.as_deref()
    }

    /// Checks whether a permission is present.
    pub fn has_permission(&self, permission: &str) -> bool {
        self.permissions.iter().any(|item| item == permission)
    }

    fn from_verified(context: VerifiedPolicyContext) -> Self {
        let principal = context.principal;
        Self {
            subject_id: Some(principal.subject_id),
            tenant_id: Some(principal.tenant_id),
            permissions: principal.permissions,
            data_scopes: principal.data_scopes,
            authentication_source: Some(principal.authentication_source),
            policy_version: Some(principal.policy_version),
            verified: true,
        }
    }
}

/// Identity claims that have already been authenticated and authorized by a trusted boundary.
///
/// The constructor is crate-private by design. A future delivery/authentication module must be
/// the only code that turns verified external claims into this capability. No bearer token or
/// credential is retained here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPrincipal {
    subject_id: String,
    tenant_id: String,
    permissions: Vec<String>,
    data_scopes: Vec<String>,
    authentication_source: String,
    policy_version: String,
}

impl VerifiedPrincipal {
    #[allow(dead_code)]
    pub(crate) fn new(
        subject_id: impl Into<String>,
        tenant_id: impl Into<String>,
        permissions: Vec<String>,
        data_scopes: Vec<String>,
        authentication_source: impl Into<String>,
        policy_version: impl Into<String>,
    ) -> Self {
        Self {
            subject_id: subject_id.into(),
            tenant_id: tenant_id.into(),
            permissions,
            data_scopes,
            authentication_source: authentication_source.into(),
            policy_version: policy_version.into(),
        }
    }

    /// Returns the stable subject identifier.
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    /// Returns the tenant identifier.
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Checks an issued permission.
    pub fn has_permission(&self, permission: &str) -> bool {
        self.permissions.iter().any(|item| item == permission)
    }

    /// Checks an issued data scope.
    pub fn has_data_scope(&self, scope: &str) -> bool {
        self.data_scopes.iter().any(|item| item == scope)
    }

    /// Returns the authentication source recorded by the identity boundary.
    pub fn authentication_source(&self) -> &str {
        &self.authentication_source
    }

    /// Returns the policy version used for the authorization decision.
    pub fn policy_version(&self) -> &str {
        &self.policy_version
    }
}

/// Opaque authorization capability issued by the trusted identity/policy boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPolicyContext {
    principal: VerifiedPrincipal,
}

impl VerifiedPolicyContext {
    /// Creates a capability from already verified claims inside the trusted crate boundary.
    #[allow(dead_code)]
    pub(crate) fn from_principal(principal: VerifiedPrincipal) -> Self {
        Self { principal }
    }

    /// Returns the verified principal claims without credentials.
    pub fn principal(&self) -> &VerifiedPrincipal {
        &self.principal
    }

    /// Returns the stable subject identifier.
    pub fn subject_id(&self) -> &str {
        self.principal.subject_id()
    }

    /// Returns the tenant identifier.
    pub fn tenant_id(&self) -> &str {
        self.principal.tenant_id()
    }

    /// Checks an issued permission.
    pub fn has_permission(&self, permission: &str) -> bool {
        self.principal.has_permission(permission)
    }

    /// Checks an issued data scope.
    pub fn has_data_scope(&self, scope: &str) -> bool {
        self.principal.has_data_scope(scope)
    }

    /// Returns the policy source recorded by the identity boundary.
    pub fn authentication_source(&self) -> &str {
        self.principal.authentication_source()
    }

    /// Returns the policy version used for the authorization decision.
    pub fn policy_version(&self) -> &str {
        self.principal.policy_version()
    }

    pub(crate) fn into_policy_context(self) -> PolicyContext {
        PolicyContext::from_verified(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verified_context() -> VerifiedPolicyContext {
        VerifiedPolicyContext::from_principal(VerifiedPrincipal::new(
            "subject-1",
            "tenant-a",
            vec!["search:read".into()],
            vec!["documents".into()],
            "test-issuer",
            "policy-v1",
        ))
    }

    #[test]
    fn permission_only_context_is_not_verified() {
        let context = PolicyContext::for_local_permissions(vec!["search:read"]);
        assert!(!context.is_verified());
        assert_eq!(context.require_verified(), Err(AginixError::Unauthorized));
        assert!(context.tenant_id().is_none());
    }

    #[test]
    fn verified_context_carries_tenant_scope_and_policy_metadata() {
        let capability = verified_context();
        let context = capability.clone().into_policy_context();

        assert!(context.is_verified());
        assert_eq!(context.subject_id(), Some("subject-1"));
        assert_eq!(context.tenant_id(), Some("tenant-a"));
        assert!(context.has_permission("search:read"));
        assert!(context.has_data_scope("documents"));
        assert_eq!(context.authentication_source(), Some("test-issuer"));
        assert_eq!(context.policy_version(), Some("policy-v1"));
        assert_eq!(context.require_verified(), Ok(()));
        assert_eq!(capability.tenant_id(), "tenant-a");
        assert_eq!(capability.authentication_source(), "test-issuer");
        assert_eq!(capability.policy_version(), "policy-v1");
    }
}
