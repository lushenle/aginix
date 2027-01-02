import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  Building2,
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCw,
  Save,
  Shield,
  Trash2,
  X,
} from "lucide-react";
import { Pagination } from "../../components/Pagination";
import { useI18n } from "../../i18n";
import {
  ApiError,
  createAdminAPIKey,
  deleteDynamicOidcProvider,
  fetchAdminAPIKeys,
  fetchAdminOrgMappings,
  fetchAdminTenants,
  fetchDynamicOidcProviders,
  fetchOpsConfig,
  replaceAdminOrgMappings,
  revokeAdminAPIKey,
  rotateAdminAPIKey,
  upsertAdminTenant,
  upsertDynamicOidcProvider,
} from "../../lib/api";
import type {
  DynamicOidcProviderRecord,
  OrgTenantMappingRecord,
  TenantAPIKeyRecord,
  TenantRecord,
} from "../../lib/types";
import { useAuth } from "../auth/AuthContext";

const ROLE_PRESETS: Record<string, string[]> = {
  viewer: ["search:read"],
  tenant_admin: [
    "search:read",
    "documents:read",
    "documents:write",
    "documents:delete",
    "audit:read",
    "quota:read",
  ],
  platform_ops: [
    "search:read",
    "documents:read",
    "documents:write",
    "documents:delete",
    "audit:read",
    "quota:read",
    "ops:read",
    "eval:run",
    "policy:read",
    "policy:write",
    "tenant:write",
    "model:read",
    "model:write",
  ],
};

function detectPreset(perms: string[]): string {
  const sorted = [...new Set(perms)].sort().join(",");
  for (const [key, list] of Object.entries(ROLE_PRESETS)) {
    if ([...list].sort().join(",") === sorted) {
      return key;
    }
  }
  return "custom";
}

type TenantViewRecord = TenantRecord & {
  _staticBaseline?: boolean;
};

type MappingRow = OrgTenantMappingRecord & { _rowKey: string };
const DEFAULT_TENANTS_PAGE_SIZE = 10;
const TENANTS_PAGE_SIZE_OPTIONS = [10, 20, 50];

let mappingRowKeySeq = 1;
function nextMappingRowKey(): string {
  mappingRowKeySeq += 1;
  return `org-map-row-${mappingRowKeySeq}`;
}

function withRowKey(row: OrgTenantMappingRecord): MappingRow {
  return { ...row, _rowKey: nextMappingRowKey() };
}

export function TenantsPage() {
  const { t, locale } = useI18n();
  const { identity, hasPermission } = useAuth();
  const canWrite = hasPermission("tenant:write") || hasPermission("policy:write");
  const canWritePlatform = hasPermission("policy:write");
  const canReadApiKeys = hasPermission("policy:read") || hasPermission("tenant:read");
  const canReadOidc = hasPermission("policy:read") || hasPermission("ops:read");
  const canWriteOidc = hasPermission("policy:write");
  const canReadAudit = hasPermission("audit:read");

  const [activeTab, setActiveTab] = useState<"overview" | "api-keys" | "oidc">("overview");

  // Dynamic OIDC SSO Providers state
  const [oidcProviders, setOidcProviders] = useState<DynamicOidcProviderRecord[]>([]);
  const [oidcEncryptionConfigured, setOidcEncryptionConfigured] = useState(true);
  const [oidcLoading, setOidcLoading] = useState(false);
  const [oidcModalOpen, setOidcModalOpen] = useState(false);
  const [oidcEditing, setOidcEditing] = useState<DynamicOidcProviderRecord | null>(null);
  const [oidcProviderId, setOidcProviderId] = useState("");
  const [oidcDisplayName, setOidcDisplayName] = useState("");
  const [oidcIssuer, setOidcIssuer] = useState("");
  const [oidcClientId, setOidcClientId] = useState("");
  const [oidcClientSecret, setOidcClientSecret] = useState("");
  const [oidcRedirectUri, setOidcRedirectUri] = useState("");
  const [oidcAllowedHosts, setOidcAllowedHosts] = useState("");
  const [oidcScopes, setOidcScopes] = useState("openid, profile, email");
  const [oidcGroupsClaim, setOidcGroupsClaim] = useState("groups");
  const [oidcEnabled, setOidcEnabled] = useState(true);
  const [pendingDeleteOidc, setPendingDeleteOidc] = useState<DynamicOidcProviderRecord | null>(null);

  const [tenants, setTenants] = useState<TenantViewRecord[]>([]);
  const [mappings, setMappings] = useState<MappingRow[]>([]);
  const [tenantPage, setTenantPage] = useState(1);
  const [tenantPageSize, setTenantPageSize] = useState(DEFAULT_TENANTS_PAGE_SIZE);
  const [mappingPage, setMappingPage] = useState(1);
  const [mappingPageSize, setMappingPageSize] = useState(DEFAULT_TENANTS_PAGE_SIZE);
  const [mappingRevision, setMappingRevision] = useState<number>(0);
  const [cpUnavailable, setCpUnavailable] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [bannerMsg, setBannerMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  // Create tenant inline form
  const [newTenantId, setNewTenantId] = useState("");
  const [newTenantName, setNewTenantName] = useState("");

  // Confirm suspend modal
  const [pendingSuspend, setPendingSuspend] = useState<TenantRecord | null>(null);

  // Permission merge simulator
  const [simInput, setSimInput] = useState("");

  // Tenant API Keys state
  const [apiKeys, setApiKeys] = useState<TenantAPIKeyRecord[]>([]);
  const [apiKeysLoading, setApiKeysLoading] = useState(false);
  const apiKeySeqRef = useRef(0);
  const [keyTenantFilter, setKeyTenantFilter] = useState("");
  const [keyStatusFilter, setKeyStatusFilter] = useState<"" | "active" | "revoked">("");
  const [keyPermFilter, setKeyPermFilter] = useState("");
  const [keyScopeFilter, setKeyScopeFilter] = useState("");
  const [newKeyTenantId, setNewKeyTenantId] = useState(identity?.tenant_id ?? "tenant-acme");
  const [newKeyName, setNewKeyName] = useState("");
  const [newKeyPerms, setNewKeyPerms] = useState("search:read, documents:read");
  const [newKeyScopes, setNewKeyScopes] = useState(identity?.data_scopes?.join(", ") || "docs");
  const newKeyScopesDirtyRef = useRef(false);
  const prevIdentityTenantRef = useRef<string | undefined>(identity?.tenant_id);
  const [newKeyExpiresAt, setNewKeyExpiresAt] = useState("");
  const [revealedKey, setRevealedKey] = useState<{
    keyId: string;
    name: string;
    prefix: string;
    plaintext: string;
  } | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);
  const [pendingRevokeKey, setPendingRevokeKey] = useState<TenantAPIKeyRecord | null>(null);

  const clearRevealedKey = useCallback(() => {
    setRevealedKey(null);
    setCopiedKey(false);
  }, []);

  // Ensure plaintext key is purged on unmount and Escape key press.
  useEffect(() => {
    return () => {
      setRevealedKey(null);
    };
  }, []);

  useEffect(() => {
    if (!revealedKey && !pendingRevokeKey) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      if (revealedKey) {
        clearRevealedKey();
      } else if (pendingRevokeKey && !saving) {
        setPendingRevokeKey(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [clearRevealedKey, pendingRevokeKey, revealedKey, saving]);

  const loadApiKeys = useCallback(async () => {
    if (!canReadApiKeys || cpUnavailable) return;
    const seq = ++apiKeySeqRef.current;
    setApiKeysLoading(true);
    try {
      const list = await fetchAdminAPIKeys(keyTenantFilter || undefined);
      if (seq !== apiKeySeqRef.current) return;
      setApiKeys(list);
    } catch (err) {
      if (seq !== apiKeySeqRef.current) return;
      if (err instanceof ApiError && err.code === "control_plane_not_configured") {
        setApiKeys([]);
      } else {
        const code = err instanceof ApiError ? err.code : "network_error";
        setBannerMsg({ kind: "err", text: t("cp.errorGeneric", { code }) });
      }
    } finally {
      if (seq === apiKeySeqRef.current) {
        setApiKeysLoading(false);
      }
    }
  }, [canReadApiKeys, cpUnavailable, keyTenantFilter, t]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setBannerMsg(null);
    try {
      const [tList, mRes] = await Promise.all([fetchAdminTenants(), fetchAdminOrgMappings()]);
      let opsCfg: Awaited<ReturnType<typeof fetchOpsConfig>> | null = null;
      let opsCfgLoaded = false;
      const ensureOpsConfig = async () => {
        if (opsCfgLoaded) return opsCfg;
        opsCfgLoaded = true;
        try {
          opsCfg = await fetchOpsConfig();
        } catch {
          opsCfg = null;
        }
        return opsCfg;
      };

      setCpUnavailable(false);
      if (tList.length > 0) {
        setTenants(tList);
      } else {
        const cfg = await ensureOpsConfig();
        const baselineIds = Array.from(
          new Set((cfg?.organization_mappings ?? []).map((m) => m.tenant_id).filter(Boolean)),
        ).sort();
        setTenants(
          baselineIds.map((tenant_id) => ({
            tenant_id,
            display_name: tenant_id,
            status: "active",
            revision: 0,
            updated_at: "",
            _staticBaseline: true,
          })),
        );
      }
      if (mRes.items.length > 0) {
        setMappings(mRes.items.map(withRowKey));
        setMappingRevision(mRes.revision);
      } else {
        // Seed view from effective read-only config if dynamic mapping table is still empty.
        const cfg = await ensureOpsConfig();
        if (cfg) {
          setMappings(
            cfg.organization_mappings.map((m) =>
              withRowKey({
                organization: m.organization,
                tenant_id: m.tenant_id,
                permissions: m.permissions,
                data_scopes: m.data_scopes,
                enabled: true,
              }),
            ),
          );
          setMappingRevision(0);
        } else {
          setMappings([]);
        }
      }
    } catch (err) {
      if (err instanceof ApiError && err.code === "control_plane_not_configured") {
        setCpUnavailable(true);
        try {
          const cfg = await fetchOpsConfig();
          const baselineIds = Array.from(
            new Set(cfg.organization_mappings.map((m) => m.tenant_id).filter(Boolean)),
          ).sort();
          setTenants(
            baselineIds.map((tenant_id) => ({
              tenant_id,
              display_name: tenant_id,
              status: "active",
              revision: 0,
              updated_at: "",
              _staticBaseline: true,
            })),
          );
          setMappings(
            cfg.organization_mappings.map((m) =>
              withRowKey({
                organization: m.organization,
                tenant_id: m.tenant_id,
                permissions: m.permissions,
                data_scopes: m.data_scopes,
                enabled: true,
              }),
            ),
          );
        } catch {
          setTenants([]);
          setMappings([]);
        }
      } else {
        const code = err instanceof ApiError ? err.code : "network_error";
        setBannerMsg({ kind: "err", text: t("cp.errorGeneric", { code }) });
      }
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (activeTab === "api-keys") {
      void loadApiKeys();
    }
  }, [activeTab, loadApiKeys]);

  const loadOidcProviders = useCallback(async () => {
    if (!canReadOidc) return;
    setOidcLoading(true);
    try {
      const res = await fetchDynamicOidcProviders();
      setOidcEncryptionConfigured(res.encryption_configured);
      setOidcProviders(res.items);
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      if (code !== "control_plane_not_configured") {
        setBannerMsg({ kind: "err", text: t("cp.errorGeneric", { code }) });
      }
    } finally {
      setOidcLoading(false);
    }
  }, [canReadOidc, t]);

  useEffect(() => {
    if (activeTab === "oidc") {
      void loadOidcProviders();
    }
  }, [activeTab, loadOidcProviders]);

  const openCreateOidc = () => {
    setOidcEditing(null);
    setOidcProviderId("");
    setOidcDisplayName("");
    setOidcIssuer("https://");
    setOidcClientId("");
    setOidcClientSecret("");
    setOidcRedirectUri("https://");
    setOidcAllowedHosts("");
    setOidcScopes("openid, profile, email");
    setOidcGroupsClaim("groups");
    setOidcEnabled(true);
    setOidcModalOpen(true);
  };

  const openEditOidc = (rec: DynamicOidcProviderRecord) => {
    setOidcEditing(rec);
    setOidcProviderId(rec.provider_id);
    setOidcDisplayName(rec.display_name);
    setOidcIssuer(rec.issuer);
    setOidcClientId(rec.client_id);
    setOidcClientSecret("");
    setOidcRedirectUri(rec.redirect_uri);
    setOidcAllowedHosts(rec.allowed_hosts.join(", "));
    setOidcScopes(rec.scopes.join(", "));
    setOidcGroupsClaim(rec.groups_claim || "groups");
    setOidcEnabled(rec.enabled);
    setOidcModalOpen(true);
  };

  const handleSaveOidc = async (e: FormEvent) => {
    e.preventDefault();
    if (!canWriteOidc || !oidcProviderId.trim()) return;
    setSaving(true);
    setBannerMsg(null);
    try {
      const hosts = oidcAllowedHosts
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const scopes = oidcScopes
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const payload: Parameters<typeof upsertDynamicOidcProvider>[1] = {
        display_name: oidcDisplayName.trim() || oidcProviderId.trim(),
        issuer: oidcIssuer.trim(),
        client_id: oidcClientId.trim(),
        redirect_uri: oidcRedirectUri.trim(),
        allowed_hosts: hosts,
        scopes: scopes.length > 0 ? scopes : ["openid", "profile", "email"],
        groups_claim: oidcGroupsClaim.trim() || "groups",
        enabled: oidcEnabled,
        expected_revision: oidcEditing ? oidcEditing.revision : 0,
      };
      if (oidcClientSecret.trim()) {
        payload.client_secret = oidcClientSecret.trim();
      }
      const res = await upsertDynamicOidcProvider(oidcProviderId.trim(), payload);
      setOidcModalOpen(false);
      setBannerMsg({
        kind: "ok",
        text: t("tenants.oidcSaved", {
          id: res.provider.provider_id,
          rev: res.global_revision,
        }),
      });
      await loadOidcProviders();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setBannerMsg({ kind: "err", text: t("cp.errorGeneric", { code }) });
    } finally {
      setSaving(false);
    }
  };

  const handleConfirmDeleteOidc = async () => {
    if (!pendingDeleteOidc) return;
    setSaving(true);
    setBannerMsg(null);
    try {
      const targetId = pendingDeleteOidc.provider_id;
      const res = await deleteDynamicOidcProvider(targetId);
      setPendingDeleteOidc(null);
      setBannerMsg({
        kind: "ok",
        text: t("tenants.oidcDeleted", { id: targetId, rev: res.global_revision }),
      });
      await loadOidcProviders();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setBannerMsg({ kind: "err", text: t("cp.errorGeneric", { code }) });
    } finally {
      setSaving(false);
    }
  };

  useEffect(() => {
    if (tenants.length > 0 && !tenants.some((x) => x.tenant_id === newKeyTenantId)) {
      setNewKeyTenantId(tenants[0].tenant_id);
    }
  }, [newKeyTenantId, tenants]);

  const identityScopesDefault = useMemo(
    () => identity?.data_scopes?.join(", ") || "docs",
    [identity?.data_scopes],
  );

  useEffect(() => {
    if (prevIdentityTenantRef.current !== identity?.tenant_id) {
      prevIdentityTenantRef.current = identity?.tenant_id;
      newKeyScopesDirtyRef.current = false;
      if (identity?.tenant_id) {
        setNewKeyTenantId(identity.tenant_id);
      }
    }
    if (!newKeyScopesDirtyRef.current) {
      setNewKeyScopes(identityScopesDefault);
    }
  }, [identity?.tenant_id, identityScopesDefault]);

  const formatCpError = (err: unknown): string => {
    if (err instanceof ApiError) {
      if (err.code === "self_lockout_forbidden") return t("cp.errorSelfLockout");
      if (err.status === 409 || err.code === "revision_conflict") return t("cp.errorConflict");
      return t("cp.errorGeneric", { code: err.code });
    }
    return t("cp.errorGeneric", { code: "network_error" });
  };

  const handleCreateTenant = async (e: FormEvent) => {
    e.preventDefault();
    if (!canWritePlatform || cpUnavailable) return;
    const tid = newTenantId.trim();
    const name = newTenantName.trim() || tid;
    if (!tid) return;
    setSaving(true);
    setBannerMsg(null);
    try {
      const res = await upsertAdminTenant({
        tenant_id: tid,
        display_name: name,
        status: "active",
        expected_revision: 0,
        change_summary: `create tenant ${tid}`,
      });
      setNewTenantId("");
      setNewTenantName("");
      setBannerMsg({ kind: "ok", text: t("cp.saveSuccess", { rev: res.global_revision }) });
      await loadAll();
    } catch (err) {
      setBannerMsg({ kind: "err", text: formatCpError(err) });
    } finally {
      setSaving(false);
    }
  };

  const handleToggleTenantStatus = async (rec: TenantRecord, nextStatus: "active" | "suspended") => {
    setSaving(true);
    setBannerMsg(null);
    try {
      const res = await upsertAdminTenant({
        tenant_id: rec.tenant_id,
        display_name: rec.display_name,
        status: nextStatus,
        expected_revision: rec.revision,
        change_summary: `${nextStatus} tenant ${rec.tenant_id}`,
        isUpdate: true,
      });
      setPendingSuspend(null);
      setBannerMsg({ kind: "ok", text: t("cp.saveSuccess", { rev: res.global_revision }) });
      await loadAll();
    } catch (err) {
      setPendingSuspend(null);
      setBannerMsg({ kind: "err", text: formatCpError(err) });
    } finally {
      setSaving(false);
    }
  };

  const handleSaveMappings = async () => {
    if (!canWritePlatform || cpUnavailable) return;
    setSaving(true);
    setBannerMsg(null);
    try {
      const payloadItems: OrgTenantMappingRecord[] = mappings.map((row) => {
        const { _rowKey: _unused, ...clean } = row;
        void _unused;
        return clean;
      });
      const res = await replaceAdminOrgMappings({
        items: payloadItems,
        expected_revision: mappingRevision,
        change_summary: `update ${payloadItems.length} org mappings`,
      });
      setBannerMsg({ kind: "ok", text: t("cp.saveSuccess", { rev: res.global_revision }) });
      await loadAll();
    } catch (err) {
      setBannerMsg({ kind: "err", text: formatCpError(err) });
    } finally {
      setSaving(false);
    }
  };

  const handleCreateAPIKey = async (e: FormEvent) => {
    e.preventDefault();
    if (!canWrite || cpUnavailable) return;
    const name = newKeyName.trim();
    const tenantId = newKeyTenantId.trim() || identity?.tenant_id || "";
    const permissions = newKeyPerms
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const dataScopes = newKeyScopes
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (!name || !tenantId) return;
    if (permissions.length === 0 || dataScopes.length === 0) {
      setBannerMsg({ kind: "err", text: t("tenants.apiKeysValidationRequired") });
      return;
    }

    let expiresAt: string | null = null;
    if (newKeyExpiresAt.trim()) {
      const parsed = new Date(newKeyExpiresAt.trim());
      expiresAt = Number.isNaN(parsed.getTime()) ? newKeyExpiresAt.trim() : parsed.toISOString();
    }

    setSaving(true);
    setBannerMsg(null);
    try {
      const res = await createAdminAPIKey({
        tenant_id: tenantId,
        name,
        permissions,
        data_scopes: dataScopes,
        expires_at: expiresAt,
        change_summary: `create api key ${name}`,
      });
      setNewKeyName("");
      setNewKeyExpiresAt("");
      setCopiedKey(false);
      setRevealedKey({
        keyId: res.api_key.key_id,
        name: res.api_key.name,
        prefix: res.api_key.key_prefix,
        plaintext: res.plaintext_key,
      });
      setBannerMsg({ kind: "ok", text: t("cp.saveSuccess", { rev: res.global_revision }) });
      await loadApiKeys();
    } catch (err) {
      setBannerMsg({ kind: "err", text: formatCpError(err) });
    } finally {
      setSaving(false);
    }
  };

  const handleRotateAPIKey = async (keyRec: TenantAPIKeyRecord) => {
    if (!canWrite || cpUnavailable) return;
    setSaving(true);
    setBannerMsg(null);
    try {
      const res = await rotateAdminAPIKey(keyRec.key_id, {
        tenant_id: keyRec.tenant_id,
        name: keyRec.name,
        permissions: keyRec.permissions,
        data_scopes: keyRec.data_scopes,
        expires_at: keyRec.expires_at ?? null,
        expected_revision: keyRec.revision,
        change_summary: `rotate api key ${keyRec.key_id}`,
      });
      setCopiedKey(false);
      setRevealedKey({
        keyId: res.api_key.key_id,
        name: res.api_key.name,
        prefix: res.api_key.key_prefix,
        plaintext: res.plaintext_key,
      });
      setBannerMsg({
        kind: "ok",
        text: t("tenants.apiKeysRotatedSuccess", { rev: res.global_revision }),
      });
      await loadApiKeys();
    } catch (err) {
      setBannerMsg({ kind: "err", text: formatCpError(err) });
    } finally {
      setSaving(false);
    }
  };

  const handleConfirmRevokeAPIKey = async () => {
    if (!pendingRevokeKey || !canWrite || cpUnavailable) return;
    const target = pendingRevokeKey;
    setSaving(true);
    setBannerMsg(null);
    try {
      const res = await revokeAdminAPIKey(target.key_id, {
        tenant_id: target.tenant_id,
        expected_revision: target.revision,
        change_summary: `revoke api key ${target.key_id}`,
      });
      setPendingRevokeKey(null);
      setBannerMsg({
        kind: "ok",
        text: t("tenants.apiKeysRevokedSuccess", {
          name: target.name,
          rev: res.global_revision,
        }),
      });
      await loadApiKeys();
    } catch (err) {
      setPendingRevokeKey(null);
      setBannerMsg({ kind: "err", text: formatCpError(err) });
    } finally {
      setSaving(false);
    }
  };

  const handleCopyPlaintextKey = async () => {
    if (!revealedKey) return;
    try {
      await navigator.clipboard?.writeText(revealedKey.plaintext);
      setCopiedKey(true);
    } catch {
      setCopiedKey(false);
    }
  };

  const filteredApiKeys = useMemo(() => {
    const permQ = keyPermFilter.trim().toLowerCase();
    const scopeQ = keyScopeFilter.trim().toLowerCase();
    return apiKeys.filter((item) => {
      if (keyTenantFilter && item.tenant_id !== keyTenantFilter) return false;
      if (keyStatusFilter && item.status !== keyStatusFilter) return false;
      if (permQ && !item.permissions.some((p) => p.toLowerCase().includes(permQ))) return false;
      if (scopeQ && !item.data_scopes.some((s) => s.toLowerCase().includes(scopeQ))) return false;
      return true;
    });
  }, [apiKeys, keyPermFilter, keyScopeFilter, keyStatusFilter, keyTenantFilter]);

  const simResult = useMemo(() => {
    const orgs = simInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (orgs.length === 0) return [];
    const suspended = new Set(tenants.filter((x) => x.status === "suspended").map((x) => x.tenant_id));
    const byTenant = new Map<string, { permissions: Set<string>; scopes: Set<string> }>();
    for (const m of mappings) {
      if (!m.enabled || suspended.has(m.tenant_id)) continue;
      if (!orgs.includes(m.organization)) continue;
      const entry = byTenant.get(m.tenant_id) ?? { permissions: new Set(), scopes: new Set() };
      m.permissions.forEach((p) => entry.permissions.add(p));
      m.data_scopes.forEach((s) => entry.scopes.add(s));
      byTenant.set(m.tenant_id, entry);
    }
    return Array.from(byTenant.entries()).map(([tenantId, v]) => ({
      tenantId,
      permissions: Array.from(v.permissions),
      scopes: Array.from(v.scopes),
    }));
  }, [mappings, simInput, tenants]);

  const totalTenantPages = Math.max(1, Math.ceil(tenants.length / tenantPageSize));
  const safeTenantPage = Math.min(tenantPage, totalTenantPages);
  const pagedTenants = useMemo(
    () => tenants.slice((safeTenantPage - 1) * tenantPageSize, safeTenantPage * tenantPageSize),
    [safeTenantPage, tenantPageSize, tenants],
  );

  const totalMappingPages = Math.max(1, Math.ceil(mappings.length / mappingPageSize));
  const safeMappingPage = Math.min(mappingPage, totalMappingPages);
  const pagedMappings = useMemo(
    () => mappings.slice((safeMappingPage - 1) * mappingPageSize, safeMappingPage * mappingPageSize),
    [mappingPageSize, mappings, safeMappingPage],
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">{t("tenants.title")}</h1>
          <p className="mt-1 text-sm text-slate-600">{t("tenants.subtitle")}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link
            to="/audit?kind=mutation"
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <span>{t("tenants.viewAudit")}</span>
          </Link>
          <button
            type="button"
            onClick={() => {
              void loadAll();
              if (activeTab === "api-keys") {
                void loadApiKeys();
              }
              if (activeTab === "oidc") {
                void loadOidcProviders();
              }
            }}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading || apiKeysLoading || oidcLoading ? "animate-spin" : ""}`}
            />
            <span>{t("ops.refresh")}</span>
          </button>
        </div>
      </div>

      <div role="tablist" className="inline-flex rounded-xl border border-slate-200 bg-white p-1 shadow-2xs">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "overview"}
          onClick={() => {
            clearRevealedKey();
            setActiveTab("overview");
          }}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-medium transition ${
            activeTab === "overview"
              ? "bg-slate-900 text-white shadow-xs"
              : "text-slate-600 hover:text-slate-900"
          }`}
        >
          <Building2 className="h-3.5 w-3.5" />
          <span>{t("tenants.tabOverview")}</span>
        </button>
        {canReadApiKeys && (
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "api-keys"}
            onClick={() => setActiveTab("api-keys")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-medium transition ${
              activeTab === "api-keys"
                ? "bg-slate-900 text-white shadow-xs"
                : "text-slate-600 hover:text-slate-900"
            }`}
          >
            <KeyRound className="h-3.5 w-3.5" />
            <span>{t("tenants.tabApiKeys")}</span>
          </button>
        )}
        {canReadOidc && (
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "oidc"}
            onClick={() => setActiveTab("oidc")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-medium transition ${
              activeTab === "oidc"
                ? "bg-slate-900 text-white shadow-xs"
                : "text-slate-600 hover:text-slate-900"
            }`}
          >
            <Shield className="h-3.5 w-3.5" />
            <span>{t("tenants.tabOidc")}</span>
          </button>
        )}
      </div>

      {cpUnavailable && (
        <div className="flex items-start gap-2.5 rounded-2xl border border-amber-200 bg-amber-50 p-4 text-xs text-amber-900">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
          <span>{t("cp.notConfiguredBanner")}</span>
        </div>
      )}

      {!canWrite && (
        <div className="rounded-2xl border border-slate-200 bg-slate-100/70 px-4 py-3 text-xs text-slate-600">
          {t("cp.readOnlyNotice")}
        </div>
      )}

      {bannerMsg && (
        <div
          role={bannerMsg.kind === "err" ? "alert" : "status"}
          className={`flex items-center gap-2 rounded-2xl border px-4 py-3 text-xs font-medium ${
            bannerMsg.kind === "ok"
              ? "border-emerald-200 bg-emerald-50 text-emerald-800"
              : "border-rose-200 bg-rose-50 text-rose-800"
          }`}
        >
          {bannerMsg.kind === "ok" ? (
            <CheckCircle2 className="h-4 w-4 shrink-0" />
          ) : (
            <AlertTriangle className="h-4 w-4 shrink-0" />
          )}
          <span>{bannerMsg.text}</span>
        </div>
      )}

      {activeTab === "overview" && (
        <>
          {/* Tenant Registry */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Building2 className="h-4 w-4 text-indigo-600" />
            <span>{t("tenants.listTitle")}</span>
          </div>
          {canWritePlatform && !cpUnavailable && (
            <form onSubmit={(e) => void handleCreateTenant(e)} className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={newTenantId}
                onChange={(e) => setNewTenantId(e.target.value)}
                placeholder={t("tenants.tenantId")}
                className="rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
              />
              <input
                type="text"
                value={newTenantName}
                onChange={(e) => setNewTenantName(e.target.value)}
                placeholder={t("tenants.displayName")}
                className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
              />
              <button
                type="submit"
                disabled={saving || !newTenantId.trim()}
                className="inline-flex items-center gap-1 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("tenants.createButton")}</span>
              </button>
            </form>
          )}
        </div>

        <div className="mt-4 overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
            <thead className="bg-slate-50 font-semibold text-slate-600">
              <tr>
                <th className="px-3 py-2.5">{t("tenants.tenantId")}</th>
                <th className="px-3 py-2.5">{t("tenants.displayName")}</th>
                <th className="px-3 py-2.5">{t("tenants.status")}</th>
                <th className="px-3 py-2.5 text-right">{t("kb.tableActions")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loading ? (
                <tr>
                  <td colSpan={4} className="px-3 py-6 text-center text-slate-400">
                    {t("app.loading")}
                  </td>
                </tr>
              ) : tenants.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-3 py-6 text-center text-slate-500">
                    {t("tenants.empty")}
                  </td>
                </tr>
              ) : (
                pagedTenants.map((rec) => (
                <tr key={rec.tenant_id}>
                  <td className="px-3 py-2.5 font-mono font-medium text-slate-900">
                    <span>{rec.tenant_id}</span>
                    {rec._staticBaseline && (
                      <span className="ml-2 inline-flex rounded-full bg-slate-100 px-2 py-0.5 font-sans text-[10px] font-medium text-slate-600">
                        {t("tenants.staticBaseline")}
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-2.5 text-slate-700">{rec.display_name}</td>
                  <td className="px-3 py-2.5">
                    <span
                      className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium ${
                        rec.status === "active"
                          ? "bg-emerald-50 text-emerald-700"
                          : "bg-rose-50 text-rose-700"
                      }`}
                    >
                      {rec.status === "active"
                        ? t("tenants.statusActive")
                        : t("tenants.statusSuspended")}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      {canReadAudit && (
                        <Link
                          to="/audit?kind=mutation"
                          className="rounded-lg border border-slate-200 px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
                        >
                          {t("tenants.viewAudit")}
                        </Link>
                      )}
                      {canWritePlatform && !cpUnavailable && (
                      rec.status === "active" ? (
                        <button
                          type="button"
                          disabled={saving}
                          onClick={() => setPendingSuspend(rec)}
                          className="rounded-lg border border-rose-200 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                        >
                          {t("tenants.suspend")}
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={saving}
                          onClick={() => void handleToggleTenantStatus(rec, "active")}
                          className="rounded-lg border border-emerald-200 px-2.5 py-1 text-xs font-medium text-emerald-700 hover:bg-emerald-50"
                        >
                          {t("tenants.activate")}
                        </button>
                      )
                    )}
                    </div>
                  </td>
                </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        {tenants.length > 0 && (
          <div className="mt-3 -mx-5 -mb-5 overflow-hidden rounded-b-2xl">
            <Pagination
              page={safeTenantPage}
              pageSize={tenantPageSize}
              total={tenants.length}
              pageSizeOptions={TENANTS_PAGE_SIZE_OPTIONS}
              loading={loading}
              onPageChange={setTenantPage}
              onPageSizeChange={(nextSize) => {
                setTenantPageSize(nextSize);
                setTenantPage(1);
              }}
            />
          </div>
        )}
      </section>

      {/* Org Mapping Matrix */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Shield className="h-4 w-4 text-indigo-600" />
            <span>{t("tenants.mappingsTitle")}</span>
          </div>
          {canWritePlatform && !cpUnavailable && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  const nextTotal = mappings.length + 1;
                  setMappings((prev) => [
                    ...prev,
                    withRowKey({
                      organization: "",
                      tenant_id: tenants[0]?.tenant_id ?? "tenant-local",
                      permissions: [...ROLE_PRESETS.viewer],
                      data_scopes: ["docs"],
                      enabled: true,
                    }),
                  ]);
                  setMappingPage(Math.max(1, Math.ceil(nextTotal / mappingPageSize)));
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("tenants.addMapping")}</span>
              </button>
              <button
                type="button"
                disabled={saving}
                onClick={() => void handleSaveMappings()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-700 disabled:opacity-60"
              >
                <Save className="h-3.5 w-3.5" />
                <span>{t("tenants.saveMappings")}</span>
              </button>
            </div>
          )}
        </div>

        <div className="mt-4 space-y-3">
          {pagedMappings.map((m) => {
            const preset = detectPreset(m.permissions);
            const rowKey = m._rowKey;
            return (
              <div
                key={rowKey}
                className="grid gap-2.5 rounded-xl border border-slate-200 bg-slate-50/70 p-3 md:grid-cols-12"
              >
                <label className="text-[11px] font-medium text-slate-600 md:col-span-2">
                  {t("tenants.orgCol")}
                  <input
                    type="text"
                    disabled={!canWritePlatform || cpUnavailable}
                    value={m.organization}
                    onChange={(e) =>
                      setMappings((prev) =>
                        prev.map((row) =>
                          row._rowKey === rowKey ? { ...row, organization: e.target.value } : row,
                        ),
                      )
                    }
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                  />
                </label>
                <label className="text-[11px] font-medium text-slate-600 md:col-span-2">
                  {t("tenants.tenantId")}
                  <input
                    type="text"
                    disabled={!canWritePlatform || cpUnavailable}
                    value={m.tenant_id}
                    onChange={(e) =>
                      setMappings((prev) =>
                        prev.map((row) =>
                          row._rowKey === rowKey ? { ...row, tenant_id: e.target.value } : row,
                        ),
                      )
                    }
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                  />
                </label>
                <label className="text-[11px] font-medium text-slate-600 md:col-span-2">
                  {t("tenants.rolePreset")}
                  <select
                    disabled={!canWritePlatform || cpUnavailable}
                    value={preset}
                    onChange={(e) => {
                      const chosen = ROLE_PRESETS[e.target.value];
                      if (!chosen) return;
                      setMappings((prev) =>
                        prev.map((row) =>
                          row._rowKey === rowKey ? { ...row, permissions: [...chosen] } : row,
                        ),
                      );
                    }}
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs disabled:bg-slate-100"
                  >
                    <option value="viewer">{t("tenants.presetViewer")}</option>
                    <option value="tenant_admin">{t("tenants.presetTenantAdmin")}</option>
                    <option value="platform_ops">{t("tenants.presetPlatformOps")}</option>
                    <option value="custom">{t("tenants.presetCustom")}</option>
                  </select>
                </label>
                <label className="text-[11px] font-medium text-slate-600 md:col-span-3">
                  {t("tenants.permissionsCol")}
                  <input
                    type="text"
                    disabled={!canWritePlatform || cpUnavailable}
                    value={m.permissions.join(", ")}
                    onChange={(e) =>
                      setMappings((prev) =>
                        prev.map((row) =>
                          row._rowKey === rowKey
                            ? {
                                ...row,
                                permissions: e.target.value
                                  .split(",")
                                  .map((s) => s.trim())
                                  .filter(Boolean),
                              }
                            : row,
                        ),
                      )
                    }
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                  />
                </label>
                <label className="text-[11px] font-medium text-slate-600 md:col-span-2">
                  {t("tenants.scopesCol")}
                  <input
                    type="text"
                    disabled={!canWritePlatform || cpUnavailable}
                    value={m.data_scopes.join(", ")}
                    onChange={(e) =>
                      setMappings((prev) =>
                        prev.map((row) =>
                          row._rowKey === rowKey
                            ? {
                                ...row,
                                data_scopes: e.target.value
                                  .split(",")
                                  .map((s) => s.trim())
                                  .filter(Boolean),
                              }
                            : row,
                        ),
                      )
                    }
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                  />
                </label>
                <div className="flex items-end justify-between gap-2 md:col-span-1">
                  <label className="inline-flex items-center gap-1 text-[11px] text-slate-600">
                    <input
                      type="checkbox"
                      disabled={!canWritePlatform || cpUnavailable}
                      checked={m.enabled}
                      onChange={(e) =>
                        setMappings((prev) =>
                          prev.map((row) =>
                            row._rowKey === rowKey ? { ...row, enabled: e.target.checked } : row,
                          ),
                        )
                      }
                    />
                    <span>{t("tenants.enabledCol")}</span>
                  </label>
                  {canWritePlatform && !cpUnavailable && (
                    <button
                      type="button"
                      aria-label={t("kb.delete")}
                      onClick={() =>
                        setMappings((prev) => prev.filter((row) => row._rowKey !== rowKey))
                      }
                      className="rounded p-1 text-rose-600 hover:bg-rose-50"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
        {mappings.length > 0 && (
          <div className="mt-4 -mx-5 -mb-5 overflow-hidden rounded-b-2xl">
            <Pagination
              page={safeMappingPage}
              pageSize={mappingPageSize}
              total={mappings.length}
              pageSizeOptions={TENANTS_PAGE_SIZE_OPTIONS}
              loading={loading}
              onPageChange={setMappingPage}
              onPageSizeChange={(nextSize) => {
                setMappingPageSize(nextSize);
                setMappingPage(1);
              }}
            />
          </div>
        )}
      </section>

      {/* Permission Simulator */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
        <h2 className="text-sm font-semibold text-slate-900">{t("tenants.simulatorTitle")}</h2>
        <p className="mt-1 text-xs text-slate-500">{t("tenants.simulatorHint")}</p>
        <input
          type="text"
          value={simInput}
          onChange={(e) => setSimInput(e.target.value)}
          placeholder={t("tenants.simulatorPlaceholder")}
          className="mt-3 block w-full max-w-lg rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs"
        />
        {simInput.trim() && (
          <div className="mt-3">
            {simResult.length === 0 ? (
              <p className="text-xs font-medium text-rose-600">{t("tenants.simulatorEmpty")}</p>
            ) : (
              <div className="grid gap-3 md:grid-cols-2">
                {simResult.map((entry) => (
                  <div
                    key={entry.tenantId}
                    className="rounded-xl border border-indigo-100 bg-indigo-50/40 p-3 text-xs"
                  >
                    <div className="font-mono font-semibold text-indigo-900">{entry.tenantId}</div>
                    <div className="mt-1.5 text-slate-600">
                      Scopes: <span className="font-mono">{entry.scopes.join(", ")}</span>
                    </div>
                    <div className="mt-1 text-slate-600">
                      Permissions:{" "}
                      <span className="font-mono">{entry.permissions.join(", ")}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>
        </>
      )}

      {activeTab === "api-keys" && (
        <div className="space-y-6">
          {canWrite && !cpUnavailable && (
            <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <KeyRound className="h-4 w-4 text-indigo-600" />
                <span>{t("tenants.apiKeysCreateTitle")}</span>
              </div>
              <p className="mt-1 text-xs text-slate-500">{t("tenants.apiKeysSubtitle")}</p>

              <form onSubmit={(e) => void handleCreateAPIKey(e)} className="mt-4 grid gap-3 md:grid-cols-12">
                <label className="text-xs font-medium text-slate-700 md:col-span-3">
                  {t("tenants.apiKeysName")}
                  <input
                    type="text"
                    required
                    value={newKeyName}
                    onChange={(e) => setNewKeyName(e.target.value)}
                    placeholder={t("tenants.apiKeysNamePlaceholder")}
                    className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
                  />
                </label>
                <label className="text-xs font-medium text-slate-700 md:col-span-2">
                  {t("tenants.apiKeysTenant")}
                  <select
                    value={newKeyTenantId}
                    onChange={(e) => setNewKeyTenantId(e.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  >
                    {(tenants.length > 0
                      ? tenants.map((x) => x.tenant_id)
                      : [identity?.tenant_id ?? "tenant-acme"]
                    ).map((tid) => (
                      <option key={tid} value={tid}>
                        {tid}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="text-xs font-medium text-slate-700 md:col-span-3">
                  {t("tenants.apiKeysPermissions")}
                  <input
                    type="text"
                    required
                    value={newKeyPerms}
                    onChange={(e) => setNewKeyPerms(e.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
                  />
                </label>
                <label className="text-xs font-medium text-slate-700 md:col-span-2">
                  {t("tenants.apiKeysScopes")}
                  <input
                    type="text"
                    required
                    value={newKeyScopes}
                    onChange={(e) => {
                      newKeyScopesDirtyRef.current = true;
                      setNewKeyScopes(e.target.value);
                    }}
                    className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
                  />
                </label>
                <label className="text-xs font-medium text-slate-700 md:col-span-2">
                  {t("tenants.apiKeysExpiresAt")}
                  <input
                    type="text"
                    value={newKeyExpiresAt}
                    onChange={(e) => setNewKeyExpiresAt(e.target.value)}
                    placeholder="2027-01-01T00:00:00Z"
                    className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
                  />
                </label>
                <div className="flex justify-end md:col-span-12">
                  <button
                    type="submit"
                    disabled={saving || !newKeyName.trim()}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    <span>{saving ? t("tenants.apiKeysCreating") : t("tenants.apiKeysCreateButton")}</span>
                  </button>
                </div>
              </form>
            </section>
          )}

          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Shield className="h-4 w-4 text-indigo-600" />
                <span>{t("tenants.apiKeysTitle")}</span>
              </div>
              <div className="flex flex-wrap items-end gap-2">
                <label className="text-[11px] font-medium text-slate-600">
                  {t("tenants.apiKeysFilterTenant")}
                  <select
                    value={keyTenantFilter}
                    onChange={(e) => setKeyTenantFilter(e.target.value)}
                    className="mt-1 block rounded-lg border border-slate-300 bg-white px-2.5 py-1 font-mono text-xs"
                  >
                    <option value="">{t("tenants.apiKeysFilterAll")}</option>
                    {tenants.map((rec) => (
                      <option key={rec.tenant_id} value={rec.tenant_id}>
                        {rec.tenant_id}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="text-[11px] font-medium text-slate-600">
                  {t("tenants.apiKeysFilterStatus")}
                  <select
                    value={keyStatusFilter}
                    onChange={(e) => setKeyStatusFilter(e.target.value as "" | "active" | "revoked")}
                    className="mt-1 block rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs"
                  >
                    <option value="">{t("tenants.apiKeysFilterAll")}</option>
                    <option value="active">{t("tenants.apiKeysStatusActive")}</option>
                    <option value="revoked">{t("tenants.apiKeysStatusRevoked")}</option>
                  </select>
                </label>
                <label className="text-[11px] font-medium text-slate-600">
                  {t("tenants.apiKeysFilterPermission")}
                  <input
                    type="text"
                    value={keyPermFilter}
                    onChange={(e) => setKeyPermFilter(e.target.value)}
                    placeholder="search:read"
                    className="mt-1 block w-32 rounded-lg border border-slate-300 px-2.5 py-1 font-mono text-xs"
                  />
                </label>
                <label className="text-[11px] font-medium text-slate-600">
                  {t("tenants.apiKeysFilterScope")}
                  <input
                    type="text"
                    value={keyScopeFilter}
                    onChange={(e) => setKeyScopeFilter(e.target.value)}
                    placeholder="docs"
                    className="mt-1 block w-28 rounded-lg border border-slate-300 px-2.5 py-1 font-mono text-xs"
                  />
                </label>
              </div>
            </div>

            <div className="mt-4 overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                <thead className="bg-slate-50 font-semibold text-slate-600">
                  <tr>
                    <th className="px-3 py-2.5">{t("tenants.apiKeysColPrefix")}</th>
                    <th className="px-3 py-2.5">{t("tenants.apiKeysColName")}</th>
                    <th className="px-3 py-2.5">{t("tenants.apiKeysColTenant")}</th>
                    <th className="px-3 py-2.5">{t("tenants.apiKeysColPermissions")}</th>
                    <th className="px-3 py-2.5">{t("tenants.apiKeysColScopes")}</th>
                    <th className="px-3 py-2.5">{t("tenants.apiKeysColStatus")}</th>
                    <th className="px-3 py-2.5">{t("tenants.apiKeysColExpires")}</th>
                    <th className="px-3 py-2.5">{t("tenants.apiKeysColLastUsed")}</th>
                    <th className="px-3 py-2.5 text-right">{t("kb.tableActions")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {apiKeysLoading ? (
                    <tr>
                      <td colSpan={9} className="px-3 py-6 text-center text-slate-400">
                        {t("app.loading")}
                      </td>
                    </tr>
                  ) : filteredApiKeys.length === 0 ? (
                    <tr>
                      <td colSpan={9} className="px-3 py-6 text-center text-slate-500">
                        {t("tenants.apiKeysEmpty")}
                      </td>
                    </tr>
                  ) : (
                    filteredApiKeys.map((k) => (
                      <tr key={k.key_id}>
                        <td className="px-3 py-2.5 font-mono font-medium text-slate-900">
                          {k.key_prefix}
                        </td>
                        <td className="px-3 py-2.5 text-slate-800">{k.name}</td>
                        <td className="px-3 py-2.5 font-mono text-slate-700">{k.tenant_id}</td>
                        <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600">
                          {k.permissions.join(", ")}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600">
                          {k.data_scopes.join(", ")}
                        </td>
                        <td className="px-3 py-2.5">
                          <span
                            className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium ${
                              k.status === "active"
                                ? "bg-emerald-50 text-emerald-700"
                                : "bg-rose-50 text-rose-700"
                            }`}
                          >
                            {k.status === "active"
                              ? t("tenants.apiKeysStatusActive")
                              : t("tenants.apiKeysStatusRevoked")}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 text-slate-500">
                          {k.expires_at ? new Date(k.expires_at).toLocaleString(locale) : t("tenants.apiKeysNever")}
                        </td>
                        <td className="px-3 py-2.5 text-slate-500">
                          {k.last_used_at ? new Date(k.last_used_at).toLocaleString(locale) : t("tenants.apiKeysNever")}
                        </td>
                        <td className="px-3 py-2.5 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            {canReadAudit && (
                              <Link
                                to="/audit?kind=mutation"
                                className="rounded-lg border border-slate-200 px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
                              >
                                {t("tenants.viewAudit")}
                              </Link>
                            )}
                          {canWrite && !cpUnavailable && k.status === "active" && (
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                disabled={saving}
                                onClick={() => void handleRotateAPIKey(k)}
                                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-60"
                              >
                                <RotateCw className="h-3 w-3" />
                                <span>{t("tenants.apiKeysRotate")}</span>
                              </button>
                              <button
                                type="button"
                                disabled={saving}
                                onClick={() => setPendingRevokeKey(k)}
                                className="inline-flex items-center gap-1 rounded-lg border border-rose-200 px-2 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-60"
                              >
                                <Trash2 className="h-3 w-3" />
                                <span>{t("tenants.apiKeysRevoke")}</span>
                              </button>
                            </div>
                          )}
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {revealedKey && (
        <div
          role="dialog"
          aria-modal="true"
          onClick={(e) => {
            if (e.target === e.currentTarget) {
              clearRevealedKey();
            }
          }}
          className="fixed inset-0 z-30 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-lg rounded-2xl bg-white p-6 shadow-xl">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900">
                {t("tenants.apiKeysModalTitle")}
              </h2>
              <button
                type="button"
                onClick={clearRevealedKey}
                className="rounded p-1 text-slate-400 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="mt-3 flex items-start gap-2 rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
              <span>{t("tenants.apiKeysOnceWarning")}</span>
            </div>
            <div className="mt-4 rounded-xl border border-slate-200 bg-slate-900 p-3 font-mono text-xs break-all text-emerald-300 select-all">
              {revealedKey.plaintext}
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => void handleCopyPlaintextKey()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                {copiedKey ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copiedKey ? t("tenants.apiKeysCopied") : t("tenants.apiKeysCopy")}</span>
              </button>
              <button
                type="button"
                onClick={clearRevealedKey}
                className="rounded-xl bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-700"
              >
                {t("tenants.apiKeysDoneButton")}
              </button>
            </div>
          </div>
        </div>
      )}

      {pendingRevokeKey && (
        <div
          role="dialog"
          aria-modal="true"
          onClick={(e) => {
            if (e.target === e.currentTarget && !saving) {
              setPendingRevokeKey(null);
            }
          }}
          className="fixed inset-0 z-30 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-2xl bg-white p-6 shadow-lg">
            <p className="text-sm text-slate-800">
              {t("tenants.apiKeysConfirmRevoke", {
                name: pendingRevokeKey.name,
                prefix: pendingRevokeKey.key_prefix,
              })}
            </p>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                disabled={saving}
                onClick={() => setPendingRevokeKey(null)}
                className="rounded-xl border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700"
              >
                {t("kb.cancel")}
              </button>
              <button
                type="button"
                disabled={saving}
                onClick={() => void handleConfirmRevokeAPIKey()}
                className="rounded-xl bg-rose-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-rose-500 disabled:opacity-60"
              >
                {t("tenants.apiKeysConfirmRevokeButton")}
              </button>
            </div>
          </div>
        </div>
      )}

      {pendingSuspend && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-30 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-2xl bg-white p-6 shadow-lg">
            <p className="text-sm text-slate-800">
              {t("tenants.confirmSuspend", { id: pendingSuspend.tenant_id })}
            </p>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setPendingSuspend(null)}
                className="rounded-xl border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700"
              >
                {t("kb.cancel")}
              </button>
              <button
                type="button"
                disabled={saving}
                onClick={() => void handleToggleTenantStatus(pendingSuspend, "suspended")}
                className="rounded-xl bg-rose-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-rose-500 disabled:opacity-60"
              >
                {t("tenants.suspend")}
              </button>
            </div>
          </div>
        </div>
      )}

      {activeTab === "oidc" && (
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Shield className="h-4 w-4 text-indigo-600" />
                <span>{t("tenants.oidcTitle")}</span>
              </div>
              <p className="mt-1 text-xs text-slate-500">{t("tenants.oidcSubtitle")}</p>
            </div>
            {canWriteOidc && (
              <button
                type="button"
                disabled={!oidcEncryptionConfigured}
                onClick={openCreateOidc}
                className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("tenants.oidcAdd")}</span>
              </button>
            )}
          </div>
          {!oidcEncryptionConfigured && (
            <div className="mt-3 flex items-start gap-2 rounded-xl border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600" />
              <span>{t("tenants.oidcEncryptionMissing")}</span>
            </div>
          )}
          {oidcProviders.length === 0 ? (
            <p className="mt-4 text-xs text-slate-500">{t("tenants.oidcEmpty")}</p>
          ) : (
            <div className="mt-4 space-y-2.5">
              {oidcProviders.map((op) => (
                <div
                  key={op.provider_id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 p-3.5"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-slate-900">
                        {op.display_name}
                      </span>
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-600">
                        {op.provider_id}
                      </span>
                      {op.secret_configured && (
                        <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-[10px] font-medium text-emerald-700">
                          {t("models.dynamicSecretConfigured")}
                        </span>
                      )}
                    </div>
                    <div className="mt-1 truncate font-mono text-xs text-slate-600">
                      {op.issuer} · client: {op.client_id} · claim: {op.groups_claim} · r
                      {op.revision}
                    </div>
                  </div>
                  {canWriteOidc && (
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => openEditOidc(op)}
                        className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                      >
                        {t("models.dynamicEdit")}
                      </button>
                      <button
                        type="button"
                        onClick={() => setPendingDeleteOidc(op)}
                        className="inline-flex items-center gap-1 rounded-lg border border-rose-200 px-2.5 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-50"
                      >
                        <Trash2 className="h-3 w-3" />
                        <span>{t("models.dynamicDelete")}</span>
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {oidcModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-30 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <form
            onSubmit={handleSaveOidc}
            className="w-full max-w-lg space-y-3 rounded-2xl bg-white p-6 shadow-lg"
          >
            <h3 className="text-sm font-semibold text-slate-900">
              {oidcEditing
                ? t("tenants.oidcModalEditTitle", { id: oidcEditing.provider_id })
                : t("tenants.oidcModalCreateTitle")}
            </h3>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs text-slate-700">
                <span>{t("tenants.oidcProviderId")}</span>
                <input
                  type="text"
                  required
                  disabled={Boolean(oidcEditing)}
                  value={oidcProviderId}
                  onChange={(e) => setOidcProviderId(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono disabled:bg-slate-100"
                />
              </label>
              <label className="block text-xs text-slate-700">
                <span>{t("tenants.oidcDisplayName")}</span>
                <input
                  type="text"
                  required
                  value={oidcDisplayName}
                  onChange={(e) => setOidcDisplayName(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
                />
              </label>
            </div>
            <label className="block text-xs text-slate-700">
              <span>{t("tenants.oidcIssuer")}</span>
              <input
                type="url"
                required
                value={oidcIssuer}
                onChange={(e) => setOidcIssuer(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </label>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs text-slate-700">
                <span>{t("tenants.oidcClientId")}</span>
                <input
                  type="text"
                  required
                  value={oidcClientId}
                  onChange={(e) => setOidcClientId(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                />
              </label>
              <label className="block text-xs text-slate-700">
                <span>{t("tenants.oidcGroupsClaim")}</span>
                <input
                  type="text"
                  value={oidcGroupsClaim}
                  onChange={(e) => setOidcGroupsClaim(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                />
              </label>
            </div>
            <label className="block text-xs text-slate-700">
              <span>{t("tenants.oidcRedirectUri")}</span>
              <input
                type="url"
                required
                value={oidcRedirectUri}
                onChange={(e) => setOidcRedirectUri(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </label>
            <label className="block text-xs text-slate-700">
              <span>{t("tenants.oidcAllowedHosts")}</span>
              <input
                type="text"
                required
                value={oidcAllowedHosts}
                onChange={(e) => setOidcAllowedHosts(e.target.value)}
                placeholder="idp.example.com"
                className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </label>
            <label className="block text-xs text-slate-700">
              <span>{t("tenants.oidcScopes")}</span>
              <input
                type="text"
                value={oidcScopes}
                onChange={(e) => setOidcScopes(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </label>
            <label className="block text-xs text-slate-700">
              <span>{t("tenants.oidcClientSecret")}</span>
              <input
                type="password"
                required={!oidcEditing}
                value={oidcClientSecret}
                onChange={(e) => setOidcClientSecret(e.target.value)}
                autoComplete="new-password"
                className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
              {oidcEditing && (
                <span className="mt-1 block text-[11px] text-slate-500">
                  {t("tenants.oidcClientSecretEditHint")}
                </span>
              )}
            </label>
            <label className="inline-flex items-center gap-2 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={oidcEnabled}
                onChange={(e) => setOidcEnabled(e.target.checked)}
              />
              <span>{t("tenants.oidcEnabled")}</span>
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setOidcModalOpen(false)}
                className="rounded-xl border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700"
              >
                {t("kb.cancel")}
              </button>
              <button
                type="submit"
                disabled={saving}
                className="rounded-xl bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                {t("models.dynamicSave")}
              </button>
            </div>
          </form>
        </div>
      )}

      {pendingDeleteOidc && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-30 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-2xl bg-white p-6 shadow-lg">
            <p className="text-sm text-slate-800">
              {t("tenants.oidcConfirmDelete", { id: pendingDeleteOidc.provider_id })}
            </p>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setPendingDeleteOidc(null)}
                className="rounded-xl border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700"
              >
                {t("kb.cancel")}
              </button>
              <button
                type="button"
                disabled={saving}
                onClick={() => void handleConfirmDeleteOidc()}
                className="rounded-xl bg-rose-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-rose-500 disabled:opacity-60"
              >
                {t("models.dynamicDelete")}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
