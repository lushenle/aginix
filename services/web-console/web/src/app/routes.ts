import {
  Activity,
  BookOpen,
  Building2,
  Cpu,
  FlaskConical,
  Gauge,
  GitBranch,
  Search,
  ShieldAlert,
  SlidersHorizontal,
} from "lucide-react";
import type { MessageKey } from "../i18n";

export type NavGroupId = "workspace" | "tenantAdmin" | "platformOps";

export interface NavItem {
  to: string;
  labelKey: MessageKey;
  permission: string;
  anyPermissions?: string[];
  group: NavGroupId;
  icon: typeof Search;
}

export interface NavGroup {
  id: NavGroupId;
  labelKey: MessageKey;
}

export const NAV_GROUPS: NavGroup[] = [
  { id: "workspace", labelKey: "nav.groupWorkspace" },
  { id: "tenantAdmin", labelKey: "nav.groupTenantAdmin" },
  { id: "platformOps", labelKey: "nav.groupPlatformOps" },
];

export const NAV_ITEMS: NavItem[] = [
  {
    to: "/search",
    labelKey: "nav.search",
    permission: "search:read",
    group: "workspace",
    icon: Search,
  },
  {
    to: "/kb",
    labelKey: "nav.kb",
    permission: "documents:read",
    group: "tenantAdmin",
    icon: BookOpen,
  },
  {
    to: "/audit",
    labelKey: "nav.audit",
    permission: "audit:read",
    group: "tenantAdmin",
    icon: ShieldAlert,
  },
  {
    to: "/quota",
    labelKey: "nav.quota",
    permission: "quota:read",
    group: "tenantAdmin",
    icon: Gauge,
  },
  {
    to: "/ops",
    labelKey: "nav.ops",
    permission: "ops:read",
    group: "platformOps",
    icon: Activity,
  },
  {
    to: "/traces",
    labelKey: "nav.traces",
    permission: "audit:read",
    anyPermissions: ["audit:read", "ops:read"],
    group: "platformOps",
    icon: GitBranch,
  },
  {
    to: "/tenants",
    labelKey: "nav.tenants",
    permission: "policy:read",
    anyPermissions: ["policy:read", "ops:read"],
    group: "platformOps",
    icon: Building2,
  },
  {
    to: "/policies",
    labelKey: "nav.policies",
    permission: "policy:read",
    anyPermissions: ["policy:read", "ops:read"],
    group: "platformOps",
    icon: SlidersHorizontal,
  },
  {
    to: "/models",
    labelKey: "nav.models",
    permission: "model:read",
    anyPermissions: ["model:read", "policy:read", "ops:read"],
    group: "platformOps",
    icon: Cpu,
  },
  {
    to: "/eval",
    labelKey: "nav.eval",
    permission: "eval:run",
    group: "platformOps",
    icon: FlaskConical,
  },
];

export function canAccessNavItem(item: NavItem, permissions: string[]): boolean {
  if (item.anyPermissions && item.anyPermissions.length > 0) {
    return item.anyPermissions.some((p) => permissions.includes(p));
  }
  return permissions.includes(item.permission);
}

export function getDefaultRouteForPermissions(permissions: string[]): string | null {
  const match = NAV_ITEMS.find((item) => canAccessNavItem(item, permissions));
  return match ? match.to : null;
}

export function resolveLandingRoute(requestedPath: string, permissions: string[]): string {
  const pathname = requestedPath.split(/[?#]/, 1)[0] || "/";
  if (pathname !== "/") {
    const matched = NAV_ITEMS.find(
      (item) => item.to === pathname || pathname.startsWith(`${item.to}/`),
    );
    if (matched && canAccessNavItem(matched, permissions)) {
      return requestedPath;
    }
  }
  return getDefaultRouteForPermissions(permissions) ?? "/search";
}
