import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  fetchAuthConfig,
  fetchAuthMe,
  loginWithDevSession,
  logoutSession,
  selectTenant,
  switchTenant,
} from "../../lib/api";
import type { AuthConfig, IdentityProjection } from "../../lib/types";

interface AuthContextValue {
  identity: IdentityProjection | null;
  authConfig: AuthConfig;
  isLoading: boolean;
  isLoggingOut: boolean;
  isSwitchingTenant: boolean;
  hasPermission: (permission: string) => boolean;
  signInWithDevSession: (token: string) => Promise<IdentityProjection>;
  completeTenantSelection: (
    tenantId: string,
  ) => Promise<{ next: string; identity: IdentityProjection | null }>;
  switchActiveTenant: (tenantId: string) => Promise<IdentityProjection | null>;
  signOut: () => Promise<void>;
  refreshIdentity: () => Promise<void>;
}

const DEFAULT_AUTH_CONFIG: AuthConfig = {
  github_oauth_enabled: true,
  dev_session_login_enabled: false,
  env: "production",
};

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({
  children,
  onSignedOut,
}: {
  children: ReactNode;
  onSignedOut?: () => void;
}) {
  const queryClient = useQueryClient();
  const [isLoggingOut, setIsLoggingOut] = useState(false);
  const [isSwitchingTenant, setIsSwitchingTenant] = useState(false);

  const configQuery = useQuery({
    queryKey: ["auth", "config"],
    queryFn: fetchAuthConfig,
    staleTime: 60_000,
    retry: false,
  });

  const meQuery = useQuery({
    queryKey: ["auth", "me"],
    queryFn: fetchAuthMe,
    staleTime: 30_000,
    retry: false,
  });

  const identity = meQuery.data ?? null;
  const authConfig = configQuery.data ?? DEFAULT_AUTH_CONFIG;

  const hasPermission = useCallback(
    (permission: string) => {
      if (!identity) {
        return false;
      }
      return identity.permissions.includes(permission);
    },
    [identity],
  );

  const signInWithDevSession = useCallback(
    async (token: string) => {
      const proj = await loginWithDevSession(token);
      queryClient.setQueryData(["auth", "me"], proj);
      return proj;
    },
    [queryClient],
  );

  const completeTenantSelection = useCallback(
    async (tenantId: string) => {
      const res = await selectTenant(tenantId);
      if (res.identity) {
        queryClient.setQueryData(["auth", "me"], res.identity);
      } else {
        await queryClient.invalidateQueries({ queryKey: ["auth", "me"] });
      }
      return { next: res.next, identity: res.identity ?? null };
    },
    [queryClient],
  );

  const switchActiveTenant = useCallback(
    async (tenantId: string) => {
      setIsSwitchingTenant(true);
      try {
        const res = await switchTenant(tenantId);
        // Purge all in-memory history and cached queries from the previous tenant before exposing the new identity.
        onSignedOut?.();
        queryClient.removeQueries({
          predicate: (query) => query.queryKey[0] !== "auth",
        });
        if (res.identity) {
          queryClient.setQueryData(["auth", "me"], res.identity);
          return res.identity;
        }
        await queryClient.invalidateQueries({ queryKey: ["auth", "me"] });
        return null;
      } finally {
        setIsSwitchingTenant(false);
      }
    },
    [onSignedOut, queryClient],
  );

  const signOut = useCallback(async () => {
    setIsLoggingOut(true);
    try {
      await logoutSession();
    } finally {
      queryClient.setQueryData(["auth", "me"], null);
      queryClient.removeQueries({
        predicate: (query) => query.queryKey[0] !== "auth",
      });
      onSignedOut?.();
      setIsLoggingOut(false);
    }
  }, [onSignedOut, queryClient]);

  const refreshIdentity = useCallback(async () => {
    await queryClient.invalidateQueries({ queryKey: ["auth", "me"] });
  }, [queryClient]);

  const value = useMemo<AuthContextValue>(
    () => ({
      identity,
      authConfig,
      isLoading: meQuery.isLoading || configQuery.isLoading,
      isLoggingOut,
      isSwitchingTenant,
      hasPermission,
      signInWithDevSession,
      completeTenantSelection,
      switchActiveTenant,
      signOut,
      refreshIdentity,
    }),
    [
      authConfig,
      completeTenantSelection,
      configQuery.isLoading,
      hasPermission,
      identity,
      isLoggingOut,
      isSwitchingTenant,
      meQuery.isLoading,
      refreshIdentity,
      signInWithDevSession,
      signOut,
      switchActiveTenant,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
