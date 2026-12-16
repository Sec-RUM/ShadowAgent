import { useEffect } from "react";
import { apiGet, ApiError } from "../api-client";
import { removeStorage, sanitizeSettingsForStorage, STORAGE_KEYS } from "../app-meta";
import type { AppSettings, AuthSession, OrgInfo, SessionUser, Toast } from "../types";
import type { OrgContext } from "./use-orgs";
import { useAdminConnection, useAdminResource } from "./use-admin-resource";

type Profile = {
  user: { id: string; name: string; email: string; role: string; created_at: string };
  org_id?: number | null;
  org_role?: string | null;
  orgs?: OrgInfo[];
};

function isPage(data: unknown) {
  return Array.isArray((data as { items?: unknown[] } | null)?.items);
}

// A manual key can only unlock views when requests actually use that key.
// A console session always uses its own bearer token and role.
export function useAdminKey(base: string, settings: AppSettings, enabled: boolean) {
  const source = useAdminConnection(base, settings, null, enabled);
  const result = useAdminResource<{ items: unknown[] }>(source, "/api/v1/logs?limit=1", isPage);
  return {
    adminKeyVerified: !!source && !!result.data && !result.error,
    adminKeyError: result.error ? "无法验证管理密钥 · " + result.error : "",
    verifying: result.busy,
    verifyKey: result.load,
  };
}

export function useConsoleSession({ apiBaseUrl, authSession, setAuthSession, setUser, setOrgContext, setSettings, addToast }: {
  apiBaseUrl: string;
  authSession: AuthSession | null;
  setAuthSession: (session: AuthSession | null) => void;
  setUser: (user: SessionUser | null) => void;
  setOrgContext: (value: OrgContext) => void;
  setSettings: (updater: (old: AppSettings) => AppSettings) => void;
  addToast: (message: string, type?: Toast["type"]) => void;
}) {
  useEffect(() => {
    if (!authSession) return;
    const controller = new AbortController();
    const expire = (message: string) => {
      controller.abort();
      removeStorage(STORAGE_KEYS.authSession);
      removeStorage(STORAGE_KEYS.session);
      setAuthSession(null);
      setSettings(sanitizeSettingsForStorage);
      setUser(null);
      setOrgContext({ orgs: [], activeOrgId: null, activeOrgRole: null });
      addToast(message, "error");
    };
    const expired = "登录状态已失效，请重新登录";
    const deadline = window.setTimeout(() => expire(expired), Math.max(0, authSession.expiresAt * 1000 - Date.now()));
    const timeout = window.setTimeout(() => expire("读取账号信息超时，请检查网关连接后重新登录"), 12000);
    void apiGet<Profile>(apiBaseUrl + "/api/v1/auth/me", {
      headers: { Authorization: "Bearer " + authSession.accessToken }, signal: controller.signal,
    }).then((data) => {
      if (controller.signal.aborted) return;
      if (!data.user || data.user.id !== authSession.user.id) throw new Error("Invalid profile");
      const { id, name, email, role, created_at } = data.user;
      setUser({ id, name, email, role, createdAt: created_at });
      setOrgContext({
        orgs: Array.isArray(data.orgs) ? data.orgs.filter((org) => Number.isSafeInteger(org?.id)) : [],
        activeOrgId: data.org_id ?? null,
        activeOrgRole: data.org_role ?? null,
      });
    }).catch((error) => {
      if (!controller.signal.aborted) expire(error instanceof ApiError && [401, 403].includes(error.status)
        ? expired : "无法读取账号信息，请检查网关后重新登录");
    }).finally(() => window.clearTimeout(timeout));
    return () => {
      window.clearTimeout(deadline);
      window.clearTimeout(timeout);
      controller.abort();
    };
  }, [addToast, apiBaseUrl, authSession, setAuthSession, setOrgContext, setSettings, setUser]);
}
