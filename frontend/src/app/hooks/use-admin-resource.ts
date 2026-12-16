import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiGet, buildHeaders } from "../api-client";
import type { AppSettings, AuthSession } from "../types";

export type AdminConnection = { base: string; headers: Record<string, string> } | null;

// Identity changes with the credential or backend, never with visual preferences.
export function useAdminConnection(base: string, settings: AppSettings, session: AuthSession | null, allowed: boolean) {
  const { Authorization: bearer, "X-API-Key": key } = buildHeaders(settings, "admin", false, session);
  return useMemo<AdminConnection>(() => {
    if (!allowed || (!bearer && !key)) return null;
    const headers: Record<string, string> = {};
    if (bearer) headers.Authorization = bearer;
    else headers["X-API-Key"] = key;
    return { base, headers };
  }, [allowed, base, bearer, key]);
}

type Snapshot<T> = {
  connection: AdminConnection;
  path: string;
  data: T | null;
  busy: boolean;
  expanded: boolean;
  error: string;
};

export function useAdminResource<T>(
  connection: AdminConnection, path: string, validate: (value: unknown) => boolean,
  refreshSeconds = 0, active = true, revision = 0, background = false,
) {
  const [snapshot, setSnapshot] = useState<Snapshot<T> | null>(null);
  const current = useRef<AbortController | null>(null);

  const load = useCallback(async (suffix = "", append?: (previous: T, page: T) => T) => {
    if (!connection) return;
    current.current?.abort();
    const controller = new AbortController();
    current.current = controller;
    const timer = window.setTimeout(() => controller.abort("timeout"), 10000);
    setSnapshot((prev) => ({
      connection, path, data: prev?.connection === connection && prev.path === path ? prev.data : null,
      busy: true, error: "", expanded: !!append,
    }));
    try {
      const page = await apiGet<T>(connection.base + path + suffix, {
        headers: connection.headers, signal: controller.signal,
      });
      if (controller.signal.aborted) throw new Error("请求超时");
      if (!validate(page)) throw new Error("网关响应格式异常");
      setSnapshot((prev) => ({
        connection, path, busy: false, error: "", expanded: !!append,
        data: append && prev?.data ? append(prev.data, page) : page,
      }));
    } catch (error) {
      if (controller.signal.aborted && controller.signal.reason !== "timeout") return;
      const message = controller.signal.aborted ? "请求超时" : error instanceof Error ? error.message : "连接失败";
      setSnapshot((prev) => prev && { ...prev, busy: false, error: message });
    } finally {
      window.clearTimeout(timer);
      if (current.current === controller) current.current = null;
    }
  }, [connection, path, validate]);

  useEffect(() => {
    if (!active || !connection) return;
    const initial = window.setTimeout(() => void load(), 0);
    return () => {
      window.clearTimeout(initial);
      current.current?.abort();
    };
  }, [active, connection, load, revision]);

  // Keep the reader's place when paging through older records. An explicit
  // refresh or a different query starts a new first page and resumes polling.
  const state = snapshot?.connection === connection && snapshot.path === path ? snapshot : null;
  const expanded = state?.expanded ?? false;

  useEffect(() => {
    if (!active || !connection || refreshSeconds <= 0 || expanded) return;
    const timer = window.setInterval(() => {
      if ((background || !document.hidden) && !current.current) void load();
    }, Math.max(10, refreshSeconds) * 1000);
    return () => window.clearInterval(timer);
  }, [active, background, connection, expanded, load, refreshSeconds]);

  // Never flash the previous tenant or time range, even before effect cleanup.
  return { data: state?.data ?? null, busy: state?.busy ?? (active && !!connection), error: state?.error ?? "", expanded, load };
}
