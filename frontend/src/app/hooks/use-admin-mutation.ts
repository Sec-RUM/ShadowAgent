import { useEffect, useRef, useState } from "react";
import { apiSend } from "../api-client";
import type { AdminConnection } from "./use-admin-resource";

type Method = "POST" | "PUT" | "PATCH" | "DELETE";

// One in-flight write per editor. Never replay a timed-out mutation.
export function useAdminMutation(source: AdminConnection) {
  const active = useRef<AbortController | null>(null);
  const [state, setState] = useState({ source, busy: false, error: "" });

  useEffect(() => () => {
    active.current?.abort();
    active.current = null;
  }, [source]);

  async function submit<T>(method: Method, path: string, body: unknown, valid: (value: T) => boolean) {
    if (!source || active.current) return null;
    const controller = new AbortController();
    active.current = controller;
    const timer = window.setTimeout(() => controller.abort("timeout"), 15000);
    setState({ source, busy: true, error: "" });
    try {
      const value = await apiSend<T>(source.base + path, method, body, {
        headers: { ...source.headers, "Content-Type": "application/json" }, signal: controller.signal,
      });
      if (active.current !== controller) return null;
      if (!value || !valid(value)) throw new Error("无法确认操作结果，请刷新列表后核对");
      setState({ source, busy: false, error: "" });
      return value;
    } catch (cause) {
      if (active.current !== controller) return null;
      const error = controller.signal.aborted || cause instanceof TypeError
        ? "连接中断或超时，提交结果未知。请刷新列表核对后再操作。"
        : cause instanceof Error ? cause.message : "无法完成操作";
      setState({ source, busy: false, error });
      return null;
    } finally {
      window.clearTimeout(timer);
      if (active.current === controller) active.current = null;
    }
  }

  return {
    submit, busy: state.source === source && state.busy,
    error: state.source === source ? state.error : "",
    clearError: () => setState({ source, busy: false, error: "" }),
  };
}
