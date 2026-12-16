import { useCallback, useEffect, useRef, useState } from "react";
import type { HealthState, Toast } from "../types";
import { apiGet } from "../api-client";

const labels: Record<string, string> = {
  upstream: "上游转发", simulated: "模拟响应", unconfigured: "未配置模型",
};

export function useHealth({ apiBaseUrl, addToast }: {
  apiBaseUrl: string;
  addToast: (message: string, type?: Toast["type"]) => void;
}) {
  const [health, setHealth] = useState<HealthState>({ status: "unknown", message: "尚未检测" });
  const pending = useRef<AbortController | null>(null);
  const checkHealth = useCallback(async ({ silent = false }: { silent?: boolean } = {}) => {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setHealth({ status: "checking", message: "检测中" });
    const timer = window.setTimeout(() => controller.abort("timeout"), 5000);
    try {
      const data = await apiGet<Record<string, unknown>>(apiBaseUrl + "/health", { signal: controller.signal });
      if (controller.signal.aborted) return;
      if (data?.status !== "ok" || data.service !== "shadow-agent-gateway") throw new Error("未识别到 ShadowAgent 网关");
      const mode = typeof data.proxy_mode === "string" ? data.proxy_mode : "";
      const sharedState = typeof data.shared_state === "string" ? data.shared_state : "";
      setHealth({ status: "online", mode, sharedState, message: labels[mode] || "网关在线" });
      if (!silent) addToast("网关连接正常", "success");
    } catch (error) {
      if (controller.signal.aborted && controller.signal.reason !== "timeout") return;
      const message = controller.signal.aborted ? "连接超时" : error instanceof TypeError ? "无法连接网关"
        : error instanceof Error ? error.message : "连接失败";
      setHealth({ status: "offline", message });
      if (!silent) addToast("网关检测失败 · " + message, "error");
    } finally {
      window.clearTimeout(timer);
      if (pending.current === controller) pending.current = null;
    }
  }, [addToast, apiBaseUrl]);
  useEffect(() => () => pending.current?.abort(), [apiBaseUrl]);
  return { health, checkHealth };
}
