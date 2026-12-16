import { useCallback, useEffect, useRef, useState } from "react";
import type { MetricsHistoryPoint, ParsedMetrics, Toast } from "../types";
import { parsePrometheusText } from "../metrics";
import type { AdminConnection } from "./use-admin-resource";

const METRICS_HISTORY_LIMIT = 60;
type Snapshot = {
  source: AdminConnection;
  data: ParsedMetrics | null;
  history: MetricsHistoryPoint[];
  error: string;
};

export function useMetrics({
  connection, active, live, addToast,
}: {
  connection: AdminConnection;
  active: boolean;
  live: boolean;
  addToast: (message: string, type?: Toast["type"]) => void;
}) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [metricsAutoRefresh, setMetricsAutoRefresh] = useState(true);
  const current = useRef<AbortController | null>(null);

  const loadMetrics = useCallback(async ({ silent = true } = {}) => {
    if (!connection || current.current) return;
    const controller = new AbortController();
    current.current = controller;
    setLoading(true);
    const timer = window.setTimeout(() => controller.abort("timeout"), 7000);
    try {
      const response = await fetch(connection.base + "/metrics", {
        headers: connection.headers, signal: controller.signal, cache: "no-store",
      });
      if (!response.ok) throw new Error("HTTP " + response.status);
      const data = parsePrometheusText(await response.text());
      if (controller.signal.aborted) return;
      const { totalRequests, forbiddenRequests, serverErrors, latencySum, latencyCount } = data;
      const point = { ts: Date.now(), totalRequests, forbiddenRequests, serverErrors, latencySum, latencyCount };
      setSnapshot((previous) => {
        const previousHistory = previous?.source === connection ? previous.history : [];
        const last = previousHistory.at(-1);
        const history = last && (last.totalRequests > totalRequests || last.latencyCount > latencyCount)
          ? [] : previousHistory.slice(-(METRICS_HISTORY_LIMIT - 1));
        return { source: connection, data, history: [...history, point], error: "" };
      });
      if (!silent) addToast("运行状态已刷新", "success");
    } catch (cause) {
      if (controller.signal.aborted && controller.signal.reason !== "timeout") return;
      const error = controller.signal.aborted ? "请求超时" : cause instanceof Error ? cause.message : "无法连接指标接口";
      setSnapshot((old) => old?.source === connection ? { ...old, error } : { source: connection, data: null, history: [], error });
      if (!silent) addToast("运行状态刷新失败 · " + error, "error");
    } finally {
      window.clearTimeout(timer);
      if (current.current === controller) {
        current.current = null;
        setLoading(false);
      }
    }
  }, [addToast, connection]);

  useEffect(() => {
    if (!connection || (!active && !live)) return;
    const tick = () => { if (!document.hidden) void loadMetrics(); };
    const initial = window.setTimeout(tick, 0);
    if (live || metricsAutoRefresh) document.addEventListener("visibilitychange", tick);
    const interval = (live || metricsAutoRefresh) ? window.setInterval(tick, live ? 10000 : 5000) : 0;
    return () => {
      window.clearTimeout(initial);
      document.removeEventListener("visibilitychange", tick);
      window.clearInterval(interval);
      current.current?.abort();
      current.current = null;
    };
  }, [active, connection, live, loadMetrics, metricsAutoRefresh]);

  const state = snapshot?.source === connection ? snapshot : null;
  return {
    metricsSnapshot: state?.data ?? null, metricsHistory: state?.history ?? [],
    metricsError: state?.error ?? "", metricsLoading: loading,
    metricsAutoRefresh, setMetricsAutoRefresh, loadMetrics,
  };
}
