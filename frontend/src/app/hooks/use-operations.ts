import { useCallback, useEffect, useRef, useState } from "react";
import type { AlertItem, ApprovalItem, ReplayItem, Toast } from "../types";
import { validAlerts, validApprovals, validReplays, type ApprovalPage, type Page, type ReviewStatus } from "../monitoring";
import { parseDateValue } from "../time-utils";
import type { GatewayResult } from "../gateway-types";
import { ApiError, apiSend } from "../api-client";
import { useAdminResource, type AdminConnection } from "./use-admin-resource";

export const QUEUE_PATH = "/api/v1/approvals?status=pending&actionable_only=true";

export function useOperations({
  connection, refreshSeconds, notifications, addToast, setGatewayResult,
}: {
  connection: AdminConnection;
  refreshSeconds: number;
  notifications: boolean;
  addToast: (message: string, type?: Toast["type"]) => void;
  setGatewayResult: (next: GatewayResult | null) => void;
}) {
  const queue = useAdminResource<ApprovalPage>(
    connection, QUEUE_PATH, validApprovals, notifications ? refreshSeconds || 30 : refreshSeconds,
    true, 0, notifications,
  );
  useApprovalNotifications(connection, notifications, queue.data?.items, addToast);
  const alertFeed = useAdminResource<Page<AlertItem>>(connection, "/api/v1/alerts", validAlerts, refreshSeconds);
  const replayFeed = useAdminResource<Page<ReplayItem>>(connection, "/api/v1/replays", validReplays, refreshSeconds);
  const [reviewing, setReviewing] = useState<number | null>(null);
  const [revision, setRevision] = useState(0);
  const loadQueue = queue.load;
  const loadAlerts = alertFeed.load;
  const loadReplays = replayFeed.load;
  const queueRows = queue.data?.items;
  useEffect(() => {
    if (!queueRows || queue.busy || queue.expanded || queue.error) return;
    const now = Date.now();
    const next = Math.min(...queueRows.map((row) => parseDateValue(row.expires_at)?.getTime() ?? Infinity)
      .filter((time) => time > now));
    if (!Number.isFinite(next)) return;
    const timer = window.setTimeout(() => void loadQueue(), Math.min(next - now + 500, 2_147_483_647));
    return () => window.clearTimeout(timer);
  }, [loadQueue, queueRows, queue.busy, queue.expanded, queue.error]);
  const loadOperations = useCallback(async () => {
    await Promise.all([loadQueue(), loadAlerts(), loadReplays()]);
  }, [loadQueue, loadAlerts, loadReplays]);

  const reviewApproval = async (id: number, status: ReviewStatus, comment = "") => {
    if (!connection || reviewing !== null) return false;
    setReviewing(id);
    try {
      const data = await apiSend<{ item: ApprovalItem }>(
        connection.base + "/api/v1/approvals/" + id + "/review", "POST",
        { status, review_comment: comment.trim() },
        { headers: { ...connection.headers, "Content-Type": "application/json" } }
      );
      if (data.item?.status !== status || data.item.id !== id) throw new Error("无法确认审批结果，请刷新队列");
      setRevision((value) => value + 1);
      await loadQueue();
      addToast(status === "approved" ? "审批已通过" : "审批已拒绝", "success");
      return true;
    } catch (error) {
      if (error instanceof ApiError && (error.status === 409 || error.status === 404)) {
        setRevision((value) => value + 1);
        await loadQueue();
        addToast("该申请已处理或已移除，队列已刷新", "info");
        return true;
      }
      addToast(error instanceof Error ? error.message : "审批操作失败", "error");
      return false;
    } finally {
      setReviewing(null);
    }
  };

  const replaySelectedRequest = async (requestId: string) => {
    if (!connection || !requestId) return;
    try {
      const { item } = await apiSend<{ item: ReplayItem }>(
        connection.base + "/api/v1/replays", "POST", { request_id: requestId },
        { headers: { ...connection.headers, "Content-Type": "application/json" } }
      );
      if (!item?.verdict) throw new Error("未收到回放结果");
      await loadReplays();
      const message = "回放结果 · " + (item.verdict === "allowed" ? "通过" : item.verdict === "blocked" ? "拦截" : item.verdict);
      setGatewayResult({ ok: item.verdict === "allowed", title: "请求回放已完成", message, detail: item });
      addToast(message, "success");
      return message;
    } catch (error) {
      const message = error instanceof Error ? error.message : "请求回放失败";
      addToast(message, "error");
      return "回放失败 · " + message;
    }
  };

  const approvals = queue.data?.items ?? [];
  return {
    approvals, alerts: alertFeed.data?.items ?? [], replays: replayFeed.data?.items ?? [],
    pending: queue.data ? queue.data.total ?? approvals.length : null, queue,
    loadOperations, revision, reviewing, reviewApproval, replaySelectedRequest,
  };
}

export type Operations = ReturnType<typeof useOperations>;

function useApprovalNotifications(
  connection: AdminConnection, enabled: boolean, rows: ApprovalItem[] | undefined,
  addToast: (message: string, type: Toast["type"]) => void,
) {
  const cursor = useRef<{ source: AdminConnection; id: number } | null>(null);
  useEffect(() => {
    if (!connection || !enabled) { cursor.current = null; return; }
    if (!rows) return;
    const last = cursor.current?.source === connection ? cursor.current.id : null;
    const latest = Math.max(last ?? 0, ...rows.map((item) => item.id));
    cursor.current = { source: connection, id: latest };
    // Never notify for the initial queue or put a request's content on the lock screen.
    if (last === null || latest <= last || !document.hidden) return;
    if (!("Notification" in window) || Notification.permission !== "granted") return;
    try {
      const notice = new Notification("ShadowAgent · 新的审批请求", {
        body: "打开控制台查看待处理事项", tag: "shadowagent-approvals",
      });
      notice.onclick = () => { window.focus(); notice.close(); };
    } catch {
      addToast("浏览器无法显示桌面通知，请检查通知权限", "error");
    }
  }, [connection, enabled, rows, addToast]);
}
