import { useEffect, useMemo, useState } from "react";
import { EVENT_LIMIT, historicEvent, mergeEvents, parseLiveEvent, type LiveEvent } from "../live-events";
import { validLogs, type Page } from "../monitoring";
import type { InterceptLog } from "../types";
import { useAdminResource, type AdminConnection } from "./use-admin-resource";

type Source = NonNullable<AdminConnection>;
type Feed = {
  source: Source;
  events: LiveEvent[];
  status: "connecting" | "live" | "retry" | "denied";
};

export function useLiveEvents(source: Source) {
  const { data, busy, error, load } = useAdminResource<Page<InterceptLog>>(
    source, "/api/v1/logs?limit=" + EVENT_LIMIT, validLogs
  );
  const [feed, setFeed] = useState<Feed | null>(null);
  useEffect(() => {
    let disposed = false;
    let timer = 0;
    let retryDelay = 2000;
    let controller: AbortController;
    let events: LiveEvent[] = [];
    const update = (status: Feed["status"]) => {
      if (!disposed) setFeed({ source, events, status });
    };
    const connect = async () => {
      controller = new AbortController();
      // A quiet stream still emits a heartbeat every 15 seconds.
      const watchdog = () => {
        window.clearTimeout(timer);
        timer = window.setTimeout(() => controller.abort(), 45000);
      };
      watchdog();
      try {
        const response = await fetch(source.base + "/api/v1/events/stream", {
          headers: source.headers, signal: controller.signal, cache: "no-store",
        });
        if (response.status === 401 || response.status === 403) {
          update("denied");
          return;
        }
        if (!response.ok || !response.body || !response.headers.get("content-type")?.includes("text/event-stream")) {
          throw new Error("Invalid event stream");
        }
        update("live");
        const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
        let buffer = "";
        while (!disposed) {
          const { done, value } = await reader.read();
          if (done) break;
          retryDelay = 2000;
          watchdog();
          const frames = (buffer + value).split(/\r?\n\r?\n/);
          buffer = frames.pop() ?? "";
          const batch: LiveEvent[] = [];
          for (const frame of frames) {
            const raw = frame.split(/\r?\n/).filter((line) => line.startsWith("data:"))
              .map((line) => line.slice(5).trimStart()).join("\n");
            const event = raw && parseLiveEvent(raw, Date.now());
            if (event) batch.push(event);
          }
          if (batch.length) {
            events = mergeEvents([...batch, ...events]);
            update("live");
          }
        }
      } catch {
        // A timeout, upstream restart or transport error shares the retry path.
      } finally {
        controller.abort();
        window.clearTimeout(timer);
      }
      if (disposed) return;
      update("retry");
      timer = window.setTimeout(() => {
        void load();
        void connect();
      }, retryDelay);
      retryDelay = Math.min(retryDelay * 2, 30000);
    };
    void connect();
    return () => {
      disposed = true;
      window.clearTimeout(timer);
      controller?.abort();
    };
  }, [source, load]);

  // The live backlog and /logs can arrive in either order.
  const current = feed?.source === source ? feed : null;
  const events = useMemo(() => mergeEvents([
    ...(current?.events ?? []), ...(data?.items.map(historicEvent) ?? []),
  ]), [current, data]);
  return { status: current?.status ?? "connecting", events, busy, error };
}
