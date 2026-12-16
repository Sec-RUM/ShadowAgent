import { detailText } from "./api-client";
import type { ChatMessage } from "./types";

function object(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" ? value as Record<string, unknown> : {};
}

function firstChoice(payload: unknown) {
  const choices = object(payload).choices;
  return Array.isArray(choices) ? object(choices[0]) : {};
}

export function completionText(payload: unknown) {
  const content = object(firstChoice(payload).message).content;
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content.map((part) => typeof part === "string" ? part : object(part).text)
    .filter((part): part is string => typeof part === "string").join("\n");
}

export function responseMessage(payload: unknown, fallback: string) {
  const body = object(payload);
  const detail = body.detail ?? body.error ?? payload;
  const info = object(detail);
  if (info.error === "streaming_requires_upstream") return "当前网关没有配置流式上游，请关闭流式回复。";
  if (info.error === "shadow_agent_intercepted") {
    return "网关已阻断此请求。" + (info.request_id ? "请求 ID " + String(info.request_id) : "");
  }
  if (typeof info.message === "string") return info.message;
  if (typeof info.error === "string") return info.error;
  if (typeof detail === "string" && detail) return detail;
  if (Array.isArray(detail) && detail.length) return detailText(object(detail[0]).msg ?? fallback);
  return fallback;
}

export function conversationHistory(messages: ChatMessage[]) {
  return messages.filter((message) => !message.incomplete).map(({ role, content }) => ({ role, content }));
}

export function modelChoices(payload: unknown) {
  const data = object(payload).data;
  if (!Array.isArray(data)) return [];
  return [...new Set(data.map((item) => object(item).id)
    .filter((id): id is string => typeof id === "string" && id.trim().length > 0))];
}

// The gateway can flush a final content delta and [DONE] in adjacent data
// lines. Decode bytes incrementally so a UTF-8 character can cross reads.
export async function readChatStream(stream: ReadableStream<Uint8Array> | null, onText?: (text: string) => void) {
  if (!stream) throw new Error("未收到流式响应");
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let content = "";
  let finished = false;
  const consume = (line: string) => {
    if (!line.startsWith("data:")) return;
    const raw = line.slice(5).trim();
    if (raw === "[DONE]") {
      finished = true;
      return;
    }
    if (!raw) return;
    let part: unknown;
    try { part = JSON.parse(raw); } catch { throw new Error("收到无法解析的流式数据"); }
    if (object(part).error) throw new Error(responseMessage(part, "网关中止了流式响应"));
    const token = object(firstChoice(part).delta).content;
    if (typeof token !== "string" || !token) return;
    content += token;
    onText?.(content);
  };
  try {
    while (!finished) {
      const { done, value } = await reader.read();
      buffer += decoder.decode(value, { stream: !done });
      const lines = buffer.split(/\r?\n/);
      buffer = done ? "" : lines.pop() ?? "";
      for (const line of lines) {
        consume(line);
        if (finished) break;
      }
      if (done) break;
    }
    if (!finished) throw new Error("流式回复意外中断，未收到结束标记。");
    return content;
  } finally {
    try { await reader.cancel(); } catch { /* Already closed by an abort or transport error. */ }
    reader.releaseLock();
  }
}
