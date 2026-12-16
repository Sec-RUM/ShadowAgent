import { useEffect, useMemo, useRef, useState } from "react";
import type { AppSettings, AuthSession, ChatMessage } from "../types";
import { apiGet, buildHeaders } from "../api-client";
import { makeId } from "../app-meta";
import { completionText, conversationHistory, modelChoices, readChatStream, responseMessage } from "../chat-protocol";

const configuredModel = process.env.NEXT_PUBLIC_SHADOW_AGENT_DEFAULT_MODEL?.trim();
const fallback = ["deepseek-chat", "deepseek-reasoner", "deepseek-v4-flash"];

export function useChat({
  apiBaseUrl, settings, authSession, hasGatewayAccess, active,
}: {
  apiBaseUrl: string;
  settings: AppSettings;
  authSession: AuthSession | null;
  hasGatewayAccess: boolean;
  active: boolean;
}) {
  const [selected, setModel] = useState("");
  const [models, setModels] = useState<string[]>([]);
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [stream, setStream] = useState(false);
  const [partial, setPartial] = useState("");
  const request = useRef<AbortController | null>(null);

  // A conversation belongs to one gateway and one session. Do not replay a
  // previous account's messages on the next login or organization switch.
  const clientKey = settings.clientApiKey;
  useEffect(() => {
    const reset = window.setTimeout(() => {
      setMessages([]); setInput(""); setError(""); setPartial(""); setLoading(false);
      setModels([]); setModel("");
    }, 0);
    return () => {
      window.clearTimeout(reset);
      request.current?.abort("session");
      request.current = null;
    };
  }, [apiBaseUrl, authSession, clientKey]);

  useEffect(() => {
    if (!active || !hasGatewayAccess) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 6000);
    void apiGet<unknown>(apiBaseUrl + "/api/v1/models", {
      headers: buildHeaders(settings, "client", false, authSession), signal: controller.signal,
    }).then((data) => {
      if (!controller.signal.aborted) setModels(modelChoices(data));
    }).catch(() => {
      // Model discovery is optional. Keep the configured model usable.
      if (!controller.signal.aborted) setModels([]);
    }).finally(() => window.clearTimeout(timer));
    return () => controller.abort();
  }, [active, apiBaseUrl, authSession, settings, hasGatewayAccess]);

  const options = useMemo(() => {
    const ids = [...new Set([...(configuredModel ? [configuredModel] : []), ...models, ...fallback])];
    return ids.map((id) => ({ value: id, label: id, description: models.includes(id) ? "网关提供" : "手动指定" }));
  }, [models]);
  const model = selected || options[0].value;
  const stop = () => request.current?.abort("user");

  const reset = () => {
    if (request.current) return;
    setInput(""); setMessages([]); setError(""); setPartial("");
  };

  const submit = async (event: { preventDefault(): void }) => {
    event.preventDefault();
    const prompt = input.trim();
    if (!prompt || request.current || !hasGatewayAccess) return;
    const userMessage: ChatMessage = { id: makeId("user"), role: "user", content: prompt };
    const controller = new AbortController();
    request.current = controller;
    const timer = window.setTimeout(() => controller.abort("timeout"), 60000);
    setModel(model);
    setMessages((prev) => [...prev, userMessage]);
    setInput("");
    setLoading(true);
    setError("");
    setPartial("");
    let frame = 0;
    let latest = "";
    try {
      const response = await fetch(apiBaseUrl + "/api/v1/chat/completions", {
        method: "POST",
        headers: buildHeaders(settings, "client", true, authSession),
        signal: controller.signal,
        body: JSON.stringify({ model, messages: conversationHistory([...messages, userMessage]), stream }),
      });
      if (!response.ok) throw new Error(responseMessage(await response.json().catch(() => null), "HTTP " + response.status));
      let content: string;
      if (response.headers.get("content-type")?.includes("text/event-stream")) {
        content = await readChatStream(response.body, (value) => {
          latest = value;
          if (!frame) frame = requestAnimationFrame(() => {
            if (!controller.signal.aborted) setPartial(latest);
            frame = 0;
          });
        });
      } else {
        const data = await response.json();
        content = completionText(data);
        if (data?.error) throw new Error(responseMessage(data, "模型请求失败"));
      }
      controller.signal.throwIfAborted();
      if (!content.trim()) throw new Error("模型没有返回文本，请检查模型配置。");
      setMessages((prev) => [...prev, { id: makeId("assistant"), role: "assistant", content }]);
    } catch (cause) {
      if (request.current !== controller) return;
      const reason = controller.signal.reason;
      setError(reason === "user" ? "已停止接收，本轮不会带入下一次请求。" :
        reason === "timeout" ? "请求超时，请检查网关或模型连接。" :
          cause instanceof Error ? cause.message : "模型请求失败");
      setMessages((prev) => prev.map((message) => message.id === userMessage.id ? { ...message, incomplete: true } : message));
      setInput(prompt);
    } finally {
      window.clearTimeout(timer);
      if (frame) cancelAnimationFrame(frame);
      if (request.current === controller) {
        request.current = null;
        setLoading(false);
        setPartial("");
      }
    }
  };

  return { model, setModel, options, input, setInput, messages, loading, error, stop, submit, reset,
    stream, setStream, partial, hasGatewayAccess };
}
