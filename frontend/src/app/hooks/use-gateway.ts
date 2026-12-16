import { useEffect, useRef, useState, type FormEvent } from "react";
import type { AnalyzeResponse, AppSettings, AuthSession, LocalDecision, Toast } from "../types";
import { DEFAULT_GATEWAY_FORM, inspectionInput, inspectRequest, type GatewayFormState, type GatewayResult } from "../gateway-types";
import { buildHeaders, readJsonResponse } from "../api-client";
import { friendlyDecisionReason } from "../components/ui-kit";
import { completionText, readChatStream, responseMessage } from "../chat-protocol";

export function useGateway({
  apiBaseUrl, settings, authSession, hasGatewayAccess, addToast, localInspect, defaultModel,
}: {
  apiBaseUrl: string;
  settings: AppSettings;
  authSession: AuthSession | null;
  hasGatewayAccess: boolean;
  addToast: (message: string, type?: Toast["type"]) => void;
  localInspect: (prompt: string, externalContext: string, toolName: string, parameters: string) => LocalDecision;
  defaultModel: string;
}) {
  const [gatewayLoading, setGatewayLoading] = useState(false);
  const [gatewayResult, setGatewayResult] = useState<GatewayResult | null>(null);
  const [gatewayForm, setGatewayForm] = useState<GatewayFormState>(DEFAULT_GATEWAY_FORM);
  const pending = useRef<AbortController | null>(null);

  useEffect(() => {
    const reset = window.setTimeout(() => {
      setGatewayLoading(false);
      setGatewayResult(null);
      setGatewayForm(DEFAULT_GATEWAY_FORM);
    }, 0);
    return () => {
      window.clearTimeout(reset);
      pending.current?.abort("session");
      pending.current = null;
    };
  }, [apiBaseUrl, authSession, settings.clientApiKey]);

  const submitGatewayTest = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (pending.current) return;
    let input: ReturnType<typeof inspectionInput>;
    try { input = inspectionInput(gatewayForm); }
    catch (error) {
      const message = error instanceof Error ? error.message : "请检查输入";
      setGatewayResult({ ok: false, title: "请检查表单", message });
      addToast(message, "error");
      return;
    }

    if (!hasGatewayAccess) {
      const decision = localInspect(gatewayForm.prompt, gatewayForm.externalContext, gatewayForm.toolName, gatewayForm.parameters);
      setGatewayResult({
        ok: decision.allowed,
        title: decision.allowed ? "本地预检通过" : "本地预检已拦截",
        message: "当前没有对话凭据，仅运行浏览器中的示例检测。结果未发送到网关。",
        detail: decision,
      });
      return;
    }

    const controller = new AbortController();
    pending.current = controller;
    const { signal } = controller;
    let timer = window.setTimeout(() => controller.abort("timeout"), 12000);
    const started = performance.now();
    const headers = buildHeaders(settings, "client", true, authSession);
    let analysis: AnalyzeResponse | undefined;
    const finish = (result: GatewayResult) => {
      if (pending.current !== controller) return;
      setGatewayResult({ ...result, elapsedMs: Math.round(performance.now() - started), analysis });
    };
    setGatewayLoading(true);
    setGatewayResult(null);
    try {
      analysis = await inspectRequest(apiBaseUrl, input, headers, signal);
      signal.throwIfAborted();
      if (analysis.decision === "blocked") {
        const first = analysis.blocked_checks[0];
        finish({
          ok: false, title: "预检已拦截",
          message: friendlyDecisionReason(String(first?.reason || "未通过网关策略"), analysis.category), detail: analysis,
        });
        return;
      }
      if (!gatewayForm.callModel) {
        finish({ ok: true, title: "预检通过", message: "输入符合当前检查项。未调用模型或执行工具。", detail: analysis });
        return;
      }
      window.clearTimeout(timer);
      timer = window.setTimeout(() => controller.abort("timeout"), 60000);
      const trace = globalThis.crypto?.randomUUID?.();
      const response = await fetch(apiBaseUrl + "/api/v1/chat/completions", {
        method: "POST", headers: trace ? { ...headers, "X-Request-ID": trace } : headers, signal,
        body: JSON.stringify({
          model: gatewayForm.model.trim() || defaultModel,
          messages: [{ role: "user", content: input.prompt }],
          external_context: input.external_context, tool_name: input.tool_name, parameters: input.parameters,
          stream: gatewayForm.stream,
        }),
      });
      const requestId = response.headers.get("x-request-id") ?? trace;
      const streaming = response.ok && response.headers.get("content-type")?.includes("text/event-stream");
      if (streaming) {
        const content = await readChatStream(response.body);
        signal.throwIfAborted();
        if (!content.trim()) throw new Error("模型未返回文本");
        finish({ ok: true, title: "流式回复完成", message: content, requestId, detail: { stream: true, content } });
        return;
      }
      const data = await readJsonResponse(response) as Record<string, unknown> | null;
      signal.throwIfAborted();
      if (!response.ok) {
        const detail = data?.detail as Record<string, unknown> | undefined;
        if (response.status !== 403 || detail?.error !== "shadow_agent_intercepted") {
          throw new Error(responseMessage(data, "网关请求失败 · HTTP " + response.status));
        }
        finish({
          ok: false, title: "网关已拦截", message: friendlyDecisionReason(String(detail.reason || "请求未通过审计"), String(detail.category || "")),
          requestId: typeof detail.request_id === "string" ? detail.request_id : requestId, detail,
        });
        return;
      }
      const text = completionText(data);
      const calls = Array.isArray(data?.choices) && data.choices[0]?.message?.tool_calls;
      if (!text.trim() && (!Array.isArray(calls) || !calls.length)) throw new Error("网关未返回有效的模型回复");
      finish({ ok: true, title: "模型已回复", message: text || "返回了工具调用建议。测试台不会执行工具。", requestId, detail: data });
    } catch (error) {
      if (pending.current !== controller) return;
      const cancelled = signal.reason === "user";
      const message = cancelled ? "已停止等待回复。" : signal.aborted ? "请求超时，请检查网关或模型状态"
        : error instanceof Error ? error.message : "网关连接失败";
      finish({ ok: false, title: cancelled ? "测试已取消" : "请求失败", message });
    } finally {
      window.clearTimeout(timer);
      if (pending.current === controller) {
        pending.current = null;
        setGatewayLoading(false);
      }
    }
  };

  return {
    gatewayLoading, gatewayResult, gatewayForm, setGatewayForm, setGatewayResult, submitGatewayTest,
    cancelGateway: () => pending.current?.abort("user"),
  };
}
