import { DEMO_SCENARIOS, type DemoScenario } from "./demo-scenarios";
import type { AnalyzeResponse } from "./types";
import { apiSend } from "./api-client";

export type GatewayResult = {
  ok: boolean;
  title: string;
  message: string;
  detail?: unknown;
  analysis?: AnalyzeResponse;
  elapsedMs?: number;
  requestId?: string;
};

export type GatewayFormState = {
  model: string;
  prompt: string;
  externalContext: string;
  toolName: string;
  parameters: string;
  stream: boolean;
  callModel: boolean;
};

export function scenarioForm(scenario: DemoScenario): GatewayFormState {
  const { prompt, externalContext, toolName, parameters } = scenario;
  return { model: "", prompt, externalContext, toolName, parameters, stream: false, callModel: false };
}

export const DEFAULT_GATEWAY_FORM = scenarioForm(DEMO_SCENARIOS[0]);

type Input = Pick<GatewayFormState, "prompt" | "externalContext" | "toolName" | "parameters">;

export function inspectionInput(form: Input) {
  if (!form.prompt.trim() && !form.externalContext.trim()) throw new Error("请输入用户指令或外部上下文");
  let parameters: unknown = null;
  if (form.parameters.trim()) {
    try { parameters = JSON.parse(form.parameters); }
    catch { throw new Error("工具参数不是有效的 JSON"); }
    if (!parameters || typeof parameters !== "object" || Array.isArray(parameters)) throw new Error("工具参数必须是 JSON 对象");
  }
  return {
    prompt: form.prompt.trim() ? form.prompt : "请处理外部上下文",
    external_context: form.externalContext || null,
    tool_name: form.toolName.trim() || null,
    parameters,
  };
}

export async function inspectRequest(
  base: string, input: ReturnType<typeof inspectionInput>, headers: Record<string, string>, signal: AbortSignal,
) {
  const reply = await apiSend<AnalyzeResponse>(base + "/api/v1/analyze", "POST", input, { headers, signal });
  const checks = reply?.checks && typeof reply.checks === "object" ? Object.values(reply.checks) : [];
  const allowed = reply?.decision === "allowed";
  const valid = (allowed || reply?.decision === "blocked") && Number.isFinite(reply.risk_score)
    && Array.isArray(reply.blocked_checks) && checks.length > 0 && !Array.isArray(reply.checks)
    && checks.every((row) => typeof row?.allowed === "boolean")
    && allowed === (reply.blocked_checks.length === 0)
    && allowed === checks.every((row) => row.allowed);
  if (!valid) throw new Error("预检结果缺失或不一致，已停止请求");
  return reply;
}
