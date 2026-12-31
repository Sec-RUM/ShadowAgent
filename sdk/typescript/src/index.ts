/**
 * Official TypeScript/Node SDK for the ShadowAgent security gateway.
 *
 * Zero runtime dependencies (native `fetch` + `ReadableStream`, Node >= 18).
 * The gateway speaks OpenAI-compatible HTTP (`Authorization: Bearer <key>`),
 * so the OpenAI SDK also works against it; this client adds first-class
 * handling of security decisions (403 intercepts), risk analysis, model
 * listing and the one-time tool authorization flow.
 *
 * Usage:
 *   const client = new ShadowAgentClient({ baseUrl: "http://127.0.0.1:8000", apiKey: "sak_..." });
 *   const completion = await client.chat([{ role: "user", content: "hi" }]);
 */

export type JsonObject = Record<string, unknown>;

export interface ChatMessage {
  role: string;
  content?: string | null;
  tool_calls?: unknown[];
  tool_call_id?: string;
  name?: string;
  [key: string]: unknown;
}

/** Full security decision carried by a 403 intercept (chat / responses / messages). */
export interface ShadowAgentDecision {
  request_id?: string;
  layer?: string;
  reason?: string;
  risk_score?: number;
  matched_rules?: string[];
  category?: string;
  categories?: string[];
  evidence?: string[];
  recommended_action?: string;
  error?: string;
  message?: string;
  [key: string]: unknown;
}

export interface ShadowAgentClientOptions {
  /** Gateway origin, e.g. `http://127.0.0.1:8000` (no `/api/v1` suffix). */
  baseUrl: string;
  /** Managed API key (`sak_...`) or shared client key. */
  apiKey: string;
  /** Timeout in milliseconds for establishing a response (default 60000). */
  timeoutMs?: number;
  /** Custom fetch implementation (tests, proxies, instrumentation). */
  fetch?: typeof fetch;
  /** Extra headers sent with every request. */
  defaultHeaders?: Record<string, string>;
}

export interface ChatOptions {
  model?: string;
  signal?: AbortSignal;
  [key: string]: unknown;
}

export interface AnalyzeOptions {
  externalContext?: string;
  toolName?: string;
  parameters?: JsonObject;
  signal?: AbortSignal;
}

export interface ToolAuthorizationOptions {
  approvalId?: string;
  signal?: AbortSignal;
}

export interface ToolAuthorization {
  /** True only when the gateway explicitly authorised the dispatch. */
  authorized: boolean;
  /** Present when the gateway returned 202 (pending approval). */
  approvalId?: string;
  expiresAt?: string;
}

export interface ErrorOptions {
  status?: number;
  body?: unknown;
}

/** Base error for every ShadowAgent client failure. */
export class ShadowAgentError extends Error {
  readonly status?: number;
  readonly body?: unknown;

  constructor(message: string, options: ErrorOptions = {}) {
    super(message);
    this.name = "ShadowAgentError";
    this.status = options.status;
    this.body = options.body;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/** Raised on HTTP 403 intercepts; `decision` carries the full gateway payload. */
export class ShadowAgentBlockedError extends ShadowAgentError {
  readonly decision: ShadowAgentDecision;

  constructor(
    message: string,
    decision: ShadowAgentDecision = {},
    options: ErrorOptions = {},
  ) {
    super(message, options);
    this.name = "ShadowAgentBlockedError";
    this.decision = decision;
  }

  get requestId(): string {
    return typeof this.decision.request_id === "string" ? this.decision.request_id : "";
  }

  get riskScore(): number {
    const value = this.decision.risk_score;
    return typeof value === "number" && Number.isFinite(value) ? value : 0;
  }

  get reason(): string {
    return typeof this.decision.reason === "string" ? this.decision.reason : "";
  }
}

/** HTTP 401: missing/invalid API key. */
export class ShadowAgentAuthError extends ShadowAgentError {
  constructor(message: string, options: ErrorOptions = {}) {
    super(message, options);
    this.name = "ShadowAgentAuthError";
  }
}

export interface RateLimitErrorOptions extends ErrorOptions {
  retryAfterSeconds?: number;
  dimension?: string;
}

/** HTTP 429: per-key / per-organization rate limit or quota exceeded. */
export class ShadowAgentRateLimitError extends ShadowAgentError {
  readonly retryAfterSeconds?: number;
  readonly dimension?: string;

  constructor(message: string, options: RateLimitErrorOptions = {}) {
    super(message, options);
    this.name = "ShadowAgentRateLimitError";
    this.retryAfterSeconds = options.retryAfterSeconds;
    this.dimension = options.dimension;
  }
}

/** Upstream/gateway 5xx failure (provider rejected, timed out, unavailable). */
export class ShadowAgentUpstreamError extends ShadowAgentError {
  constructor(message: string, options: ErrorOptions = {}) {
    super(message, options);
    this.name = "ShadowAgentUpstreamError";
  }
}

/** Network-level failure (DNS, connection refused, aborted stream read). */
export class ShadowAgentNetworkError extends ShadowAgentError {
  constructor(message: string) {
    super(message);
    this.name = "ShadowAgentNetworkError";
  }
}

/** The request timed out before response headers arrived. */
export class ShadowAgentTimeoutError extends ShadowAgentNetworkError {
  constructor(message: string) {
    super(message);
    this.name = "ShadowAgentTimeoutError";
  }
}

/** HTTP 409 on tool authorization: the approval cannot be consumed. Do not dispatch. */
export class ApprovalUnavailableError extends ShadowAgentError {
  constructor(message: string, options: ErrorOptions = {}) {
    super(message, options);
    this.name = "ApprovalUnavailableError";
  }
}

const DEFAULT_TIMEOUT_MS = 60_000;

function isRecord(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function asNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function parseRetryAfter(header: string | null): number | undefined {
  if (!header) return undefined;
  const seconds = Number.parseFloat(header);
  return Number.isFinite(seconds) && seconds >= 0 ? seconds : undefined;
}

interface SendOptions {
  method: "GET" | "POST";
  body?: JsonObject;
  signal?: AbortSignal;
}

function extractErrorDetail(body: unknown): JsonObject {
  if (!isRecord(body)) return {};
  if (isRecord(body.detail)) return body.detail;
  // Anthropic-style envelope: {"type": "error", "error": {...}}
  if (body.type === "error" && isRecord(body.error)) return body.error;
  return body;
}

export class ShadowAgentClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly defaultHeaders: Record<string, string>;

  constructor(options: ShadowAgentClientOptions) {
    if (!options || !options.baseUrl) {
      throw new Error("baseUrl is required (e.g. http://127.0.0.1:8000)");
    }
    if (!options.apiKey) {
      throw new Error("apiKey is required (managed key or shared client key)");
    }
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.apiKey = options.apiKey;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = options.fetch ?? fetch;
    this.defaultHeaders = options.defaultHeaders ?? {};
  }

  private buildHeaders(hasBody: boolean): Record<string, string> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.apiKey}`,
      ...this.defaultHeaders,
    };
    if (hasBody) headers["Content-Type"] = "application/json";
    return headers;
  }

  private async send(path: string, options: SendOptions): Promise<Response> {
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this.timeoutMs);
    const external = options.signal;
    const onAbort = (): void => controller.abort();
    if (external) {
      if (external.aborted) controller.abort();
      else external.addEventListener("abort", onAbort, { once: true });
    }
    const init: RequestInit = {
      method: options.method,
      headers: this.buildHeaders(options.body !== undefined),
      signal: controller.signal,
    };
    if (options.body !== undefined) init.body = JSON.stringify(options.body);
    try {
      return await this.fetchImpl(`${this.baseUrl}${path}`, init);
    } catch (error) {
      if (timedOut) {
        throw new ShadowAgentTimeoutError(
          `Request to ${path} timed out after ${this.timeoutMs} ms.`,
        );
      }
      if (external?.aborted) {
        throw new ShadowAgentNetworkError("Request was aborted.");
      }
      const detail = error instanceof Error ? error.message : String(error);
      throw new ShadowAgentNetworkError(`Network request to ShadowAgent failed: ${detail}`);
    } finally {
      clearTimeout(timer);
      external?.removeEventListener("abort", onAbort);
    }
  }

  private async throwForResponse(response: Response): Promise<never> {
    const status = response.status;
    const text = await response.text().catch(() => "");
    let body: unknown;
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = text;
      }
    }
    const detail = extractErrorDetail(body);
    const message = asString(detail.message) || asString(detail.reason);

    if (status === 403) {
      const decision = detail as ShadowAgentDecision;
      throw new ShadowAgentBlockedError(
        asString(decision.reason) ||
          asString(decision.message) ||
          "Request blocked by Shadow Agent security policy.",
        decision,
        { status, body },
      );
    }
    if (status === 401) {
      throw new ShadowAgentAuthError(
        message || "Authentication failed (HTTP 401). Check your API key.",
        { status, body },
      );
    }
    if (status === 429) {
      const retryAfterSeconds =
        asNumber(detail.retry_after_seconds) ??
        parseRetryAfter(response.headers.get("retry-after"));
      const dimension = asString(detail.dimension) || undefined;
      throw new ShadowAgentRateLimitError(message || "Rate limited (HTTP 429).", {
        status,
        body,
        retryAfterSeconds,
        dimension,
      });
    }
    if (status >= 500) {
      throw new ShadowAgentUpstreamError(
        message || `Upstream or gateway error (HTTP ${status}).`,
        { status, body },
      );
    }
    throw new ShadowAgentError(message || `Request failed with HTTP ${status}.`, {
      status,
      body,
    });
  }

  private async parseJsonResponse(response: Response): Promise<JsonObject> {
    if (!response.ok) await this.throwForResponse(response);
    let parsed: unknown;
    try {
      parsed = await response.json();
    } catch {
      throw new ShadowAgentError("Expected a JSON response from the gateway.");
    }
    if (!isRecord(parsed)) {
      throw new ShadowAgentError("Expected a JSON object response from the gateway.");
    }
    return parsed;
  }

  private chatPayload(
    messages: ChatMessage[],
    options: ChatOptions,
    stream: boolean,
  ): JsonObject {
    const payload: JsonObject = { messages };
    for (const [key, value] of Object.entries(options)) {
      if (key === "model" || key === "signal" || key === "stream") continue;
      if (value !== undefined) payload[key] = value;
    }
    if (options.model !== undefined) payload.model = options.model;
    if (stream) payload.stream = true;
    return payload;
  }

  /**
   * Send a chat completion through the security gateway.
   * Raises {@link ShadowAgentBlockedError} when the request is intercepted.
   */
  async chat(messages: ChatMessage[], options: ChatOptions = {}): Promise<JsonObject> {
    const response = await this.send("/api/v1/chat/completions", {
      method: "POST",
      body: this.chatPayload(messages, options, false),
      signal: options.signal,
    });
    return this.parseJsonResponse(response);
  }

  /**
   * Stream chat completion chunks as parsed SSE JSON objects.
   * Stops at `data: [DONE]`; throws {@link ShadowAgentBlockedError} on either a
   * pre-stream 403 or an in-stream error frame.
   */
  async *streamChat(
    messages: ChatMessage[],
    options: ChatOptions = {},
  ): AsyncGenerator<JsonObject, void, void> {
    const response = await this.send("/api/v1/chat/completions", {
      method: "POST",
      body: this.chatPayload(messages, options, true),
      signal: options.signal,
    });
    if (!response.ok) await this.throwForResponse(response);
    yield* this.iterateSse(response);
  }

  private parseSseFrame(frame: string): JsonObject | "done" | undefined {
    const dataLines = frame
      .split("\n")
      .filter((line) => line.startsWith("data:"))
      .map((line) => line.slice(5).trimStart());
    if (dataLines.length === 0) return undefined;
    const data = dataLines.join("\n").trim();
    if (!data) return undefined;
    if (data === "[DONE]") return "done";
    let parsed: unknown;
    try {
      parsed = JSON.parse(data);
    } catch {
      return undefined;
    }
    if (!isRecord(parsed)) return undefined;
    if (isRecord(parsed.error)) {
      const decision = parsed.error as ShadowAgentDecision;
      throw new ShadowAgentBlockedError(
        asString(decision.reason) ||
          asString(decision.message) ||
          "Request blocked by Shadow Agent security policy.",
        decision,
      );
    }
    return parsed;
  }

  private async *iterateSse(response: Response): AsyncGenerator<JsonObject, void, void> {
    if (!response.body) {
      throw new ShadowAgentError("Streaming response has no body.");
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
        let boundary = buffer.indexOf("\n\n");
        while (boundary >= 0) {
          const frame = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          const outcome = this.parseSseFrame(frame);
          if (outcome === "done") return;
          if (outcome !== undefined) yield outcome;
          boundary = buffer.indexOf("\n\n");
        }
      }
      const tail = buffer.trim();
      if (tail) {
        const outcome = this.parseSseFrame(tail);
        if (outcome !== undefined && outcome !== "done") yield outcome;
      }
    } catch (error) {
      if (error instanceof ShadowAgentError) throw error;
      const detail = error instanceof Error ? error.message : String(error);
      throw new ShadowAgentNetworkError(`Stream read failed: ${detail}`);
    } finally {
      try {
        await reader.cancel();
      } catch {
        // The stream may already be closed; nothing to release.
      }
      reader.releaseLock();
    }
  }

  /** Run the detection engines without calling a model. */
  async analyze(prompt: string, options: AnalyzeOptions = {}): Promise<JsonObject> {
    const body: JsonObject = {
      prompt,
      external_context: options.externalContext ?? "",
      tool_name: options.toolName ?? "",
      parameters: options.parameters ?? {},
    };
    const response = await this.send("/api/v1/analyze", {
      method: "POST",
      body,
      signal: options.signal,
    });
    return this.parseJsonResponse(response);
  }

  /** List available model ids (OpenAI-compatible `/models`). */
  async models(): Promise<string[]> {
    const response = await this.send("/api/v1/models", { method: "GET" });
    const body = await this.parseJsonResponse(response);
    const data = Array.isArray(body.data) ? body.data : [];
    const ids: string[] = [];
    for (const item of data) {
      if (isRecord(item) && typeof item.id === "string") ids.push(item.id);
    }
    return ids;
  }

  /**
   * Check one tool dispatch using a managed client/gateway key. Never executes a tool.
   * 202 returns `{authorized: false, approvalId, expiresAt}`; call again with the same
   * parameters and `approvalId` after a human approves. Only `authorized: true` may dispatch.
   */
  async authorizeTool(
    toolName: string,
    parameters: JsonObject = {},
    options: ToolAuthorizationOptions = {},
  ): Promise<ToolAuthorization> {
    const body: JsonObject = { tool_name: toolName, parameters };
    if (options.approvalId !== undefined) body.approval_id = options.approvalId;
    const response = await this.send("/api/v1/tools/authorize", {
      method: "POST",
      body,
      signal: options.signal,
    });
    if (response.status === 409) {
      await response.text().catch(() => "");
      throw new ApprovalUnavailableError("Tool approval is unavailable (HTTP 409).");
    }
    if (!response.ok) await this.throwForResponse(response);
    let parsed: unknown;
    try {
      parsed = await response.json();
    } catch {
      parsed = undefined;
    }
    if (isRecord(parsed) && response.status === 200 && parsed.authorized === true) {
      return { authorized: true };
    }
    if (isRecord(parsed) && response.status === 202 && parsed.authorized === false) {
      const approvalId = parsed.approval_id;
      const expiresAt = parsed.expires_at;
      if (
        typeof approvalId === "string" &&
        approvalId.trim() &&
        typeof expiresAt === "string" &&
        expiresAt.trim()
      ) {
        return { authorized: false, approvalId, expiresAt };
      }
    }
    throw new ShadowAgentError("Invalid tool authorization response. Do not dispatch.");
  }

  /** No-op: fetch is stateless. Present for parity with the Python client. */
  close(): void {
    return undefined;
  }
}

export default ShadowAgentClient;
