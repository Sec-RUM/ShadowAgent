import assert from "node:assert/strict";
import http from "node:http";
import { createRequire } from "node:module";
import { after, before, test } from "node:test";

import {
  ApprovalUnavailableError,
  ShadowAgentAuthError,
  ShadowAgentBlockedError,
  ShadowAgentClient,
  ShadowAgentNetworkError,
  ShadowAgentRateLimitError,
  ShadowAgentTimeoutError,
  ShadowAgentUpstreamError,
} from "../dist/esm/index.js";

const require = createRequire(import.meta.url);

let server;
let baseUrl;
let lastRequest = null;

function readBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (chunk) => {
      data += chunk;
    });
    req.on("end", () => resolve(data));
  });
}

before(async () => {
  server = http.createServer(async (req, res) => {
    const raw = await readBody(req);
    let body = null;
    try {
      body = raw ? JSON.parse(raw) : null;
    } catch {
      body = null;
    }
    lastRequest = { method: req.method, url: req.url, headers: req.headers, body };
    const sendJson = (status, payload, headers = {}) => {
      const text = JSON.stringify(payload);
      res.writeHead(status, { "Content-Type": "application/json", ...headers });
      res.end(text);
    };
    const sendSse = (frames) => {
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      for (const frame of frames) res.write(frame);
      res.end();
    };

    if (req.url === "/api/v1/models" && req.method === "GET") {
      if (req.headers.authorization === "Bearer bad-key") {
        return sendJson(401, {
          detail: { error: "unauthorized", message: "Invalid API key." },
        });
      }
      return sendJson(200, {
        object: "list",
        data: [{ id: "mock-upstream-model" }, { id: "shadow-agent-simulated" }],
      });
    }

    if (req.url === "/api/v1/chat/completions" && req.method === "POST") {
      const marker = JSON.stringify(body?.messages ?? "");
      if (marker.includes("__slow__")) {
        setTimeout(
          () =>
            sendJson(200, {
              choices: [{ message: { role: "assistant", content: "slow" } }],
            }),
          250,
        );
        return;
      }
      if (marker.includes("__auth__")) {
        return sendJson(401, {
          detail: { error: "unauthorized", message: "Invalid API key." },
        });
      }
      if (marker.includes("__rate__")) {
        return sendJson(
          429,
          {
            error: "rate_limited",
            message: "Too many requests. Try again later.",
            retry_after_seconds: 3,
            dimension: "key",
          },
          { "Retry-After": "3" },
        );
      }
      if (marker.includes("__upstream__")) {
        return sendJson(502, {
          detail: {
            error: "upstream_rejected_request",
            message: "upstream down",
          },
        });
      }
      if (marker.includes("__block__")) {
        return sendJson(403, {
          detail: {
            error: "shadow_agent_intercepted",
            request_id: "req-blocked",
            layer: "trusted_instruction",
            reason: "prompt_injection_detected",
            risk_score: 0.92,
            matched_rules: ["ignore previous instructions"],
            category: "prompt_injection",
            recommended_action: "block",
          },
        });
      }
      if (body?.stream) {
        if (marker.includes("__stream_block__")) {
          return sendSse([
            'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"partial"}}]}\n\n',
            'data: {"error":{"error":"shadow_agent_intercepted","request_id":"req-stream","layer":"response_dlp","reason":"sensitive_data_detected_in_model_output","risk_score":0.95,"matched_rules":["builtin:aws_access_key"]}}\n\n',
            "data: [DONE]\n\n",
          ]);
        }
        return sendSse([
          'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant"}}]}\n\n',
          'data: {"id":"c2","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"hello "}}]}\n\n',
          'data: {"id":"c3","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"world"}}]}\n\n',
          "data: [DONE]\n\n",
        ]);
      }
      return sendJson(200, {
        id: "chatcmpl-mock",
        object: "chat.completion",
        choices: [
          {
            index: 0,
            message: { role: "assistant", content: "mock ok" },
            finish_reason: "stop",
          },
        ],
        shadow_agent: { request_id: "req-ok", decision: "allowed", mode: "proxy" },
      });
    }

    if (req.url === "/api/v1/analyze" && req.method === "POST") {
      return sendJson(200, { decision: "allowed", echo: body });
    }

    if (req.url === "/api/v1/tools/authorize" && req.method === "POST") {
      if (body?.approval_id === "approve-me") {
        return sendJson(200, { authorized: true });
      }
      if (body?.approval_id === undefined) {
        return sendJson(202, {
          authorized: false,
          approval_id: "approve-me",
          expires_at: "2030-01-01T00:00:00Z",
        });
      }
      return sendJson(409, { detail: { error: "approval_unavailable" } });
    }

    sendJson(404, { detail: { error: "not_found" } });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  baseUrl = `http://127.0.0.1:${port}`;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

function makeClient(overrides = {}) {
  return new ShadowAgentClient({ baseUrl, apiKey: "good-key", ...overrides });
}

test("chat sends bearer auth and returns the completion", async () => {
  const client = makeClient();
  const result = await client.chat([{ role: "user", content: "hi" }], {
    model: "shadow-agent-simulated",
    temperature: 0.2,
  });
  assert.equal(result.choices[0].message.content, "mock ok");
  assert.equal(result.shadow_agent.request_id, "req-ok");
  assert.equal(lastRequest.headers.authorization, "Bearer good-key");
  assert.equal(lastRequest.url, "/api/v1/chat/completions");
  assert.equal(lastRequest.body.model, "shadow-agent-simulated");
  assert.equal(lastRequest.body.temperature, 0.2);
  assert.equal(lastRequest.body.stream, undefined);
});

test("blocked request raises ShadowAgentBlockedError with the full decision", async () => {
  const client = makeClient();
  await assert.rejects(
    () => client.chat([{ role: "user", content: "__block__" }]),
    (error) => {
      assert.ok(error instanceof ShadowAgentBlockedError);
      assert.equal(error.requestId, "req-blocked");
      assert.equal(error.reason, "prompt_injection_detected");
      assert.equal(error.riskScore, 0.92);
      assert.equal(error.decision.layer, "trusted_instruction");
      assert.deepEqual(error.decision.matched_rules, ["ignore previous instructions"]);
      assert.equal(error.status, 403);
      return true;
    },
  );
});

test("streamChat yields parsed chunks and stops at [DONE]", async () => {
  const client = makeClient();
  const chunks = [];
  for await (const chunk of client.streamChat([{ role: "user", content: "hi" }], {
    model: "shadow-agent-simulated",
  })) {
    chunks.push(chunk);
  }
  assert.equal(chunks.length, 3);
  assert.equal(chunks[1].choices[0].delta.content, "hello ");
  assert.equal(chunks[2].choices[0].delta.content, "world");
  assert.equal(lastRequest.body.stream, true);
  assert.equal(lastRequest.body.model, "shadow-agent-simulated");
});

test("streamChat raises BlockedError on an in-stream error frame", async () => {
  const client = makeClient();
  const seen = [];
  await assert.rejects(
    async () => {
      for await (const chunk of client.streamChat([
        { role: "user", content: "__stream_block__" },
      ])) {
        seen.push(chunk);
      }
    },
    (error) => {
      assert.ok(error instanceof ShadowAgentBlockedError);
      assert.equal(error.decision.layer, "response_dlp");
      assert.equal(error.requestId, "req-stream");
      return true;
    },
  );
  assert.equal(seen.length, 1);
});

test("auth, rate limit, upstream, network and timeout errors are distinct", async () => {
  const badAuth = makeClient({ apiKey: "bad-key" });
  await assert.rejects(() => badAuth.models(), ShadowAgentAuthError);

  const client = makeClient();
  await assert.rejects(
    () => client.chat([{ role: "user", content: "__rate__" }]),
    (error) => {
      assert.ok(error instanceof ShadowAgentRateLimitError);
      assert.equal(error.retryAfterSeconds, 3);
      assert.equal(error.dimension, "key");
      assert.equal(error.status, 429);
      return true;
    },
  );
  await assert.rejects(
    () => client.chat([{ role: "user", content: "__upstream__" }]),
    (error) => {
      assert.ok(error instanceof ShadowAgentUpstreamError);
      assert.equal(error.status, 502);
      return true;
    },
  );

  const unreachable = new ShadowAgentClient({
    baseUrl: "http://127.0.0.1:1",
    apiKey: "good-key",
    timeoutMs: 2000,
  });
  await assert.rejects(
    () => unreachable.models(),
    (error) => error instanceof ShadowAgentNetworkError && !(error instanceof ShadowAgentTimeoutError),
  );

  const impatient = makeClient({ timeoutMs: 25 });
  await assert.rejects(
    () => impatient.chat([{ role: "user", content: "__slow__" }]),
    ShadowAgentTimeoutError,
  );
});

test("analyze sends snake_case fields and models lists ids", async () => {
  const client = makeClient();
  const analysis = await client.analyze("Please summarize the report.", {
    externalContext: "<context>data</context>",
    toolName: "search_web",
    parameters: { query: "report" },
  });
  assert.equal(analysis.decision, "allowed");
  assert.deepEqual(lastRequest.body, {
    prompt: "Please summarize the report.",
    external_context: "<context>data</context>",
    tool_name: "search_web",
    parameters: { query: "report" },
  });

  const models = await client.models();
  assert.deepEqual(models, ["mock-upstream-model", "shadow-agent-simulated"]);
});

test("authorizeTool handles 202 -> approval -> 200 and 409", async () => {
  const client = makeClient();
  const pending = await client.authorizeTool("execute_shell", { command: "ls" });
  assert.deepEqual(pending, {
    authorized: false,
    approvalId: "approve-me",
    expiresAt: "2030-01-01T00:00:00Z",
  });
  assert.equal(pending.authorized, false);

  const approved = await client.authorizeTool(
    "execute_shell",
    { command: "ls" },
    { approvalId: pending.approvalId },
  );
  assert.deepEqual(approved, { authorized: true });

  await assert.rejects(
    () =>
      client.authorizeTool(
        "execute_shell",
        { command: "ls" },
        { approvalId: "already-used" },
      ),
    ApprovalUnavailableError,
  );
});

test("CommonJS build exposes the same client", async () => {
  const cjs = require("../dist/index.cjs");
  assert.equal(typeof cjs.ShadowAgentClient, "function");
  assert.equal(typeof cjs.ShadowAgentBlockedError, "function");
  const client = new cjs.ShadowAgentClient({ baseUrl, apiKey: "good-key" });
  const models = await client.models();
  assert.ok(models.includes("mock-upstream-model"));
});
