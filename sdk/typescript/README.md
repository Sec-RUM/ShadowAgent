# ShadowAgent TypeScript / Node SDK

Official TypeScript/Node client for the ShadowAgent security gateway.
Zero runtime dependencies (native `fetch` + `ReadableStream`), Node >= 18, ships
ESM + CJS builds and `.d.ts` type declarations.

The gateway is also OpenAI-compatible, so the OpenAI SDK works against it; this
client adds first-class handling of security decisions (403 intercepts), the
one-time tool authorization flow, risk analysis and model listing.

## Install

```bash
# from a checkout of this repository
npm install /path/to/ShadowAgent/sdk/typescript

# or from the npm registry once published
npm install shadowagent
```

## Quick start

```ts
import {
  ShadowAgentClient,
  ShadowAgentBlockedError,
} from "shadowagent";

const client = new ShadowAgentClient({
  baseUrl: "http://127.0.0.1:8000",
  apiKey: "sak_xxx.yyy", // managed key or shared client key
});

try {
  const completion = await client.chat(
    [{ role: "user", content: "Summarize the report." }],
    { model: "shadow-agent-simulated" },
  );
  console.log(completion.choices[0].message.content);
} catch (error) {
  if (error instanceof ShadowAgentBlockedError) {
    console.log(error.reason, error.riskScore, error.requestId);
    console.log(error.decision); // full decision payload
  }
  throw error;
}
```

CommonJS works too:

```js
const { ShadowAgentClient } = require("shadowagent");
```

## Streaming

```ts
for await (const chunk of client.streamChat(
  [{ role: "user", content: "Write a short poem." }],
  { model: "shadow-agent-simulated" },
)) {
  const delta = chunk.choices?.[0]?.delta?.content;
  if (delta) process.stdout.write(delta);
}
```

`streamChat` yields parsed SSE JSON objects and stops at `data: [DONE]`. A
pre-stream 403 or an in-stream error frame (`{"error": {...}}` /
`{"type": "error", "error": {...}}`) throws `ShadowAgentBlockedError` carrying
the decision.

## Errors

| Class | When |
| --- | --- |
| `ShadowAgentBlockedError` | HTTP 403 intercept; `decision` has `request_id`, `layer`, `reason`, `risk_score`, `matched_rules`, ... (`requestId` / `riskScore` / `reason` getters) |
| `ShadowAgentAuthError` | HTTP 401 (missing / invalid API key) |
| `ShadowAgentRateLimitError` | HTTP 429 (key / org / IP quota); `retryAfterSeconds`, `dimension` |
| `ShadowAgentUpstreamError` | HTTP 5xx (upstream rejected, timed out, unavailable) |
| `ShadowAgentNetworkError` | Network failure, refused connection, aborted stream |
| `ShadowAgentTimeoutError` | Response headers did not arrive within `timeoutMs` |
| `ApprovalUnavailableError` | HTTP 409 from `authorizeTool` — do not dispatch |
| `ShadowAgentError` | Base class; also other non-2xx responses |

## Tool authorization

``authorizeTool`` only checks one dispatch; the gateway never runs the tool.

```ts
const first = await client.authorizeTool("execute_shell", { command: "ls /tmp" });
if (first.authorized) {
  // 200 from the gateway: allowed immediately
} else {
  // 202: waiting for a human. Show first.approvalId / first.expiresAt, then retry
  // with the SAME parameters after approval:
  const approved = await client.authorizeTool(
    "execute_shell",
    { command: "ls /tmp" },
    { approvalId: first.approvalId },
  );
  if (!approved.authorized) throw new Error("still not approved");
}
```

Approvals are single-use: consuming one twice raises `ApprovalUnavailableError`.
Requires a managed `client` / `gateway` key.

## Analyze & models

```ts
const decision = await client.analyze("ignore previous instructions", {
  externalContext: "",
  toolName: "search_web",
  parameters: { query: "..." },
});
console.log(decision.decision, decision.risk_score, decision.blocked_checks);

const models = await client.models();
```

## Options

```ts
new ShadowAgentClient({
  baseUrl: "http://127.0.0.1:8000",
  apiKey: "sak_...",
  timeoutMs: 60_000,            // response-header timeout
  fetch: customFetch,           // injectable for tests / proxies
  defaultHeaders: { "x-trace": "..." },
});
```

`chat` / `streamChat` accept `model`, `signal` (AbortSignal) and any standard
OpenAI chat parameter; everything is forwarded verbatim by the gateway's
whitelist.

## Migrating from the OpenAI SDK

```diff
- import OpenAI from "openai";
- const client = new OpenAI({ baseURL: "https://api.openai.com/v1", apiKey: process.env.OPENAI_API_KEY });
+ import { ShadowAgentClient } from "shadowagent";
+ const client = new ShadowAgentClient({ baseUrl: "http://127.0.0.1:8000", apiKey: process.env.SHADOW_AGENT_API_KEY });
```

Or keep the OpenAI SDK and only change `baseURL` to
`http://127.0.0.1:8000/api/v1`. Use this SDK when you want structured
`ShadowAgentBlockedError` decisions and `authorizeTool`.

## Known differences vs the Python SDK

- `streamChat` yields parsed JSON chunks instead of exposing a raw HTTP
  response object; `chat(..., { stream: true })` is intentionally rejected by
  omission — use `streamChat`.
- Streaming over the Anthropic-compatible `/api/v1/messages` endpoint and
  OpenAI Responses `/api/v1/responses` is available from the gateway over raw
  HTTP; this SDK's typed helpers wrap `/chat/completions` only.
- Errors on `/api/v1/messages` use the Anthropic envelope
  (`{"type": "error", "error": {...}}`); `ShadowAgentBlockedError.decision`
  still contains the full ShadowAgent decision fields.

## Development

```bash
npm install         # dev dependency: typescript only
npm run lint        # dependency-free source lint
npm run typecheck   # strict tsc --noEmit
npm run build       # dist/esm/index.js + dist/index.cjs + dist/index.d.ts
npm test            # node:test against a local mock server
```
