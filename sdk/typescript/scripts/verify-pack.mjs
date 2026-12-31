// Verify what `npm publish` would actually ship: pack the tarball, inspect its
// file list, install it into a throwaway consumer project, then exercise ESM
// import, CommonJS require, the exported type declarations and a local HTTP
// smoke against the installed package.
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const packageJson = JSON.parse(readFileSync(join(root, "package.json"), "utf-8"));
const expectedVersion = packageJson.version;
const npm = process.platform === "win32" ? "npm.cmd" : "npm";
const isWindows = process.platform === "win32";

function runNpm(args, options = {}) {
  return execFileSync(npm, args, {
    encoding: "utf-8",
    shell: isWindows,
    stdio: ["ignore", "pipe", "pipe"],
    ...options,
  });
}

function fail(message) {
  console.error(`PACK SMOKE FAILED: ${message}`);
  process.exit(1);
}

function assert(condition, message) {
  if (!condition) fail(message);
}

const tmp = mkdtempSync(join(tmpdir(), "shadowagent-ts-pack-"));
try {
  let packOutput;
  try {
    packOutput = runNpm(["pack", "--json", "--pack-destination", tmp], { cwd: root });
  } catch (error) {
    fail(`npm pack failed: ${error.stderr || error.message}`);
  }
  let pack;
  try {
    const parsed = JSON.parse(packOutput.trim());
    pack = Array.isArray(parsed) ? parsed[0] : parsed;
  } catch {
    fail(`npm pack did not return JSON: ${packOutput.slice(0, 400)}`);
  }
  assert(pack && pack.filename, "npm pack did not report a tarball filename");
  const tarball = join(tmp, pack.filename);
  assert(existsSync(tarball), `tarball missing: ${tarball}`);

  const files = (pack.files || []).map((entry) => entry.path);
  for (const required of [
    "package.json",
    "README.md",
    "LICENSE",
    "dist/index.cjs",
    "dist/esm/index.js",
    "dist/index.d.ts",
  ]) {
    assert(files.includes(required), `packed tarball is missing ${required}`);
  }
  for (const forbidden of ["src/", "test/", "scripts/"]) {
    assert(
      !files.some((file) => file.startsWith(forbidden)),
      `packed tarball unexpectedly includes ${forbidden}`,
    );
  }
  console.log(`packed ${pack.filename}: ${files.length} files`);

  const consumer = join(tmp, "consumer");
  mkdirSync(consumer, { recursive: true });
  writeFileSync(
    join(consumer, "package.json"),
    JSON.stringify({ name: "shadowagent-pack-smoke", private: true, type: "module" }, null, 2),
  );
  try {
    runNpm(["install", "--no-audit", "--no-fund", "--ignore-scripts", tarball], { cwd: consumer });
  } catch (error) {
    fail(`installing packed tarball failed: ${error.stderr || error.message}`);
  }

  const installed = join(consumer, "node_modules", "shadowagent");
  for (const required of [
    "package.json",
    "README.md",
    "LICENSE",
    "dist/index.cjs",
    "dist/esm/index.js",
    "dist/index.d.ts",
  ]) {
    assert(existsSync(join(installed, required)), `installed package is missing ${required}`);
  }
  for (const forbidden of ["src", "test", "scripts"]) {
    assert(!existsSync(join(installed, forbidden)), `installed package unexpectedly contains ${forbidden}/`);
  }
  const installedPackage = JSON.parse(readFileSync(join(installed, "package.json"), "utf-8"));
  assert(
    installedPackage.version === expectedVersion,
    `installed version ${installedPackage.version} != expected ${expectedVersion}`,
  );
  assert(installedPackage.name === "shadowagent", "installed package name changed");
  assert(installedPackage.types === "./dist/index.d.ts", "package.json types entry drifted");
  assert(
    installedPackage.exports?.["."]?.import === "./dist/esm/index.js" &&
      installedPackage.exports?.["."]?.require === "./dist/index.cjs" &&
      installedPackage.exports?.["."]?.types === "./dist/index.d.ts",
    "package.json exports map drifted",
  );

  const fixtureServer = `
import http from "node:http";

function readBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (chunk) => {
      data += chunk;
    });
    req.on("end", () => resolve(data));
  });
}

export function startFixture() {
  const server = http.createServer(async (req, res) => {
    const raw = await readBody(req);
    let body = null;
    try {
      body = raw ? JSON.parse(raw) : null;
    } catch {
      body = null;
    }
    const sendJson = (status, payload) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(payload));
    };
    if (req.url === "/api/v1/models" && req.method === "GET") {
      return sendJson(200, { object: "list", data: [{ id: "sdk-pack-smoke-model" }] });
    }
    if (req.url === "/api/v1/chat/completions" && req.method === "POST") {
      const marker = JSON.stringify(body?.messages ?? "");
      if (marker.includes("__blocked__")) {
        return sendJson(403, {
          detail: {
            error: "shadow_agent_intercepted",
            request_id: "req-ts-pack",
            layer: "semantic",
            reason: "fixture block",
            risk_score: 0.93,
            recommended_action: "block",
          },
        });
      }
      if (body?.stream) {
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        const chunk = {
          id: "resp-smoke",
          object: "chat.completion.chunk",
          choices: [{ index: 0, delta: { content: "streamed-smoke" }, finish_reason: "stop" }],
        };
        res.write(\`data: \${JSON.stringify(chunk)}\\n\\n\`);
        res.write("data: [DONE]\\n\\n");
        return res.end();
      }
      return sendJson(200, {
        id: "resp-smoke",
        object: "chat.completion",
        choices: [
          {
            index: 0,
            message: { role: "assistant", content: "sdk-pack-smoke" },
            finish_reason: "stop",
          },
        ],
      });
    }
    if (req.url === "/api/v1/tools/authorize" && req.method === "POST") {
      if (!body?.approval_id) {
        return sendJson(202, {
          authorized: false,
          approval_id: "apr-smoke",
          expires_at: "2026-12-31T00:00:00Z",
        });
      }
      if (body.approval_id === "apr-smoke") return sendJson(200, { authorized: true });
      return sendJson(409, { detail: "approval unavailable" });
    }
    if (req.url === "/api/v1/analyze" && req.method === "POST") {
      return sendJson(200, { decision: "allow", risk_score: 0, request_id: "req-analyze" });
    }
    return sendJson(404, { detail: "not found" });
  });
  return new Promise((resolveServer) => {
    server.listen(0, "127.0.0.1", () => {
      resolveServer({
        baseUrl: \`http://127.0.0.1:\${server.address().port}\`,
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}
`;
  writeFileSync(join(consumer, "fixture.mjs"), fixtureServer);

  writeFileSync(
    join(consumer, "smoke.mjs"),
    `import assert from "node:assert/strict";
import { ApprovalUnavailableError, ShadowAgentBlockedError, ShadowAgentClient } from "shadowagent";
import { startFixture } from "./fixture.mjs";

const fixture = await startFixture();
try {
  const client = new ShadowAgentClient({ baseUrl: fixture.baseUrl, apiKey: "sak_smoke.test" });
  assert.deepEqual(await client.models(), ["sdk-pack-smoke-model"]);
  const reply = await client.chat([{ role: "user", content: "hello" }], { model: "sdk-pack-smoke-model" });
  assert.equal(reply.choices[0].message.content, "sdk-pack-smoke");
  const chunks = [];
  for await (const chunk of client.streamChat([{ role: "user", content: "stream" }], { model: "sdk-pack-smoke-model" })) {
    chunks.push(chunk.choices?.[0]?.delta?.content ?? "");
  }
  assert.equal(chunks.join(""), "streamed-smoke");
  await assert.rejects(
    client.chat([{ role: "user", content: "__blocked__" }]),
    (error) =>
      error instanceof ShadowAgentBlockedError &&
      error.requestId === "req-ts-pack" &&
      error.reason === "fixture block",
  );
  const pending = await client.authorizeTool("read_summary", { chapter: 2 });
  assert.equal(pending.authorized, false);
  assert.equal(pending.approvalId, "apr-smoke");
  const granted = await client.authorizeTool(
    "read_summary",
    { chapter: 2 },
    { approvalId: pending.approvalId },
  );
  assert.equal(granted.authorized, true);
  await assert.rejects(
    client.authorizeTool("read_summary", { chapter: 2 }, { approvalId: "bad" }),
    (error) => error instanceof ApprovalUnavailableError,
  );
  const decision = await client.analyze("hello");
  assert.equal(decision.decision, "allow");
  console.log("PASS ESM import + runtime smoke");
} finally {
  await fixture.close();
}
`,
  );

  writeFileSync(
    join(consumer, "smoke.cjs"),
    `const assert = require("node:assert/strict");
const http = require("node:http");
const {
  ApprovalUnavailableError,
  ShadowAgentBlockedError,
  ShadowAgentClient,
} = require("shadowagent");

assert.equal(typeof ShadowAgentClient, "function");
assert.equal(typeof ShadowAgentBlockedError, "function");
assert.equal(typeof ApprovalUnavailableError, "function");

const server = http.createServer((req, res) => {
  if (req.url === "/api/v1/models") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ object: "list", data: [{ id: "sdk-pack-smoke-model" }] }));
    return;
  }
  res.writeHead(404, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ detail: "not found" }));
});

server.listen(0, "127.0.0.1", async () => {
  try {
    const client = new ShadowAgentClient({
      baseUrl: \`http://127.0.0.1:\${server.address().port}\`,
      apiKey: "sak_smoke.test",
    });
    assert.deepEqual(await client.models(), ["sdk-pack-smoke-model"]);
    console.log("PASS CommonJS require + runtime smoke");
  } catch (error) {
    console.error(error);
    process.exitCode = 1;
  } finally {
    server.close();
  }
});
`,
  );

  writeFileSync(
    join(consumer, "consumer.ts"),
    `import {
  ShadowAgentBlockedError,
  ShadowAgentClient,
  type ChatMessage,
  type ShadowAgentDecision,
  type ToolAuthorization,
} from "shadowagent";

const client = new ShadowAgentClient({
  baseUrl: "http://127.0.0.1:8000",
  apiKey: "sak_types.test",
  timeoutMs: 5000,
  defaultHeaders: { "x-consumer": "types-smoke" },
});
const messages: ChatMessage[] = [{ role: "user", content: "hello" }];

export async function exercise(): Promise<void> {
  const models: string[] = await client.models();
  const completion = await client.chat(messages, { model: "sdk-pack-smoke-model" });
  for await (const chunk of client.streamChat(messages, { model: "sdk-pack-smoke-model" })) {
    void chunk;
  }
  const pending: ToolAuthorization = await client.authorizeTool("read_summary", { chapter: 2 });
  void pending.authorized;
  void pending.approvalId;
  const decision: ShadowAgentDecision = { request_id: "req", risk_score: 0.5 };
  try {
    await client.chat(messages);
  } catch (error) {
    if (error instanceof ShadowAgentBlockedError) {
      void error.requestId;
      void error.decision.reason;
    }
  }
  void models;
  void completion;
  void decision;
}
`,
  );

  try {
    execFileSync(process.execPath, ["smoke.mjs"], { cwd: consumer, stdio: "inherit" });
    execFileSync(process.execPath, ["smoke.cjs"], { cwd: consumer, stdio: "inherit" });
  } catch (error) {
    fail(`runtime smoke failed: ${error.message}`);
  }

  const tscCandidates = [
    join(root, "node_modules", "typescript", "bin", "tsc"),
    join(root, "..", "..", "frontend", "node_modules", "typescript", "bin", "tsc"),
  ];
  const tsc = tscCandidates.find((candidate) => existsSync(candidate));
  assert(tsc, "typescript not found; run `npm install` in sdk/typescript first");
  try {
    execFileSync(
      process.execPath,
      [
        tsc,
        "--noEmit",
        "--strict",
        "--target",
        "ES2022",
        "--module",
        "Node16",
        "--moduleResolution",
        "Node16",
        "--skipLibCheck",
        "consumer.ts",
      ],
      { cwd: consumer, stdio: "pipe" },
    );
  } catch (error) {
    fail(`type declaration smoke failed: ${error.stdout || error.message}`);
  }
  console.log("PASS package exports/types + installed tarball smoke");
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
