import { describe, expect, it } from "vitest";
import { completionText, conversationHistory, modelChoices, readChatStream, responseMessage } from "../chat-protocol";

const delta = (text: string) => "data: " + JSON.stringify({ choices: [{ delta: { content: text } }] });
const bytes = (text: string, size = 1) => {
  const data = new TextEncoder().encode(text);
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (let i = 0; i < data.length; i += size) controller.enqueue(data.slice(i, i + size));
      controller.close();
    },
  });
};

describe("chat completions", () => {
  it("preserves whitespace and multi-part content", () => {
    expect(completionText({ choices: [{ message: { content: "  indented\n" } }] })).toBe("  indented\n");
    expect(completionText({ choices: [{ message: { content: [{ text: "中" }, {}, "文"] } }] })).toBe("中\n文");
    expect(completionText({ choices: [] })).toBe("");
  });

  it("keeps discovered model order and removes empty or duplicate IDs", () => {
    expect(modelChoices({ data: [{ id: "first" }, null, {}, { id: " " }, { id: "second" }, { id: "first" }] }))
      .toEqual(["first", "second"]);
    expect(modelChoices(undefined)).toEqual([]);
  });

  it("never resubmits a failed, stopped or blocked turn", () => {
    const result = conversationHistory([
      { id: "a", role: "user", content: "hello" },
      { id: "b", role: "assistant", content: "hi" },
      { id: "c", role: "user", content: "stop", incomplete: true },
    ]);
    expect(result).toEqual([{ role: "user", content: "hello" }, { role: "assistant", content: "hi" }]);
  });

  it("distinguishes policy decisions from missing configuration and transport failures", () => {
    expect(responseMessage({ detail: { error: "shadow_agent_intercepted", request_id: "s-1" } }, "err")).toContain("s-1");
    expect(responseMessage({ detail: { error: "streaming_requires_upstream" } }, "err")).toContain("关闭流式");
    expect(responseMessage({ detail: [{ msg: "invalid model" }] }, "err")).toBe("invalid model");
    expect(responseMessage(null, "HTTP 503")).toBe("HTTP 503");
  });
});

describe("SSE chat protocol", () => {
  it.each([1, 3, 9, 1024])("reassembles UTF-8 across %i-byte chunks, CRLF and a final flush", async (size) => {
    const parts: string[] = [];
    const data = [
      ": ping", "", 'data: {"choices":[{"delta":{"role":"assistant"}}]}', "",
      delta("你好"), "", delta("，世界 🌏"), 'data: {"choices":[]}', "data: [DONE]", delta("ignore"),
    ].join("\r\n");
    await expect(readChatStream(bytes(data, size), (part) => parts.push(part))).resolves.toBe("你好，世界 🌏");
    expect(parts).toEqual(["你好", "你好，世界 🌏"]);
  });

  it("handles terminators without a final newline", async () => {
    expect(await readChatStream(bytes(delta("ok") + "\n\ndata: [DONE]"))).toBe("ok");
  });

  it("reports a policy error inside an HTTP 200 stream", async () => {
    const stream = bytes(delta("partial") + '\n\ndata: {"error":{"message":"response blocked"}}\ndata: [DONE]\n');
    await expect(readChatStream(stream)).rejects.toThrow("response blocked");
    expect(stream.locked).toBe(false);
  });

  it("never treats broken or truncated streams as a complete response", async () => {
    await expect(readChatStream(bytes(delta("incomplete")))).rejects.toThrow("中断");
    await expect(readChatStream(bytes("data: broken\n\n"))).rejects.toThrow("解析");
    await expect(readChatStream(null)).rejects.toThrow("未收到");
  });
});
