import { afterEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_SETTINGS, normalizeApiBase, readStorage, removeStorage, sanitizeSettingsForStorage, writeStorage } from "../app-meta";
import { apiGet, apiSend } from "../api-client";

afterEach(() => vi.unstubAllGlobals());

describe("gateway settings", () => {
  it.each([
    [" http://LOCALHOST:8000/ ", "http://localhost:8000"],
    ["https://example.test/gateway//", "https://example.test/gateway"],
    ["http://[::1]:8000", "http://[::1]:8000"], ["/gateway/", "/gateway"],
  ])("normalizes %s", (value, expected) => expect(normalizeApiBase(value)).toBe(expected));
  it.each(["", "/", "http://", "//example.test", "https://user:pass@host", "http://host/test?value",
    "https://host/api/v1/", "https://host/#test", "data:text/plain,hi", "/..//other", "http://a b", "ws://host",
  ])("rejects ambiguous gateway paths and credentials %#", (value) => expect(normalizeApiBase(value)).toBeNull());

  it("whitelists persisted fields and clears keys", () => {
    const restored = { ...DEFAULT_SETTINGS, adminApiKey: "a", clientApiKey: "b", extra: "c", autoRefresh: 1, refreshInterval: -1 };
    expect(sanitizeSettingsForStorage(restored as unknown as typeof DEFAULT_SETTINGS)).toEqual(DEFAULT_SETTINGS);
  });

  it("allows login and logout when browser storage is disabled", () => {
    vi.stubGlobal("window", { get localStorage() { throw new Error("Blocked"); } });
    expect(readStorage("test", {})).toEqual({});
    expect(writeStorage("test", {})).toBe(false);
    expect(() => removeStorage("test")).not.toThrow();
  });
});

describe("JSON transport", () => {
  it("does not display raw request fields in a validation error", async () => {
    const body = { detail: [{ loc: ["body", "client_secret"], msg: "Invalid", input: "private" }] };
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json(body, { status: 422 })));
    await expect(apiSend("/test", "PUT")).rejects.toMatchObject({ status: 422, message: "client_secret · Invalid" });
  });
  it("rejects an HTML fallback even on HTTP 200", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("<!DOCTYPE html>")));
    await expect(apiGet("/test")).rejects.toThrow("网关响应格式异常");
  });
  it("preserves status on empty error responses", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("", { status: 502 })));
    await expect(apiGet("/test")).rejects.toMatchObject({ status: 502, message: "HTTP 502" });
  });
});
