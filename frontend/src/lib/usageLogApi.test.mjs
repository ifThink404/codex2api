import assert from "node:assert/strict";
import test from "node:test";

import { api, buildUsageLogSearchParams } from "../api.ts";

test("usage cards and every log page send the same filters and time bounds", async ctx => {
  const previous = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", { configurable: true, value: { getItem: () => null } });
  ctx.after(() => {
    if (previous) Object.defineProperty(globalThis, "localStorage", previous);
    else delete globalThis.localStorage;
  });
  const urls = [];
  ctx.mock.method(globalThis, "fetch", async input => {
    urls.push(new URL(input, "http://localhost"));
    return new Response("{}");
  });
  const filters = { start: "2026-11-19T00:00:00Z", end: "2026-11-19T01:00:00Z",
    accountId: "1", apiKeyId: "2", model: "gpt-6.2-sol", status: "598", retry: "false", channel: "codex" };
  await api.getUsageLogStats(filters, false);
  await api.getUsageLogsPaged({ ...filters, page: 2, pageSize: 20 });
  const [cards, logs] = urls;
  assert.equal(cards.pathname, "/api/admin/usage/logs/stats");
  assert.equal(cards.searchParams.get("detail"), "summary");
  cards.searchParams.delete("detail");
  logs.searchParams.delete("page");
  logs.searchParams.delete("page_size");
  assert.deepEqual(Object.fromEntries(cards.searchParams), Object.fromEntries(buildUsageLogSearchParams(filters)));
  assert.deepEqual(Object.fromEntries(cards.searchParams), Object.fromEntries(logs.searchParams));
});

test("usage log search params include diagnostic and traffic filters", () => {
  const params = buildUsageLogSearchParams({
    start: "2026-08-05T00:00:00Z",
    end: "2026-08-05T01:00:00Z",
    q: "rate limit",
    searchScope: "error",
    requestType: "related_internal",
    turnState: "received",
    turnStateLength: "217",
    model: "gpt-5.6-sol",
    endpoint: "/v1/responses",
    apiKeyId: "12",
    accountId: "34",
    fast: "true",
    stream: "true",
    compact: "true",
    hasCompactionHistory: "true",
    channel: "codex",
    status: "5xx",
    errorOnly: "true",
    errorKind: "server",
    retry: "true",
    viaWebsocket: "false",
    includeCanceled: "true",
  });

  assert.deepEqual(Object.fromEntries(params), {
    start: "2026-08-05T00:00:00Z",
    end: "2026-08-05T01:00:00Z",
    q: "rate limit",
    search_scope: "error",
    request_type: "related_internal",
    turn_state: "received",
    turn_state_length: "217",
    model: "gpt-5.6-sol",
    endpoint: "/v1/responses",
    api_key_id: "12",
    account_id: "34",
    fast: "true",
    stream: "true",
    compact: "true",
    has_compaction_history: "true",
    channel: "codex",
    status: "5xx",
    error_only: "true",
    error_kind: "server",
    retry: "true",
    via_websocket: "false",
    include_canceled: "true",
  });
});

test("usage log search params omit empty optional filters", () => {
  const params = buildUsageLogSearchParams({
    start: "2026-08-05T00:00:00Z",
    end: "2026-08-05T01:00:00Z",
    q: "",
    searchScope: "session",
    status: "",
    retry: "",
    requestType: "",
    turnState: "",
    turnStateLength: "",
  });

  assert.deepEqual(Object.fromEntries(params), {
    start: "2026-08-05T00:00:00Z",
    end: "2026-08-05T01:00:00Z",
  });
});

test("turn-start filters remain independent of retry filters", () => {
  for (const turnFirst of ["true", "false", "unknown"]) {
    const params = buildUsageLogSearchParams({
      start: "2026-09-19T00:00:00Z", end: "2026-09-20T00:00:00Z",
      retry: "false", turnFirst,
    });
    assert.equal(params.get("turn_first"), turnFirst);
    assert.equal(params.get("retry"), "false");
  }
  assert.equal(buildUsageLogSearchParams({ turnFirst: "" }).has("turn_first"), false);
});

test("turn-state zero means inspected but absent, not unrecorded", () => {
  const params = buildUsageLogSearchParams({ turnState: "missing", turnStateLength: "0" });
  assert.equal(params.get("turn_state_length"), "0");
  assert.equal(buildUsageLogSearchParams({ turnState: "not_recorded" }).has("turn_state_length"), false);
});

test("session prefix search uses the shared server-side log filters", () => {
  const params = buildUsageLogSearchParams({ q: "01a09012", accountId: "1706", model: "gpt-5.6-sol", status: "5xx", requestType: "compaction" });
  assert.equal(params.get("q"), "01a09012");
  assert.equal(params.get("account_id"), "1706");
  assert.equal(params.get("model"), "gpt-5.6-sol");
  assert.equal(params.get("status"), "5xx");
  assert.equal(params.get("request_type"), "compaction");
});
