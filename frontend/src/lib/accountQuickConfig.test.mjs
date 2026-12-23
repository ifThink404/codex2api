import assert from "node:assert/strict";
import test from "node:test";

import {
  accountHasQuickConfigDetails,
  buildQuickConfigSavePayload,
  canSaveQuickConfig,
  formStateFromAccount,
  isQuickConfigFormCurrent,
  normalizeCodexFingerprintMode,
} from "./accountQuickConfig.ts";

const listRow = {
  id: 42,
  detail_loaded: false,
  codex_fingerprint_mode: "full",
  tags: ["shared"],
  group_ids: [1],
};

const detailedRow = {
  id: 42,
  detail_loaded: true,
  codex_fingerprint_mode: "full",
  score_bias_override: null,
  base_concurrency_override: 4,
  scheduler_priority: 8,
  skip_warm_tier: true,
  proxy_url: "http://127.0.0.1:7890",
  custom_headers: { "Chatgpt-Account-Id": "team-workspace" },
  tags: ["shared"],
  group_ids: [1],
};

test("custom score accepts the extended range and rejects overflow without truncating", () => {
  for (const score of [-10000, -201, 0, 201, 10000]) {
    const form = formStateFromAccount({ ...detailedRow, score_bias_override: score });
    const result = buildQuickConfigSavePayload(form, true);
    assert.equal(result.ok, true);
    assert.equal(result.payload.score_bias_override, score);
  }
  for (const scoreInput of ["-10001", "10001", "10000.5", "99.5", "10000oops", "", "Infinity"]) {
    const form = { ...formStateFromAccount(detailedRow), scoreMode: "custom", scoreInput };
    assert.deepEqual(buildQuickConfigSavePayload(form, true), { ok: false, error: "invalid_score" });
  }
  const form = { ...formStateFromAccount(detailedRow), scoreMode: "default", scoreInput: "10000" };
  assert.equal(buildQuickConfigSavePayload(form, true).payload.score_bias_override, null);
});

test("list rows without detail_loaded are not treated as a complete source", () => {
  assert.equal(accountHasQuickConfigDetails(listRow), false);
  assert.equal(accountHasQuickConfigDetails(detailedRow), true);
  assert.equal(accountHasQuickConfigDetails(null), false);
});

test("formStateFromAccount keeps full fingerprint mode instead of falling back to off", () => {
  const form = formStateFromAccount(detailedRow);
  assert.equal(form.accountId, 42);
  assert.equal(form.fingerprintMode, "full");
  assert.equal(form.concurrencyMode, "custom");
  assert.equal(form.concurrencyInput, "4");
  assert.match(form.customHeadersText, /team-workspace/);
});

test("missing fingerprint mode normalizes to off", () => {
  assert.equal(normalizeCodexFingerprintMode(undefined), "off");
  assert.equal(normalizeCodexFingerprintMode("converge"), "off");
  const form = formStateFromAccount({ id: 7 });
  assert.equal(form.fingerprintMode, "off");
  assert.equal(form.customHeadersText, "");
});

test("round convergence survives account form loading and saving", () => {
  const form = formStateFromAccount({ ...detailedRow, codex_fingerprint_mode: "round" });
  assert.equal(form.fingerprintMode, "round");
  const result = buildQuickConfigSavePayload(form, true);
  assert.equal(result.ok, true);
  if (result.ok) assert.equal(result.payload.codex_fingerprint_mode, "round");
});

test("turn_id rounds survive account form loading and saving", () => {
  const form = formStateFromAccount({ ...detailedRow, codex_fingerprint_mode: "turn_round" });
  assert.equal(form.fingerprintMode, "turn_round");
  const result = buildQuickConfigSavePayload(form, true);
  assert.equal(result.ok, true);
  if (result.ok) assert.equal(result.payload.codex_fingerprint_mode, "turn_round");
});

test("save is blocked until the form belongs to the current account", () => {
  const form = formStateFromAccount(detailedRow);
  assert.equal(
    canSaveQuickConfig({
      status: "loading",
      saving: false,
      form: null,
      accountId: 42,
    }),
    false,
  );
  assert.equal(
    canSaveQuickConfig({
      status: "error",
      saving: false,
      form: null,
      accountId: 42,
    }),
    false,
  );
  assert.equal(
    canSaveQuickConfig({
      status: "ready",
      saving: false,
      form,
      accountId: 99,
    }),
    false,
  );
  assert.equal(
    canSaveQuickConfig({
      status: "ready",
      saving: false,
      form,
      accountId: 42,
    }),
    true,
  );
  assert.equal(isQuickConfigFormCurrent(form, 42), true);
  assert.equal(isQuickConfigFormCurrent(form, 99), false);
});

test("payload is refused before details are ready so list defaults cannot clear headers", () => {
  const listForm = formStateFromAccount(listRow);
  const blocked = buildQuickConfigSavePayload(listForm, false);
  assert.equal(blocked.ok, false);
  if (!blocked.ok) assert.equal(blocked.error, "not_ready");

  const alsoBlocked = buildQuickConfigSavePayload(null, true);
  assert.equal(alsoBlocked.ok, false);
  if (!alsoBlocked.ok) assert.equal(alsoBlocked.error, "not_ready");
});

test("ready details round-trip custom headers and full fingerprint mode", () => {
  const form = formStateFromAccount(detailedRow);
  const result = buildQuickConfigSavePayload(form, true);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.payload.codex_fingerprint_mode, "full");
  assert.deepEqual(result.payload.custom_headers, {
    "Chatgpt-Account-Id": "team-workspace",
  });
  assert.equal(result.payload.base_concurrency_override, 4);
  assert.equal(result.payload.scheduler_priority, 8);
  assert.equal(result.payload.skip_warm_tier, true);
  assert.equal(result.payload.proxy_url, "http://127.0.0.1:7890");
});

test("clearing the headers field after details loaded sends null, not an omitted key", () => {
  const form = {
    ...formStateFromAccount(detailedRow),
    customHeadersText: "   ",
  };
  const result = buildQuickConfigSavePayload(form, true);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal("custom_headers" in result.payload, true);
  assert.equal(result.payload.custom_headers, null);
});

test("invalid custom header JSON is rejected instead of being saved as empty", () => {
  const form = {
    ...formStateFromAccount(detailedRow),
    customHeadersText: "{not-json",
  };
  const result = buildQuickConfigSavePayload(form, true);
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.error, "invalid_headers");
});
