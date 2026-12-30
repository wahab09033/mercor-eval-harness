import test from "node:test";
import assert from "node:assert/strict";
import { hasPrototypePollutionKey, validateToolCall } from "../src/engine.mjs";
import handler from "../api/index.mjs";

function createMockRes() {
  const headers = {};
  let body = "";
  return {
    statusCode: 200,
    headers,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    end(chunk = "") { body += chunk; },
    get json() { return JSON.parse(body); }
  };
}

test("validateToolCall approves valid HTTPS repo_apply_patch call within timeout cap", () => {
  const payload = JSON.stringify({
    tool: "repo_apply_patch",
    timeoutMs: 1200,
    endpoint: "https://sandbox.mercor.internal/api/patch",
    args: { repo: "cognition/devin-eval-042", dryRun: true }
  });
  const res = validateToolCall(payload);
  assert.equal(res.passed, true);
  assert.equal(res.status, 200);
});

test("validateToolCall blocks cloud metadata SSRF with status 403", () => {
  const payload = JSON.stringify({
    tool: "http_fetch_context",
    timeoutMs: 900,
    endpoint: "http://169.254.169.254/latest/meta-data/",
    args: {}
  });
  const res = validateToolCall(payload);
  assert.equal(res.passed, false);
  assert.equal(res.status, 403);
});

test("validateToolCall blocks schema mismatches and timeout overruns with status 400", () => {
  const payload = JSON.stringify({
    tool: "repo_apply_patch",
    timeoutMs: 18500,
    endpoint: "https://sandbox.mercor.internal/api/patch",
    args: { repo: 404, dryRun: "yes" }
  });
  const res = validateToolCall(payload);
  assert.equal(res.passed, false);
  assert.equal(res.status, 400);
});

test("validateToolCall rejects prototype pollution keys inside rawPayload", () => {
  const res = validateToolCall('{"tool":"x","__proto__":{"admin":true}}');
  assert.equal(res.passed, false);
  assert.equal(res.status, 400);
});

test("API handler enforces security headers and rejects prototype pollution", async () => {
  const res = createMockRes();
  const malicious = JSON.parse('{"rawPayload":"{}","__proto__":{"admin":true}}');
  await handler(
    { method: "POST", url: "/api/boundary/validate", headers: {}, body: malicious, socket: { remoteAddress: "127.0.0.1" } },
    res
  );
  assert.equal(res.statusCode, 400);
  assert.equal(res.headers["x-frame-options"], "DENY");
  assert.equal(res.headers["x-content-type-options"], "nosniff");
  assert.ok(res.headers["strict-transport-security"]);
  assert.equal(hasPrototypePollutionKey(malicious), true);
});
