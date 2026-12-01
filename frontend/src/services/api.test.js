import test from "node:test";
import assert from "node:assert/strict";
import { getApiBaseUrl, lookupKEV, queryCTI } from "./api.js";

test("API URL comes from runtime configuration and is normalized", () => {
  assert.equal(getApiBaseUrl({ apiBaseUrl: "http://127.0.0.1:8000/" }), "http://127.0.0.1:8000");
  assert.throws(() => getApiBaseUrl({}), /not configured/);
  assert.throws(() => getApiBaseUrl({ apiBaseUrl: "file:///tmp" }), /invalid/);
});

test("query submits the expected request and parses the complete response", async () => {
  let captured;
  const payload = { query: "  ransomware? ", answer: "answer", sources: [], execution_trace: { entries: [] } };
  const result = await queryCTI("  ransomware? ", {
    baseUrl: "http://api.test",
    fetchImpl: async (url, options) => {
      captured = { url, options };
      return { ok: true, json: async () => payload };
    },
  });
  assert.equal(captured.url, "http://api.test/query");
  assert.equal(captured.options.method, "POST");
  assert.deepEqual(JSON.parse(captured.options.body), { query: "ransomware?" });
  assert.equal(result.execution_trace.entries.length, 0);
});

test("query reports sanitized API and network failures", async () => {
  await assert.rejects(queryCTI("test", { baseUrl: "http://api.test", fetchImpl: async () => { throw new Error("secret stack"); } }), /Could not reach/);
  await assert.rejects(queryCTI("test", { baseUrl: "http://api.test", fetchImpl: async () => ({ ok: false, status: 500, json: async () => ({ detail: { error: { message: "Safe public error" } } }) }) }), /Safe public error/);
  await assert.rejects(queryCTI("   ", { baseUrl: "http://api.test" }), /Enter a CTI question/);
});


test("KEV lookup normalizes CVEs and reports upstream errors", async () => {
  const baseUrl = "http://localhost:8000";
  const result = await lookupKEV(" cve-2024-3400 ", {
    baseUrl,
    fetchImpl: async (url, options) => {
      assert.equal(url, baseUrl + "/api/risk/kev-90d/by-cve");
      assert.deepEqual(JSON.parse(options.body), { cve_id: "CVE-2024-3400" });
      return { ok: true, json: async () => ({ kev_90d_ranking_score: 0.04 }) };
    },
  });
  assert.equal(result.kev_90d_ranking_score, 0.04);
  await assert.rejects(lookupKEV("invalid", { baseUrl }), /valid CVE/);
  await assert.rejects(lookupKEV("CVE-2024-3400", {
    baseUrl,
    fetchImpl: async () => ({ ok: false, status: 504, json: async () => ({ detail: "Upstream timed out" }) }),
  }), /Upstream timed out/);
});

test("summary mode is opt-in on the wire", async () => {
  const result = await queryCTI("Kyber evidence", {
    responseMode: "grounded_summary",
    baseUrl: "http://localhost:8000",
    fetchImpl: async (_url, options) => {
      assert.deepEqual(JSON.parse(options.body), { query: "Kyber evidence", response_mode: "grounded_summary" });
      return { ok: true, json: async () => ({ answer_mode: "grounded_summary" }) };
    },
  });
  assert.equal(result.answer_mode, "grounded_summary");
});
