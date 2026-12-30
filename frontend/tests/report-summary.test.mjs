import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { buildReportSummary } from "../src/lib/report-summary.mjs";

const secret = "private-marker@example.org";
const analysis = {
  raw: { headers: secret },
  summary: { investigation_id: secret, recipient: secret },
  extracted_text_preview: secret,
  sanitized_html_preview: secret,
  authentication: {
    spf: { status: "SoftFail", evidence: secret },
    dkim: { status: "Pass", details: { info: secret } },
    dmarc: { status: "None" },
  },
  urls: [{ full_url: secret }, { query: secret }],
  attachments: [{ filename: secret, sha256: secret }],
  routing_hops: [{ from_ip: secret, isp: secret }],
  threat_factors: [{ evidence: secret }],
  future_field: secret,
};
const fields = { severity: "MEDIUM", threat_score: 42, header_trust_score: 80 };
const full = {
  ...fields, analysis, subject: secret, sender: secret, recipient: secret,
  raw_headers: secret, notes: [{ content: secret }], id: secret, new_field: secret,
};
const expected = {
  schema: "sih26106.summary.v1",
  severity: "MEDIUM",
  threat_score: 42,
  header_trust_score: 80,
  reported_authentication: { spf: "SOFTFAIL", dkim: "PASS", dmarc: "NONE" },
  counts: { urls: 2, attachments: 1, routing_hops: 1, threat_factors: 1 },
};

test("browser export has an exact field set and leaves the full case intact", () => {
  const original = structuredClone(full);
  assert.deepEqual(buildReportSummary(full), expected);
  assert.deepEqual(full, original);
});

test("FastAPI archives use the same summary format", () => {
  const archive = { ...fields, forensic_analysis: analysis, analyst_notes: [secret] };
  assert.deepEqual(buildReportSummary(archive), expected);
});

test("missing and malformed collections are distinct from zero observations", () => {
  const result = buildReportSummary({
    ...fields, analysis: { urls: [], attachments: secret, routing_hops: { length: 123 } },
    spf_status: "neutral", dmarc_status: secret,
  });
  assert.deepEqual(result.counts, { urls: 0, attachments: null, routing_hops: null, threat_factors: null });
  assert.deepEqual(result.reported_authentication, { spf: "NEUTRAL", dkim: "UNKNOWN", dmarc: "UNKNOWN" });
});

test("unknown labels and arbitrary objects cannot carry message text into the file", () => {
  for (const value of [secret, "Pass " + secret, [secret], { data: secret }, null, false, 1]) {
    const summary = buildReportSummary({
      ...fields, severity: value, analysis: { authentication: { spf: { status: value } } },
    });
    assert.equal(summary.severity, "UNKNOWN");
    assert.equal(summary.reported_authentication.spf, "UNKNOWN");
    assert.ok(!JSON.stringify(summary).includes(secret));
  }
});

test("scores must be integers in the inclusive 0 to 100 range", () => {
  for (const value of [-1, 101, 4.5, "3", null, true, { value: secret }, NaN, Infinity]) {
    assert.equal(buildReportSummary({ ...full, threat_score: value }).threat_score, null);
  }
  for (const score of [0, 100]) {
    assert.equal(buildReportSummary({ ...full, header_trust_score: score }).header_trust_score, score);
  }
});

test("unrelated JSON and summaries cannot be mistaken for a full case", () => {
  for (const item of [null, {}, [], { analysis: {} }, { ...fields, analysis: [] }, expected]) {
    assert.throws(() => buildReportSummary(item), TypeError);
  }
});

const script = fileURLToPath(new URL("../scripts/summarize.mjs", import.meta.url));
function cli(input) {
  return spawnSync(process.execPath, [script], { input, encoding: "utf8" });
}

test("offline conversion emits only the summary", () => {
  const run = cli(JSON.stringify(full));
  assert.equal(run.status, 0);
  assert.equal(run.stderr, "");
  assert.deepEqual(JSON.parse(run.stdout), expected);
});

test("invalid inputs produce no output or error excerpts from the original", () => {
  for (const input of [secret, '{"value":"' + secret, JSON.stringify({ subject: secret })]) {
    const run = cli(input);
    assert.equal(run.status, 1);
    assert.equal(run.stdout, "");
    assert.ok(!run.stderr.includes(secret));
  }
});
