// Run after npm run build. This starts a fresh local server with synthetic data.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:net";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { buildReportSummary } from "../../src/lib/report-summary.mjs";

test("standalone demo cases open and export without a separate FastAPI server", async (t) => {
  const host = "127.0.0.1";
  const socket = createServer().listen(0, host);
  await once(socket, "listening");
  const { port } = socket.address();
  await new Promise((resolve) => socket.close(resolve));
  const server = spawn(process.execPath, [
    "node_modules/next/dist/bin/next", "start", "-H", host, "-p", String(port),
  ], { stdio: "inherit" });
  t.after(async () => {
    if (server.exitCode === null && server.signalCode === null) {
      const exited = once(server, "exit");
      server.kill();
      await exited;
    }
  });

  const base = `http://${host}:${port}/api/v1/investigations`;
  let listing;
  for (let attempt = 0; attempt < 100 && server.exitCode === null; attempt++) {
    try {
      listing = await fetch(base, { signal: AbortSignal.timeout(3000) });
      break;
    } catch {
      await delay(100);
    }
  }
  assert.equal(listing?.status, 200, "server did not list demo cases");
  const { items } = await listing.json();
  assert.ok(items.length > 0);
  for (const { id } of items) {
    const endpoint = base + "/" + encodeURIComponent(id);
    const response = await fetch(endpoint);
    assert.equal(response.status, 200, "could not open a listed demo case");
    const { data } = await response.json();
    assert.equal(data.id, id);
    const archive = await fetch(endpoint + "/export/json");
    assert.equal(archive.status, 200);
    const full = await archive.json();
    assert.equal(full.id, id);
    const summary = buildReportSummary(full);
    assert.deepEqual(summary, buildReportSummary(data));
    assert.equal(summary.threat_score, data.threat_score);
    assert.equal(summary.counts.urls, data.analysis.urls.length);
    const printable = await fetch(endpoint + "/report/pdf");
    assert.equal(printable.status, 200);
    assert.match(await printable.text(), /<title>Forensic Report/);
  }
  assert.equal((await fetch(base + "/INV-MISSING")).status, 404);

  // A synthetic upload may be returned to the sender, never to the shared directory.
  const form = new FormData();
  form.set("raw_text", "From: desk@example.org\nSubject: Local sample\n\nMeeting at noon.");
  const uploaded = await fetch(`http://${host}:${port}/api/v1/analyze`, { method: "POST", body: form });
  assert.equal(uploaded.status, 200);
  const { summary } = await uploaded.json();
  const newID = summary.investigation_id;
  assert.ok(newID);
  const after = await (await fetch(base)).json();
  assert.equal(after.items.some((item) => item.id === newID), false);
  assert.equal((await fetch(base + "/" + newID)).status, 404);
  assert.equal((await fetch(base + "/" + newID + "/export/json")).status, 404);
});
