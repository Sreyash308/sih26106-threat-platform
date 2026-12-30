import { readFileSync } from "node:fs";
import { buildReportSummary } from "../src/lib/report-summary.mjs";

if (process.stdin.isTTY || process.argv.length > 2) {
  console.error("Usage: node scripts/summarize.mjs < full-case.json > summary.json");
  process.exitCode = 2;
} else {
  try {
    const report = JSON.parse(readFileSync(0, "utf8"));
    const summary = buildReportSummary(report);
    process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
  } catch {
    // JSON parser messages may include excerpts from the original email.
    console.error("Cannot summarize this file. Supply a single SIH26106 JSON case export.");
    process.exitCode = 1;
  }
}
