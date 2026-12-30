import assert from "node:assert/strict";
import test from "node:test";
import { escapeReportText } from "../src/lib/report-text.mjs";

test("print views preserve display names, brackets, quotes and Unicode as text", () => {
  assert.equal(
    escapeReportText('A & B <team@example.org> "Résumé" — Jo\'s'),
    "A &amp; B &lt;team@example.org&gt; &quot;Résumé&quot; — Jo&#39;s"
  );
});

test("a zero score is visible and an absent value renders empty", () => {
  assert.equal(escapeReportText(0), "0");
  assert.equal(escapeReportText(null), "");
  assert.equal(escapeReportText(undefined), "");
});
