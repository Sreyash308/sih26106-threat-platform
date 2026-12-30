// A summary is a new record. Never copy a case, even with known private keys removed.
// Accept both browser/Next.js exports and FastAPI's forensic_analysis format.
const levels = ["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const results = ["PASS", "FAIL", "SOFTFAIL", "NEUTRAL", "NONE", "TEMPERROR", "PERMERROR"];

function label(value, allowed) {
  if (typeof value !== "string") return "UNKNOWN";
  return allowed.find((item) => item === value.trim().toUpperCase()) ?? "UNKNOWN";
}

function score(value) {
  return Number.isInteger(value) && value >= 0 && value <= 100 ? value : null;
}

function count(items) {
  return Array.isArray(items) ? items.length : null;
}

export function buildReportSummary(report) {
  const data = report?.analysis ?? report?.forensic_analysis;
  if (!data || typeof data !== "object" || Array.isArray(data) ||
      !("severity" in report || "threat_score" in report)) {
    throw new TypeError("Expected an SIH26106 case export.");
  }

  const status = (key) => label(
    data.authentication?.[key]?.status ?? report[key + "_status"], results
  );

  return {
    schema: "sih26106.summary.v1",
    severity: label(report.severity, levels),
    threat_score: score(report.threat_score),
    header_trust_score: score(report.header_trust_score),
    reported_authentication: {
      spf: status("spf"),
      dkim: status("dkim"),
      dmarc: status("dmarc"),
    },
    counts: {
      urls: count(data.urls),
      attachments: count(data.attachments),
      routing_hops: count(data.routing_hops),
      threat_factors: count(data.threat_factors),
    },
  };
}
