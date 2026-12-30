"use client";

import { useId, useRef, useState } from "react";
import { Download, X } from "lucide-react";
import { fetchInvestigation } from "@/lib/api";
import { downloadJson } from "@/lib/report-export";
import { buildReportSummary } from "@/lib/report-summary.mjs";
import type { InvestigationDetail } from "@/lib/types";

type Props = { id: string; detail?: InvestigationDetail };

export default function JsonExport({ id, detail }: Props) {
  const title = useId();
  const dialog = useRef<HTMLDialogElement>(null);
  const [report, setReport] = useState<InvestigationDetail | null>(null);
  const [preview, setPreview] = useState("");
  const [loading, setLoading] = useState(false);
  const [full, setFull] = useState(false);
  const [error, setError] = useState("");

  async function open() {
    setError("");
    setFull(false);
    setLoading(true);
    try {
      const current = detail ?? await fetchInvestigation(id);
      if (current.id !== id) throw new Error("Case mismatch");
      const summary = buildReportSummary(current);
      setPreview(JSON.stringify(summary, null, 2) + "\n");
      setReport(current);
      dialog.current?.showModal();
    } catch {
      setError("Could not prepare the report. Reload the case and try again.");
    } finally {
      setLoading(false);
    }
  }

  function save() {
    if (!report) return;
    if (full) {
      downloadJson(`forensic_report_${report.id}.json`, JSON.stringify(report, null, 2));
    } else {
      downloadJson("case-summary.json", preview);
    }
    dialog.current?.close();
  }

  return (
    <>
      <button
        type="button"
        aria-haspopup="dialog"
        aria-label={`Export JSON for ${id}`}
        onClick={open}
        disabled={loading}
        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-surface-border disabled:opacity-60"
      >
        <Download className="w-3.5 h-3.5" />
        {loading ? "Loading…" : "JSON"}
      </button>
      {error && <span role="alert" className="block text-xs text-red-300">{error}</span>}
      <dialog
        ref={dialog}
        aria-labelledby={title}
        onClose={() => { setReport(null); setPreview(""); }}
        className="w-[min(28rem,92vw)] max-h-[90vh] rounded-2xl border border-slate-700 bg-slate-900 p-5 text-left text-slate-100 shadow-2xl backdrop:bg-black/70"
      >
        <div className="flex items-center justify-between">
          <h2 id={title} className="text-base font-semibold">Export JSON</h2>
          <button type="button" aria-label="Close export" onClick={() => dialog.current?.close()}
            className="rounded p-1 text-slate-400 hover:text-white">
            <X className="h-4 w-4" />
          </button>
        </div>
        <p className="mt-1 truncate font-mono text-xs text-slate-400">{id}</p>
        <fieldset className="my-4 grid grid-cols-2 gap-2 text-xs font-semibold">
          <legend className="sr-only">Report contents</legend>
          {["Summary", "Full case"].map((name, index) => (
            <label key={name} className="flex items-center gap-2 rounded-lg border border-slate-700 p-3 cursor-pointer">
              <input type="radio" name={title} checked={full === (index === 1)}
                onChange={() => setFull(index === 1)} className="accent-indigo-400" />
              {name}
            </label>
          ))}
        </fieldset>
        {full ? (
          <p role="status" className="rounded-lg border border-amber-800 bg-amber-950/50 p-3 text-xs leading-5 text-amber-200">
            The full case can include personal addresses, message text, headers, links and private notes.
            Keep it in an approved location.
          </p>
        ) : (
          <>
            <p className="mb-2 text-xs leading-5 text-slate-300">
              Review the exact file below. It omits case IDs, message text and notes.
              Scores and counts may still identify a case in a small group.
            </p>
            <pre tabIndex={0} aria-label="Summary JSON preview" className="max-h-[34vh] overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-xs leading-5 text-indigo-200">{preview}</pre>
          </>
        )}
        <div className="mt-5 flex justify-end gap-2 text-xs font-semibold">
          <button type="button" className="px-3 py-2 text-slate-300 hover:text-white" onClick={() => dialog.current?.close()}>Cancel</button>
          <button type="button" className="rounded-lg bg-indigo-600 px-4 py-2 text-white hover:bg-indigo-500" onClick={save}>
            {full ? "Download full case" : "Download summary"}
          </button>
        </div>
      </dialog>
    </>
  );
}
