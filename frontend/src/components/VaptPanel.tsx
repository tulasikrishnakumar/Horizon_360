"use client";

import { useEffect, useState } from "react";
import { Bug, CheckCircle, Clock, FileCode2 } from "lucide-react";

interface MaintenanceWindow {
  id: string;
  name: string;
  schedule_est: string;
  approved_by: string;
  ehr_safeguard: string;
}

interface VAPTFinding {
  id: string;
  title: string;
  target_asset: string;
  asset_type: string;
  cvss_v3_score: number;
  severity: string;
  cve_id: string | null;
  poc_reproduction: string;
  line_by_line_remediation: string[];
  status: string;
}

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export function VaptPanel() {
  const [windows, setWindows] = useState<MaintenanceWindow[]>([]);
  const [findings, setFindings] = useState<VAPTFinding[]>([]);

  async function loadVapt() {
    try {
      const [wRes, fRes] = await Promise.all([
        fetch(`${API_BASE}/api/v1/vapt/windows`),
        fetch(`${API_BASE}/api/v1/vapt/findings`),
      ]);
      if (wRes.ok && fRes.ok) {
        setWindows(await wRes.json());
        setFindings(await fRes.json());
      }
    } catch {
      // ignore if backend offline
    }
  }

  useEffect(() => {
    loadVapt();
  }, []);

  async function setStatus(id: string, status: "patching" | "verified_patched") {
    const res = await fetch(`${API_BASE}/api/v1/vapt/findings/${id}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    });
    if (res.ok) await loadVapt();
  }

  return (
    <div className="space-y-6">
      {/* Approved Maintenance Windows */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {windows.map((w) => (
          <div
            key={w.id}
            className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm"
          >
            <div className="flex items-center justify-between text-xs">
              <span className="flex items-center gap-1.5 font-semibold text-blue-700">
                <Clock className="h-4 w-4" />
                {w.name}
              </span>
              <span className="rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-[10px] font-semibold text-emerald-700">
                APPROVED
              </span>
            </div>
            <p className="mt-1.5 text-xs text-slate-600">
              Window: {w.schedule_est} • Approved by {w.approved_by}
            </p>
            <p className="mt-1 text-[11px] font-medium text-emerald-700">{w.ehr_safeguard}</p>
          </div>
        ))}
      </div>

      {/* CVSS v3.1 Findings Register */}
      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <h2 className="mb-4 flex items-center gap-2 text-lg font-semibold text-slate-900">
          <Bug className="h-5 w-5 text-amber-600" />
          CVSS v3.1 Vulnerability Register & Line-by-Line Remediation
        </h2>

        <div className="space-y-4">
          {findings.map((f) => (
            <article
              key={f.id}
              className="rounded-lg border border-slate-200 bg-slate-50/70 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-blue-700">
                  {f.id} • {f.target_asset} ({f.asset_type.toUpperCase()})
                  {f.cve_id ? ` • ${f.cve_id}` : ""}
                </span>
                <div className="flex items-center gap-2">
                  <span className="rounded-full border border-amber-300 bg-amber-50 px-2.5 py-0.5 text-xs font-bold text-amber-800">
                    CVSS {f.cvss_v3_score.toFixed(1)} ({f.severity.toUpperCase()})
                  </span>
                  <span className="rounded-full border border-slate-300 bg-white px-2.5 py-0.5 text-[11px] font-medium uppercase text-slate-700">
                    {f.status.replace("_", " ")}
                  </span>
                </div>
              </div>

              <h3 className="mt-2 font-semibold text-slate-900">{f.title}</h3>

              <div className="mt-3 rounded-lg border border-slate-200 bg-slate-900 p-3 text-xs">
                <p className="mb-1 flex items-center gap-1.5 font-semibold text-slate-200">
                  <FileCode2 className="h-3.5 w-3.5 text-cyan-400" />
                  Reproducible PoC (Non-Disruptive)
                </p>
                <code className="font-mono text-[11px] text-slate-300">
                  {f.poc_reproduction}
                </code>
              </div>

              <div className="mt-3 space-y-1 rounded-lg border border-emerald-200 bg-emerald-50/60 p-3 text-xs text-emerald-900">
                <p className="font-semibold text-emerald-800">Line-by-Line Configuration Fix:</p>
                {f.line_by_line_remediation.map((step) => (
                  <p key={step} className="font-mono text-[11px]">
                    {step}
                  </p>
                ))}
              </div>

              {f.status !== "verified_patched" && (
                <div className="mt-3 flex gap-2">
                  {f.status === "open" && (
                    <button
                      onClick={() => setStatus(f.id, "patching")}
                      className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-800 transition hover:bg-amber-100"
                    >
                      Mark Patching
                    </button>
                  )}
                  <button
                    onClick={() => setStatus(f.id, "verified_patched")}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-800 transition hover:bg-emerald-100"
                  >
                    <CheckCircle className="h-3.5 w-3.5" />
                    Verify Patched
                  </button>
                </div>
              )}
            </article>
          ))}
        </div>
      </section>
    </div>
  );
}
