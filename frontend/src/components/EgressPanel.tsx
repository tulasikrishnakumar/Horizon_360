"use client";

import { useEffect, useState } from "react";
import { Lock, ShieldAlert, ShieldCheck, Terminal } from "lucide-react";

interface AllowlistRule {
  id: string;
  destination: string;
  port: number;
  protocol: string;
  category: string;
  fqdn_aware: boolean;
}

interface QuarantineEvent {
  id: string;
  source_host: string;
  destination: string;
  port: number;
  anomaly_type: string;
  detail: string;
  status: string;
}

interface EgressOverview {
  mode: "audit_learning" | "strict_deny_all";
  default_policy: string;
  allowlist: AllowlistRule[];
  quarantined_flows: QuarantineEvent[];
  nftables_preview: string[];
}

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export function EgressPanel() {
  const [data, setData] = useState<EgressOverview | null>(null);

  async function loadEgress() {
    try {
      const res = await fetch(`${API_BASE}/api/v1/egress/overview`);
      if (res.ok) setData(await res.json());
    } catch {
      // ignore if offline
    }
  }

  useEffect(() => {
    loadEgress();
  }, []);

  async function toggleMode() {
    if (!data) return;
    const nextMode =
      data.mode === "strict_deny_all" ? "audit_learning" : "strict_deny_all";
    const res = await fetch(`${API_BASE}/api/v1/egress/mode`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: nextMode }),
    });
    if (res.ok) await loadEgress();
  }

  async function handleQuarantine(id: string, status: "released" | "blocked") {
    const res = await fetch(`${API_BASE}/api/v1/egress/quarantine/${id}/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    });
    if (res.ok) await loadEgress();
  }

  return (
    <div className="space-y-6">
      {/* Policy Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">
            Active Egress Enforcement Policy
          </p>
          <p className="mt-1 text-base font-bold text-slate-900">
            {data?.default_policy} •{" "}
            <span className="text-blue-700">
              {data?.mode === "strict_deny_all" ? "STRICT ENFORCEMENT" : "AUDIT / LEARNING MODE"}
            </span>
          </p>
        </div>
        <button
          onClick={toggleMode}
          className="rounded-lg border border-blue-200 bg-blue-50 px-3.5 py-2 text-xs font-semibold text-blue-700 transition hover:bg-blue-100"
        >
          Switch to {data?.mode === "strict_deny_all" ? "Audit Mode" : "Strict DENY ALL"}
        </button>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        {/* Quarantined Flows */}
        <section className="xl:col-span-2 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h2 className="mb-4 flex items-center gap-2 text-lg font-semibold text-slate-900">
            <ShieldAlert className="h-5 w-5 text-red-600" />
            Real-Time Exfiltration Quarantine Queue
          </h2>
          <div className="space-y-3">
            {data?.quarantined_flows.map((q) => (
              <article key={q.id} className="rounded-lg border border-slate-200 bg-slate-50/70 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-slate-800">
                    {q.source_host} → {q.destination}:{q.port}
                  </span>
                  <div className="flex items-center gap-2">
                    <span className="rounded-full border border-red-200 bg-red-50 px-2.5 py-0.5 text-[11px] font-semibold uppercase text-red-700">
                      {q.anomaly_type.replace("_", " ")}
                    </span>
                    <span className="rounded-full border border-slate-300 bg-white px-2.5 py-0.5 text-[11px] font-medium uppercase text-slate-700">
                      {q.status}
                    </span>
                  </div>
                </div>
                <p className="mt-2 text-sm text-slate-600">{q.detail}</p>
                {q.status === "quarantined" && (
                  <div className="mt-3 flex gap-2">
                    <button
                      onClick={() => handleQuarantine(q.id, "blocked")}
                      className="rounded-lg border border-red-300 bg-red-50 px-3 py-1.5 text-xs font-semibold text-red-700 hover:bg-red-100"
                    >
                      Confirm Drop
                    </button>
                    <button
                      onClick={() => handleQuarantine(q.id, "released")}
                      className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100"
                    >
                      Caesar Release
                    </button>
                  </div>
                )}
              </article>
            ))}
          </div>
        </section>

        {/* Allowlist & nftables */}
        <aside className="space-y-6">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h2 className="mb-3 flex items-center gap-2 text-base font-semibold text-slate-900">
              <ShieldCheck className="h-4 w-4 text-emerald-600" />
              Verified Egress Allowlist
            </h2>
            <div className="space-y-2">
              {data?.allowlist.map((r) => (
                <div key={r.id} className="rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-slate-800">
                      {r.destination}:{r.port}
                    </span>
                    <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700">
                      <Lock className="h-2.5 w-2.5" /> {r.protocol}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500">{r.category}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h2 className="mb-2 flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Terminal className="h-4 w-4 text-blue-600" />
              Generated nftables Rules
            </h2>
            <div className="rounded-lg bg-slate-900 p-3 font-mono text-[10px] text-emerald-300 space-y-1">
              {data?.nftables_preview.map((line) => (
                <div key={line}>{line}</div>
              ))}
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}
