"use client";

import { useEffect, useState } from "react";
import { Clock, Lock, Server, ShieldCheck, Terminal } from "lucide-react";

interface ReadOnlyConnector {
  id: string;
  name: string;
  telemetry_type: string;
  read_only: boolean;
  status: string;
  events_per_min: number;
}

interface ShiftCoverage {
  shift_name: string;
  window_est: string;
  status: string;
  active_analysts: number;
}

interface SOCOverview {
  shifts_24x7: ShiftCoverage[];
  connectors: ReadOnlyConnector[];
  open_incidents: number;
  critical_incidents: number;
  contained_within_sla_pct: number;
  dual_verification_active: boolean;
}

interface SOCIncident {
  id: string;
  title: string;
  source_connector: string;
  source_ip: string;
  target_host: string;
  geo_origin: string;
  mitre_tactic: string;
  severity: string;
  status: string;
  ai_correlation_note: string;
  prescriptive_commands: string[];
  pre_authorized_playbook: string;
}

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export function SocPanel() {
  const [overview, setOverview] = useState<SOCOverview | null>(null);
  const [incidents, setIncidents] = useState<SOCIncident[]>([]);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  async function loadSoc() {
    try {
      const [ovRes, incRes] = await Promise.all([
        fetch(`${API_BASE}/api/v1/soc/overview`),
        fetch(`${API_BASE}/api/v1/soc/incidents`),
      ]);
      if (ovRes.ok && incRes.ok) {
        setOverview(await ovRes.json());
        setIncidents(await incRes.json());
      }
    } catch {
      // handled gracefully when backend is offline
    }
  }

  useEffect(() => {
    loadSoc();
  }, []);

  async function handleAction(id: string, action: "escalate" | "contain") {
    const res = await fetch(`${API_BASE}/api/v1/soc/incidents/${id}/${action}`, {
      method: "POST",
    });
    if (res.ok) {
      setActionMsg(
        action === "escalate"
          ? `Incident ${id} escalated to executives within 5-minute SLA.`
          : `Incident ${id} remotely isolated & blocked within 15-minute IR SLA.`
      );
      await loadSoc();
    }
  }

  return (
    <div className="space-y-6">
      {actionMsg && (
        <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm font-medium text-emerald-800">
          {actionMsg}
        </div>
      )}

      {/* 24/7 Shift & SLA Summary */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        {overview?.shifts_24x7.map((shift) => (
          <div
            key={shift.shift_name}
            className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm"
          >
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-900">{shift.shift_name}</span>
              <span
                className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold ${
                  shift.status === "ACTIVE"
                    ? "border border-emerald-200 bg-emerald-50 text-emerald-700"
                    : "border border-slate-200 bg-slate-100 text-slate-600"
                }`}
              >
                {shift.status}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-500">{shift.window_est}</p>
            <p className="mt-2 text-xs font-medium text-blue-700">
              {shift.active_analysts} Tier 2/3 Analysts Assigned (Zero-Gap Coverage)
            </p>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        {/* Incident Queue */}
        <section className="xl:col-span-2 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-900">
              <Clock className="h-5 w-5 text-blue-600" />
              360° Incident Queue (5m Escalation / 15m IR SLA)
            </h2>
            <span className="rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-700">
              Rapid7 Dual-Verification Active
            </span>
          </div>

          <div className="space-y-4">
            {incidents.map((inc) => (
              <article
                key={inc.id}
                className="rounded-lg border border-slate-200 bg-slate-50/70 p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-blue-700">
                    {inc.id} • {inc.target_host} ({inc.source_ip})
                  </span>
                  <div className="flex items-center gap-2">
                    <span className="rounded-full border border-slate-300 bg-white px-2.5 py-0.5 text-[11px] font-medium uppercase text-slate-700">
                      {inc.status.replace("_", " ")}
                    </span>
                    <span className="rounded-full border border-red-200 bg-red-50 px-2.5 py-0.5 text-[11px] font-semibold uppercase text-red-700">
                      {inc.severity}
                    </span>
                  </div>
                </div>

                <h3 className="mt-2 font-semibold text-slate-900">{inc.title}</h3>
                <p className="mt-1 text-xs text-slate-500">
                  Origin: {inc.geo_origin} • {inc.mitre_tactic}
                </p>
                <p className="mt-2 text-sm text-slate-700">{inc.ai_correlation_note}</p>

                {/* Prescriptive Hardening Commands */}
                <div className="mt-3 rounded-lg border border-slate-200 bg-slate-900 p-3">
                  <p className="mb-1 flex items-center gap-1.5 text-[11px] font-semibold text-amber-300">
                    <Terminal className="h-3.5 w-3.5" />
                    Prescriptive Hardening ({inc.pre_authorized_playbook})
                  </p>
                  {inc.prescriptive_commands.map((cmd) => (
                    <code
                      key={cmd}
                      className="block font-mono text-[11px] text-emerald-300"
                    >
                      $ {cmd}
                    </code>
                  ))}
                </div>

                {inc.status !== "contained_15m" && (
                  <div className="mt-3 flex flex-wrap gap-2">
                    <button
                      onClick={() => handleAction(inc.id, "escalate")}
                      className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-800 transition hover:bg-amber-100"
                    >
                      Escalate (5m SLA)
                    </button>
                    <button
                      onClick={() => handleAction(inc.id, "contain")}
                      className="rounded-lg border border-red-300 bg-red-50 px-3 py-1.5 text-xs font-semibold text-red-700 transition hover:bg-red-100"
                    >
                      Execute 15m IR Containment
                    </button>
                  </div>
                )}
              </article>
            ))}
          </div>
        </section>

        {/* Read-Only Telemetry Connectors */}
        <aside className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h2 className="mb-2 flex items-center gap-2 text-base font-semibold text-slate-900">
            <Server className="h-4 w-4 text-blue-600" />
            Read-Only Telemetry Connectors
          </h2>
          <p className="mb-4 text-xs text-slate-500">
            Zero disruptive changes without written approval from Caesar.
          </p>
          <div className="space-y-2.5">
            {overview?.connectors.map((c) => (
              <div
                key={c.id}
                className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-800">{c.name}</span>
                  <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700">
                    <Lock className="h-2.5 w-2.5" /> READ-ONLY
                  </span>
                </div>
                <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500">
                  <span>{c.telemetry_type}</span>
                  <span className="font-mono font-semibold text-blue-700">{c.events_per_min} evt/m</span>
                </div>
              </div>
            ))}
          </div>

          <div className="mt-5 rounded-xl border border-emerald-200 bg-emerald-50 p-3.5 text-xs text-emerald-900">
            <div className="flex items-center gap-1.5 font-semibold">
              <ShieldCheck className="h-4 w-4 text-emerald-700" />
              SLA Compliance: {overview?.contained_within_sla_pct ?? 100}%
            </div>
            <p className="mt-1 text-[11px] text-emerald-700">
              All critical alerts triaged with sub-15-minute IR containment readiness.
            </p>
          </div>
        </aside>
      </div>
    </div>
  );
}
