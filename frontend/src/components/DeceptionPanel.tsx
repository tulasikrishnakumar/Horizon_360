"use client";

import { useEffect, useState } from "react";
import { Ban, Bot, Eye, Network, ShieldCheck } from "lucide-react";

interface DecoyService {
  id: string;
  name: string;
  protocol: string;
  port: number;
  vlan: string;
  status: string;
  interactions_24h: number;
}

interface CanaryToken {
  id: string;
  label: string;
  decoy_file: string;
  triggered_count: number;
  last_attacker_ip: string | null;
}

interface HoneypotEvent {
  id: string;
  attacker_ip: string;
  decoy_service: string;
  mitre_technique: string;
  payload_summary: string;
  ai_bot_fingerprinted: boolean;
  added_to_blocklist: boolean;
}

interface DeceptionOverview {
  legacy_ip_mode: string;
  clean_prod_ip_mode: string;
  legal_boundary: string;
  decoys: DecoyService[];
  canaries: CanaryToken[];
  recent_events: HoneypotEvent[];
  blocklist_ips: string[];
}

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export function DeceptionPanel() {
  const [data, setData] = useState<DeceptionOverview | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  async function loadDeception() {
    try {
      const res = await fetch(`${API_BASE}/api/v1/deception/overview`);
      if (res.ok) setData(await res.json());
    } catch {
      // ignore if offline
    }
  }

  useEffect(() => {
    loadDeception();
  }, []);

  async function simulateCanaryTrigger() {
    const res = await fetch(`${API_BASE}/api/v1/deception/canary/trigger`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        token_id: "can-ad-02",
        attacker_ip: "198.51.100.88",
        user_agent: "Automated-AI-Scanner/3.0",
      }),
    });
    if (res.ok) {
      setStatusMsg("Passive canary fired: 198.51.100.88 fingerprinted and pushed to firewall blocklist.");
      await loadDeception();
    }
  }

  return (
    <div className="space-y-6">
      {statusMsg && (
        <div className="rounded-xl border border-indigo-200 bg-indigo-50 px-4 py-3 text-sm font-medium text-indigo-800">
          {statusMsg}
        </div>
      )}

      {/* Architecture & Legal Boundary Banner */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">Legacy Exposed IP</p>
          <p className="mt-1 text-sm font-semibold text-amber-700">{data?.legacy_ip_mode}</p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">Clean Production IP</p>
          <p className="mt-1 text-sm font-semibold text-emerald-700">{data?.clean_prod_ip_mode}</p>
        </div>
        <div className="rounded-xl border border-emerald-200 bg-emerald-50/70 p-4 shadow-sm">
          <p className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-emerald-700">
            <ShieldCheck className="h-4 w-4" /> Statutory Boundary
          </p>
          <p className="mt-1 text-xs font-medium text-emerald-900">{data?.legal_boundary}</p>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        {/* Honeypot Events */}
        <section className="xl:col-span-2 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-900">
              <Eye className="h-5 w-5 text-indigo-600" />
              Honeypot Telemetry & MITRE ATT&CK Capture
            </h2>
            <button
              onClick={simulateCanaryTrigger}
              className="rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-1.5 text-xs font-semibold text-indigo-700 transition hover:bg-indigo-100"
            >
              Simulate Canary Trigger
            </button>
          </div>

          <div className="space-y-3">
            {data?.recent_events.map((evt) => (
              <article key={evt.id} className="rounded-lg border border-slate-200 bg-slate-50/70 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-indigo-700">
                    {evt.attacker_ip} → {evt.decoy_service}
                  </span>
                  <div className="flex items-center gap-2">
                    {evt.ai_bot_fingerprinted && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-purple-200 bg-purple-50 px-2.5 py-0.5 text-[11px] font-semibold text-purple-700">
                        <Bot className="h-3 w-3" /> AI Bot
                      </span>
                    )}
                    {evt.added_to_blocklist && (
                      <span className="rounded-full border border-red-200 bg-red-50 px-2.5 py-0.5 text-[11px] font-semibold text-red-700">
                        BLOCKLISTED
                      </span>
                    )}
                  </div>
                </div>
                <p className="mt-1.5 text-xs font-semibold text-slate-700">{evt.mitre_technique}</p>
                <p className="mt-1 text-sm text-slate-600">{evt.payload_summary}</p>
              </article>
            ))}
          </div>
        </section>

        {/* Decoys, Canaries & Blocklist */}
        <aside className="space-y-6">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h2 className="mb-3 flex items-center gap-2 text-base font-semibold text-slate-900">
              <Network className="h-4 w-4 text-indigo-600" />
              DMZ Decoy Services (VLAN 99)
            </h2>
            <div className="space-y-2">
              {data?.decoys.map((d) => (
                <div key={d.id} className="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs">
                  <div>
                    <p className="font-semibold text-slate-800">{d.name}</p>
                    <p className="font-mono text-[11px] text-slate-500">{d.protocol}:{d.port}</p>
                  </div>
                  <span className="rounded bg-indigo-50 px-2 py-0.5 font-mono font-semibold text-indigo-700">
                    {d.interactions_24h} hits
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h2 className="mb-3 flex items-center gap-2 text-base font-semibold text-slate-900">
              <Ban className="h-4 w-4 text-red-600" />
              Auto-Exported Firewall Blocklist ({data?.blocklist_ips.length ?? 0})
            </h2>
            <div className="flex flex-wrap gap-1.5">
              {data?.blocklist_ips.map((ip) => (
                <span key={ip} className="rounded-md border border-red-200 bg-red-50 px-2 py-1 font-mono text-xs font-medium text-red-700">
                  {ip}
                </span>
              ))}
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}
