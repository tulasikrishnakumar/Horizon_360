"use client";

import { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BellRing,
  FileCheck2,
  Globe,
  LogOut,
  Mail,
  RefreshCw,
  Shield,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { AuditLogPanel } from "@/components/AuditLogPanel";
import { AuthUser, LoginScreen } from "@/components/LoginScreen";
import { ReportPreviewPanel } from "@/components/ReportPreviewPanel";
import { SocPanel } from "@/components/SocPanel";

interface ThreatItem {
  id: string;
  source_name: string;
  title: string;
  summary: string;
  is_new_york: boolean;
  ny_matched_signals: string[];
  sector: string;
  horizon_asset_match: boolean;
  matched_assets: string[];
  severity: "critical" | "high" | "medium" | "low";
  emergency_triggered: boolean;
  published_at: string;
}

interface CTISource {
  id: string;
  name: string;
  source_type: string;
  requires_tor: boolean;
  status: string;
}

interface LookalikeDomain {
  domain: string;
  technique: string;
  risk_score: number;
  dns_resolves: boolean;
}

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "";

const SEVERITY_BADGE: Record<string, string> = {
  critical: "border-red-200 bg-red-50 text-red-700",
  high: "border-orange-200 bg-orange-50 text-orange-700",
  medium: "border-amber-200 bg-amber-50 text-amber-800",
  low: "border-slate-200 bg-slate-100 text-slate-700",
};

export default function CommandCenterPage() {
  const [threats, setThreats] = useState<ThreatItem[]>([]);
  const [sources, setSources] = useState<CTISource[]>([]);
  const [lookalikes, setLookalikes] = useState<LookalikeDomain[]>([]);
  const [nyOnly, setNyOnly] = useState(false);
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [activeTab, setActiveTab] = useState<"cti" | "reports" | "soc" | "audit">("cti");
  const [loading, setLoading] = useState(true);
  const [alertStatus, setAlertStatus] = useState<string | null>(null);
  const [backendOnline, setBackendOnline] = useState(true);

  // Restore session & active tab across page reloads
  useEffect(() => {
    const savedToken = sessionStorage.getItem("h360_token");
    const savedUser = sessionStorage.getItem("h360_user");
    const savedTab = sessionStorage.getItem("h360_tab") as
      | "cti"
      | "reports"
      | "soc"
      | "audit"
      | null;

    if (savedTab) setActiveTab(savedTab);

    if (savedToken && savedUser) {
      setToken(savedToken);
      try {
        setUser(JSON.parse(savedUser));
      } catch {
        sessionStorage.removeItem("h360_token");
        sessionStorage.removeItem("h360_user");
      }
      fetch(`${API_BASE}/api/v1/auth/me`, {
        headers: { Authorization: `Bearer ${savedToken}` },
      })
        .then((res) => {
          if (res.status === 401) {
            sessionStorage.removeItem("h360_token");
            sessionStorage.removeItem("h360_user");
            setToken(null);
            setUser(null);
          }
        })
        .catch(() => {});
    }
    setAuthReady(true);
  }, []);

  useEffect(() => {
    if (authReady) {
      sessionStorage.setItem("h360_tab", activeTab);
    }
  }, [activeTab, authReady]);

  async function loadData(filterNy = nyOnly) {
    setLoading(true);
    try {
      const [tRes, sRes, lRes] = await Promise.all([
        fetch(`${API_BASE}/api/v1/cti/threats?ny_only=${filterNy}`),
        fetch(`${API_BASE}/api/v1/cti/sources`),
        fetch(`${API_BASE}/api/v1/cti/lookalikes`),
      ]);
      if (!tRes.ok || !sRes.ok || !lRes.ok) throw new Error("API error");
      setThreats(await tRes.json());
      setSources(await sRes.json());
      setLookalikes(await lRes.json());
      setBackendOnline(true);
    } catch {
      setBackendOnline(false);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadData(nyOnly);
  }, [nyOnly]);

  async function triggerScan() {
    setAlertStatus("Running live CTI scan across 10+ sources...");
    try {
      await fetch(`${API_BASE}/api/v1/cti/scan`, { method: "POST" });
      await loadData(nyOnly);
      setAlertStatus("CTI scan complete. Feeds updated.");
    } catch {
      setAlertStatus("Failed to reach backend API.");
    }
  }

  async function testMorseEmergency() {
    setAlertStatus("Dispatching emergency Morse-code priority drill...");
    try {
      const res = await fetch(`${API_BASE}/api/v1/cti/alerts/test-emergency`, {
        method: "POST",
      });
      const data = await res.json();
      setAlertStatus(
        `Drill Sent -> ${data.code_word_header} to ${data.recipient_email}`
      );
    } catch {
      setAlertStatus("Emergency drill failed: backend unreachable.");
    }
  }

  const nyCount = threats.filter((t) => t.is_new_york).length;
  const horizonHits = threats.filter((t) => t.horizon_asset_match).length;
  const criticalCount = threats.filter((t) => t.severity === "critical").length;

  const navItems = [
    { id: "cti" as const, label: "M1: NY Regional CTI", icon: Globe },
    { id: "reports" as const, label: "M1: Scheduled Reports", icon: Mail },
    { id: "soc" as const, label: "M2: 24/7 Managed SOC", icon: Activity },
    ...(user && (user.role === "admin" || user.role === "soc_analyst")
      ? [{ id: "audit" as const, label: "RBAC Audit Trail", icon: FileCheck2 }]
      : []),
  ];

  const titles: Record<typeof activeTab, string> = {
    cti: "Module 1: NY Regional CTI & AI Brand Command Center",
    reports: "Module 1: Scheduled Threat Reports & Email Designer",
    soc: "Module 2: 24/7 Managed SOC & 360° Dashboard",
    audit: "HIPAA & NYDFS Immutable Audit Trail",
  };

  if (!authReady) {
    return (
      <div className="flex min-h-screen w-full items-center justify-center bg-slate-50 text-sm text-slate-500">
        Restoring session...
      </div>
    );
  }

  if (!token || !user) {
    return (
      <LoginScreen
        onSuccess={(t, u) => {
          sessionStorage.setItem("h360_token", t);
          sessionStorage.setItem("h360_user", JSON.stringify(u));
          setToken(t);
          setUser(u);
        }}
      />
    );
  }

  return (
    <div className="flex min-h-screen w-full bg-slate-50 text-slate-900">
      {/* Fixed Full-Height Left Navigation Rail */}
      <aside className="hidden w-64 shrink-0 flex-col justify-between border-r border-slate-200 bg-white p-5 lg:sticky lg:top-0 lg:flex lg:h-screen lg:overflow-y-auto">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-blue-600 text-white shadow-sm">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <p className="text-sm font-bold tracking-tight text-slate-900">
                Horizon 360°
              </p>
              <p className="text-[11px] font-medium text-slate-500">Roblocksec SOC</p>
            </div>
          </div>

          <div className="mt-8 space-y-1.5">
            <p className="px-2.5 text-[10px] font-bold uppercase tracking-wider text-slate-400">
              Security Modules
            </p>
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setActiveTab(item.id)}
                  className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2.5 text-left text-xs font-semibold transition ${
                    active
                      ? "border border-blue-200 bg-blue-50 text-blue-700"
                      : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="space-y-3">
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs">
            <p className="font-semibold text-slate-900">{user.full_name}</p>
            <span className="mt-1 inline-block rounded-full border border-blue-200 bg-blue-50 px-2 py-0.5 text-[10px] font-bold uppercase text-blue-700">
              {user.role}
            </span>
            <button
              onClick={() => {
                sessionStorage.removeItem("h360_token");
                sessionStorage.removeItem("h360_user");
                sessionStorage.removeItem("h360_tab");
                setToken(null);
                setUser(null);
              }}
              className="mt-2.5 flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-slate-700 hover:bg-slate-100"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign Out
            </button>
          </div>
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-[11px] text-slate-600">
            <p className="font-semibold text-slate-900">HIPAA & NYDFS Ready</p>
            <p className="mt-1 leading-relaxed">
              08:00 AM EST Quantum Digest • Sub-15m IR SLA
            </p>
          </div>
        </div>
      </aside>

      {/* Full-Width Main Workspace */}
      <main className="flex-1 w-full px-5 py-6 lg:px-8">
        {/* Header */}
        <header className="mb-6 flex flex-col gap-4 border-b border-slate-200 pb-5 md:flex-row md:items-center md:justify-between">
          <div>
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-blue-700">
              <Shield className="h-4 w-4" />
              Horizon Family Medical Group • 360° Cyber Protection
            </div>
            <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900">
              {titles[activeTab]}
            </h1>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${
                backendOnline
                  ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                  : "border-red-200 bg-red-50 text-red-700"
              }`}
            >
              <Activity className="h-3.5 w-3.5" />
              {backendOnline ? "Engine Online" : "Backend Offline (Port 8000)"}
            </span>

            <button
              onClick={triggerScan}
              className="inline-flex items-center gap-2 rounded-lg border border-blue-200 bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-blue-700"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Run CTI Scan
            </button>

            <button
              onClick={testMorseEmergency}
              className="inline-flex items-center gap-2 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-xs font-semibold text-red-700 transition hover:bg-red-100"
            >
              <BellRing className="h-3.5 w-3.5" />
              Test Morse Alert
            </button>
          </div>
        </header>

        {alertStatus && (
          <div className="mb-6 rounded-xl border border-blue-200 bg-blue-50 px-4 py-3 text-sm font-medium text-blue-800">
            {alertStatus}
          </div>
        )}

        {/* Mobile Module Switcher */}
        <nav className="mb-6 flex flex-wrap gap-2 border-b border-slate-200 pb-3 lg:hidden">
          {navItems.map((item) => (
            <button
              key={item.id}
              onClick={() => setActiveTab(item.id)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                activeTab === item.id
                  ? "border border-blue-200 bg-blue-50 text-blue-700"
                  : "text-slate-600 hover:bg-slate-100"
              }`}
            >
              {item.label}
            </button>
          ))}
        </nav>

        {activeTab === "reports" ? (
          <ReportPreviewPanel />
        ) : activeTab === "soc" ? (
          <SocPanel />
        ) : activeTab === "audit" ? (
          <AuditLogPanel token={token} />
        ) : (
          <>
            {/* KPI Cards */}
            <section className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
                <div className="flex items-center justify-between text-xs font-medium text-slate-500">
                  <span>Active CTI Feeds</span>
                  <Globe className="h-4 w-4 text-blue-600" />
                </div>
                <p className="mt-2 text-2xl font-bold text-slate-900">{sources.length}</p>
                <p className="mt-1 text-xs text-slate-500">Tor, Telegram, Paste & Public</p>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
                <div className="flex items-center justify-between text-xs font-medium text-slate-500">
                  <span>New York Regional Hits</span>
                  <AlertTriangle className="h-4 w-4 text-amber-600" />
                </div>
                <p className="mt-2 text-2xl font-bold text-slate-900">{nyCount}</p>
                <p className="mt-1 text-xs text-slate-500">NYC / NYS Geo-Matched</p>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
                <div className="flex items-center justify-between text-xs font-medium text-slate-500">
                  <span>Horizon Asset Hits</span>
                  <ShieldAlert className="h-4 w-4 text-red-600" />
                </div>
                <p className="mt-2 text-2xl font-bold text-red-600">{horizonHits}</p>
                <p className="mt-1 text-xs text-slate-500">horizonfamilymedgroup.com</p>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
                <div className="flex items-center justify-between text-xs font-medium text-slate-500">
                  <span>Critical / Quantum Digest</span>
                  <Mail className="h-4 w-4 text-emerald-600" />
                </div>
                <p className="mt-2 text-2xl font-bold text-slate-900">{criticalCount}</p>
                <p className="mt-1 text-xs text-slate-500">Daily Digest: 08:00 AM EST</p>
              </div>
            </section>

            <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
              {/* Threat Feed */}
              <section className="xl:col-span-2 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                <div className="mb-4 flex items-center justify-between">
                  <h2 className="text-lg font-semibold text-slate-900">
                    AI-Triaged Threat Intelligence Feed
                  </h2>
                  <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-700">
                    <input
                      type="checkbox"
                      checked={nyOnly}
                      onChange={(e) => setNyOnly(e.target.checked)}
                      className="rounded border-slate-300 text-blue-600"
                    />
                    New York Only
                  </label>
                </div>

                {loading ? (
                  <p className="py-8 text-center text-sm text-slate-500">
                    Loading threat telemetry...
                  </p>
                ) : (
                  <div className="space-y-3">
                    {threats.map((item) => (
                      <article
                        key={item.id}
                        className="rounded-lg border border-slate-200 bg-slate-50/70 p-4"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-blue-700">
                            {item.source_name} • {item.sector.toUpperCase()}
                          </span>
                          <div className="flex items-center gap-2">
                            {item.is_new_york && (
                              <span className="rounded-full border border-blue-200 bg-blue-50 px-2.5 py-0.5 text-[11px] font-semibold text-blue-700">
                                NY MATCH
                              </span>
                            )}
                            {item.horizon_asset_match && (
                              <span className="rounded-full border border-red-200 bg-red-50 px-2.5 py-0.5 text-[11px] font-semibold text-red-700">
                                HORIZON ASSET
                              </span>
                            )}
                            <span
                              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                                SEVERITY_BADGE[item.severity] || SEVERITY_BADGE.medium
                              }`}
                            >
                              {item.severity}
                            </span>
                          </div>
                        </div>
                        <h3 className="mt-2 font-semibold text-slate-900">{item.title}</h3>
                        <p className="mt-1 text-sm text-slate-600">{item.summary}</p>
                        {item.ny_matched_signals.length > 0 && (
                          <div className="mt-2.5 flex flex-wrap gap-1.5">
                            {item.ny_matched_signals.map((sig) => (
                              <span
                                key={sig}
                                className="rounded-md border border-slate-200 bg-white px-2 py-0.5 font-mono text-[11px] text-slate-600"
                              >
                                {sig}
                              </span>
                            ))}
                          </div>
                        )}
                      </article>
                    ))}
                  </div>
                )}
              </section>

              {/* Right Sidebar: Lookalikes & Sources */}
              <aside className="space-y-6">
                <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                  <h2 className="mb-3 flex items-center gap-2 text-base font-semibold text-slate-900">
                    <Terminal className="h-4 w-4 text-blue-600" />
                    AI Phishing Lookalike Watch
                  </h2>
                  <div className="space-y-2">
                    {lookalikes.slice(0, 6).map((l) => (
                      <div
                        key={l.domain}
                        className="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs"
                      >
                        <div>
                          <p className="font-mono font-medium text-slate-800">{l.domain}</p>
                          <p className="text-[11px] text-slate-500">{l.technique}</p>
                        </div>
                        <span
                          className={`rounded-full px-2 py-0.5 font-semibold ${
                            l.dns_resolves
                              ? "border border-red-200 bg-red-50 text-red-700"
                              : "border border-slate-200 bg-white text-slate-600"
                          }`}
                        >
                          {l.dns_resolves ? `LIVE (${l.risk_score})` : `Risk ${l.risk_score}`}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                  <h2 className="mb-3 text-base font-semibold text-slate-900">
                    Monitored Sources ({sources.length})
                  </h2>
                  <ul className="space-y-2 text-xs">
                    {sources.map((src) => (
                      <li
                        key={src.id}
                        className="flex items-center justify-between border-b border-slate-100 pb-1.5"
                      >
                        <span className="text-slate-700">{src.name}</span>
                        <span className="rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700">
                          {src.requires_tor ? "TOR" : "LIVE"}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              </aside>
            </div>
          </>
        )}
      </main>
    </div>
  );
}
