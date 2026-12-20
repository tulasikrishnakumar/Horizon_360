"use client";

import { useEffect, useState } from "react";
import { CalendarClock, FileText, History, Mail, Send } from "lucide-react";

type Cadence = "daily" | "weekly" | "15day" | "monthly";
type ViewMode = "mail" | "report" | "history";

interface ThreatRow {
  id: string;
  source_name: string;
  title: string;
  severity: string;
  is_new_york: boolean;
  horizon_asset_match: boolean;
  ai_triage_note: string;
}

interface LookalikeRow {
  domain: string;
  technique: string;
  risk_score: number;
  dns_resolves: boolean;
}

interface ReportPreview {
  cadence: Cadence;
  window_label: string;
  schedule_est: string;
  sender_email: string;
  recipient_email: string;
  subject: string;
  total_threats: number;
  ny_regional_count: number;
  horizon_direct_hits: number;
  critical_count: number;
  top_threats: ThreatRow[];
  lookalikes_detected: LookalikeRow[];
  text_body: string;
  html_body: string;
}

interface EmailLogEntry {
  id: number;
  cadence: string;
  sender_email: string;
  recipient_email: string;
  subject: string;
  delivery_status: string;
  html_body: string;
  text_body: string;
  sent_at: string;
}

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "";

const CADENCE_TABS: { id: Cadence; label: string }[] = [
  { id: "daily", label: "Daily (08:00 AM EST)" },
  { id: "weekly", label: "Weekly (Mon)" },
  { id: "15day", label: "15-Day (1st & 16th)" },
  { id: "monthly", label: "Monthly (1st)" },
];

export function ReportPreviewPanel() {
  const [cadence, setCadence] = useState<Cadence>("daily");
  const [viewMode, setViewMode] = useState<ViewMode>("mail");
  const [selectedDate, setSelectedDate] = useState<string>("");
  const [report, setReport] = useState<ReportPreview | null>(null);
  const [history, setHistory] = useState<EmailLogEntry[]>([]);
  const [selectedMail, setSelectedMail] = useState<EmailLogEntry | null>(null);
  const [dispatchMsg, setDispatchMsg] = useState<string | null>(null);

  async function loadHistory(activeCadence = cadence, dateFilter = selectedDate) {
    try {
      const params = new URLSearchParams({
        cadence: activeCadence,
        tz_offset_minutes: String(new Date().getTimezoneOffset()),
      });
      if (dateFilter) params.set("date", dateFilter);
      const res = await fetch(`${API_BASE}/api/v1/cti/reports/history?${params.toString()}`);
      if (res.ok) setHistory(await res.json());
    } catch {
      // ignore if offline
    }
  }

  useEffect(() => {
    setSelectedMail(null);
    fetch(`${API_BASE}/api/v1/cti/reports/preview?cadence=${cadence}`)
      .then((r) => (r.ok ? r.json() : null))
      .then(setReport)
      .catch(() => setReport(null));
  }, [cadence]);

  useEffect(() => {
    setSelectedMail(null);
    loadHistory(cadence, selectedDate);
  }, [cadence, selectedDate]);

  async function dispatchTest() {
    setDispatchMsg("Preparing report dispatch...");
    try {
      const res = await fetch(`${API_BASE}/api/v1/cti/reports/dispatch?cadence=${cadence}`, {
        method: "POST",
      });
      const data = await res.json();
      setDispatchMsg(
        data.sent_via_smtp
          ? `Sent ${data.cadence} report from ${data.from} to ${data.to}`
          : `Logged ${data.cadence} dispatch (${data.from} → ${data.to}). Configure SMTP in .env for live email delivery.`
      );
      await loadHistory();
    } catch {
      setDispatchMsg("Failed to reach backend.");
    }
  }

  return (
    <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
      {/* Top Bar */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-900">
            <CalendarClock className="h-5 w-5 text-blue-600" />
            Module 1 Scheduled Threat Reports &amp; Email Designer
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            From:{" "}
            <span className="font-mono font-semibold text-slate-700">
              {report?.sender_email || "tulasikrishna@team.cyberprivilege.com"}
            </span>{" "}
            → To:{" "}
            <span className="font-mono font-semibold text-slate-700">
              {report?.recipient_email || "alerts@quantumsol.net"}
            </span>
          </p>
        </div>

        <button
          onClick={dispatchTest}
          className="inline-flex items-center gap-1.5 rounded-lg border border-blue-200 bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm hover:bg-blue-700"
        >
          <Send className="h-3.5 w-3.5" />
          Test Send {cadence.toUpperCase()} Report
        </button>
      </div>

      {dispatchMsg && (
        <div className="mb-4 rounded-lg border border-blue-200 bg-blue-50 px-3.5 py-2 text-xs font-medium text-blue-800">
          {dispatchMsg}
        </div>
      )}

      {/* Controls: Cadence Selector + View Mode Switcher */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
        <div className="flex flex-wrap gap-2">
          {CADENCE_TABS.map((t) => (
            <button
              key={t.id}
              onClick={() => setCadence(t.id)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                cadence === t.id
                  ? "border border-blue-200 bg-blue-50 text-blue-700"
                  : "border border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => setViewMode("mail")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              viewMode === "mail"
                ? "bg-slate-900 text-white"
                : "border border-slate-200 bg-white text-slate-700 hover:bg-slate-100"
            }`}
          >
            <Mail className="h-3.5 w-3.5" />
            Preview Mail
          </button>
          <button
            onClick={() => setViewMode("report")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              viewMode === "report"
                ? "bg-slate-900 text-white"
                : "border border-slate-200 bg-white text-slate-700 hover:bg-slate-100"
            }`}
          >
            <FileText className="h-3.5 w-3.5" />
            Preview Report
          </button>
          <button
            onClick={() => {
              setViewMode("history");
              loadHistory();
            }}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              viewMode === "history"
                ? "bg-slate-900 text-white"
                : "border border-slate-200 bg-white text-slate-700 hover:bg-slate-100"
            }`}
          >
            <History className="h-3.5 w-3.5" />
            Mail Sent History ({history.length})
          </button>
        </div>
      </div>

      {/* View 1: Preview Mail */}
      {viewMode === "mail" && report && (
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
          <div className="mb-3 grid grid-cols-1 gap-1.5 rounded-lg border border-slate-200 bg-white p-3 text-xs text-slate-700 sm:grid-cols-2">
            <div>
              <span className="font-semibold text-slate-500">From:</span>{" "}
              <span className="font-mono font-semibold">{report.sender_email}</span>
            </div>
            <div>
              <span className="font-semibold text-slate-500">To:</span>{" "}
              <span className="font-mono font-semibold">{report.recipient_email}</span>
            </div>
            <div className="sm:col-span-2">
              <span className="font-semibold text-slate-500">Subject:</span>{" "}
              <span className="font-mono">{report.subject}</span>
            </div>
          </div>
          <iframe
            title="Email Mail Preview"
            srcDoc={report.html_body}
            className="h-[520px] w-full rounded-lg border border-slate-200 bg-white"
          />
        </div>
      )}

      {/* View 2: Preview Report */}
      {viewMode === "report" && report && (
        <div className="space-y-5 rounded-lg border border-slate-200 bg-slate-50 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3">
            <div>
              <p className="text-[11px] font-bold uppercase tracking-wider text-blue-700">
                Executive Threat Intelligence Report • {report.schedule_est}
              </p>
              <h3 className="text-lg font-bold text-slate-900">{report.window_label}</h3>
            </div>
            <span className="rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-700">
              HIPAA &amp; NYDFS 23 NYCRR 500
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-lg border border-slate-200 bg-white p-3">
              <p className="text-xs text-slate-500">Total Signals</p>
              <p className="text-2xl font-bold text-slate-900">{report.total_threats}</p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-3">
              <p className="text-xs text-slate-500">NY Regional Hits</p>
              <p className="text-2xl font-bold text-blue-600">{report.ny_regional_count}</p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-3">
              <p className="text-xs text-slate-500">Horizon Asset Hits</p>
              <p className="text-2xl font-bold text-red-600">{report.horizon_direct_hits}</p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-3">
              <p className="text-xs text-slate-500">Critical Alerts</p>
              <p className="text-2xl font-bold text-red-700">{report.critical_count}</p>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-4">
            <h4 className="mb-3 text-sm font-bold text-slate-900">Prioritized Threat Findings</h4>
            <div className="space-y-2.5">
              {report.top_threats.map((t) => (
                <div key={t.id} className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900">{t.title}</span>
                    <span className="rounded-full border border-slate-300 bg-white px-2 py-0.5 text-[10px] font-bold uppercase text-slate-700">
                      {t.severity}
                    </span>
                  </div>
                  <p className="mt-1 text-slate-600">{t.ai_triage_note}</p>
                  <p className="mt-1 text-[11px] text-slate-400">Source: {t.source_name}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-4">
            <h4 className="mb-2 text-sm font-bold text-slate-900">Lookalike Domain Watch</h4>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {report.lookalikes_detected.map((lk) => (
                <div key={lk.domain} className="flex items-center justify-between rounded border border-slate-200 bg-slate-50 px-3 py-2 text-xs">
                  <span className="font-mono text-slate-800">{lk.domain}</span>
                  <span className="font-semibold text-slate-600">Risk {lk.risk_score}/100</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* View 3: Mail Sent History */}
      {viewMode === "history" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-slate-700">Showing:</span>
              <span className="rounded-full border border-blue-200 bg-blue-50 px-2.5 py-0.5 font-bold uppercase text-blue-700">
                {cadence}
              </span>
              {selectedDate && (
                <span className="rounded-full border border-slate-300 bg-white px-2.5 py-0.5 font-mono text-slate-700">
                  Date: {selectedDate}
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              <label htmlFor="history-date-filter" className="font-semibold text-slate-700">
                Filter by Date:
              </label>
              <input
                id="history-date-filter"
                type="date"
                value={selectedDate}
                onChange={(e) => setSelectedDate(e.target.value)}
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-800 focus:border-blue-500 focus:outline-none"
              />
              {selectedDate && (
                <button
                  onClick={() => setSelectedDate("")}
                  className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-100"
                >
                  Clear
                </button>
              )}
            </div>
          </div>

          <div className="max-h-[480px] overflow-auto rounded-lg border border-slate-200">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 z-10 bg-slate-50 text-slate-500 shadow-2xs">
                <tr className="border-b border-slate-200">
                  <th className="px-4 py-2.5 font-semibold">Timestamp (UTC)</th>
                  <th className="px-4 py-2.5 font-semibold">Cadence</th>
                  <th className="px-4 py-2.5 font-semibold">From → To</th>
                  <th className="px-4 py-2.5 font-semibold">Subject</th>
                  <th className="px-4 py-2.5 font-semibold">Status</th>
                  <th className="px-4 py-2.5 font-semibold">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 bg-white">
                {history.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                      No emails dispatched yet. Click &ldquo;Test Send&rdquo; above to log your first report.
                    </td>
                  </tr>
                ) : (
                  history.map((item) => {
                    const isSelected = selectedMail?.id === item.id;
                    return (
                      <tr
                        key={item.id}
                        onClick={() => setSelectedMail(item)}
                        className={`cursor-pointer transition ${
                          isSelected ? "bg-blue-50/70" : "hover:bg-slate-50"
                        }`}
                      >
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-slate-600">
                          {new Date(item.sent_at).toLocaleString()}
                        </td>
                        <td className="px-4 py-2.5 font-semibold uppercase text-blue-700">
                          {item.cadence}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-700">
                          {item.sender_email} → {item.recipient_email}
                        </td>
                        <td className="px-4 py-2.5 text-slate-800">{item.subject}</td>
                        <td className="px-4 py-2.5">
                          <span
                            className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold uppercase ${
                              item.delivery_status === "sent_smtp"
                                ? "border border-emerald-200 bg-emerald-50 text-emerald-700"
                                : "border border-amber-200 bg-amber-50 text-amber-800"
                            }`}
                          >
                            {item.delivery_status.replace("_", " ")}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 font-semibold text-blue-600">
                          View Mail
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {selectedMail && (
            <div
              className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-[1px]"
              onClick={() => setSelectedMail(null)}
            >
              <div
                className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-xl border border-slate-200 bg-white shadow-2xl"
                onClick={(e) => e.stopPropagation()}
              >
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-5 py-3.5 text-xs">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-blue-100 px-2 py-0.5 text-[10px] font-bold uppercase text-blue-700">
                        {selectedMail.cadence}
                      </span>
                      <span className="font-mono text-slate-500">
                        {new Date(selectedMail.sent_at).toLocaleString()}
                      </span>
                    </div>
                    <div>
                      <span className="font-semibold text-slate-500">From:</span>{" "}
                      <span className="font-mono font-semibold text-slate-800">{selectedMail.sender_email}</span>{" "}
                      <span className="mx-1 text-slate-400">→</span>
                      <span className="font-semibold text-slate-500">To:</span>{" "}
                      <span className="font-mono font-semibold text-slate-800">{selectedMail.recipient_email}</span>
                    </div>
                    <div>
                      <span className="font-semibold text-slate-500">Subject:</span>{" "}
                      <span className="font-mono font-medium text-slate-900">{selectedMail.subject}</span>
                    </div>
                  </div>
                  <button
                    onClick={() => setSelectedMail(null)}
                    className="rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-700 shadow-2xs hover:bg-slate-100"
                  >
                    Close
                  </button>
                </div>
                <div className="flex-1 overflow-auto bg-slate-100 p-4">
                  {selectedMail.html_body ? (
                    <iframe
                      title={`Sent Mail #${selectedMail.id}`}
                      srcDoc={selectedMail.html_body}
                      className="h-[65vh] w-full rounded-lg border border-slate-200 bg-white"
                    />
                  ) : (
                    <p className="rounded-lg border border-slate-200 bg-white p-4 text-xs text-slate-500">
                      No archived HTML body for this legacy entry. New dispatches store the full email snapshot.
                    </p>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
