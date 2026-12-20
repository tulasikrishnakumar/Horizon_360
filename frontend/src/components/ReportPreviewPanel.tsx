"use client";

import { useEffect, useState } from "react";
import { CalendarClock, Mail, Send } from "lucide-react";

type Cadence = "daily" | "weekly" | "15day" | "monthly";

interface ReportPreview {
  cadence: Cadence;
  window_label: string;
  schedule_est: string;
  sender_email: string;
  recipient_email: string;
  subject: string;
  html_body: string;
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
  const [report, setReport] = useState<ReportPreview | null>(null);
  const [dispatchMsg, setDispatchMsg] = useState<string | null>(null);

  useEffect(() => {
    fetch(`${API_BASE}/api/v1/cti/reports/preview?cadence=${cadence}`)
      .then((r) => (r.ok ? r.json() : null))
      .then(setReport)
      .catch(() => setReport(null));
  }, [cadence]);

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
          : `Report compiled (${data.from} → ${data.to}). Configure SMTP in .env for live delivery.`
      );
    } catch {
      setDispatchMsg("Failed to reach backend.");
    }
  }

  return (
    <section className="mt-6 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-900">
            <CalendarClock className="h-5 w-5 text-blue-600" />
            Module 1 Scheduled Threat Reports &amp; Email Format
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            From: <span className="font-mono font-semibold text-slate-700">{report?.sender_email || "tulasikrishna@team.cyberprivilege.com"}</span>{" "}
            → To: <span className="font-mono font-semibold text-slate-700">{report?.recipient_email || "alerts@quantumsol.net"}</span>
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

      <div className="mb-4 flex flex-wrap gap-2">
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

      {report && (
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
          <div className="mb-3 flex items-center gap-2 text-xs text-slate-700">
            <Mail className="h-4 w-4 text-blue-600" />
            <span className="font-semibold">Subject:</span>
            <span className="font-mono">{report.subject}</span>
          </div>
          <iframe
            title="Email Report Preview"
            srcDoc={report.html_body}
            className="h-[520px] w-full rounded-lg border border-slate-200 bg-white"
          />
        </div>
      )}
    </section>
  );
}
