"use client";

import { useEffect, useState } from "react";
import { CheckCircle, Code2, Globe, Star } from "lucide-react";

interface SEODefect {
  id: string;
  category: string;
  description: string;
  status: string;
}

interface SEOOverview {
  domain: string;
  current_grade: string;
  target_grade: string;
  hosting_governance: string;
  current_maps_rating: number;
  target_maps_rating: number;
  defects: SEODefect[];
  json_ld_payload: Record<string, unknown>;
  hipaa_review_guidelines: string[];
}

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export function SeoPanel() {
  const [data, setData] = useState<SEOOverview | null>(null);
  const [copied, setCopied] = useState(false);

  async function loadSeo() {
    try {
      const res = await fetch(`${API_BASE}/api/v1/seo/overview`);
      if (res.ok) setData(await res.json());
    } catch {
      // ignore if offline
    }
  }

  useEffect(() => {
    loadSeo();
  }, []);

  async function resolveDefect(id: string) {
    const res = await fetch(`${API_BASE}/api/v1/seo/defects/${id}/resolve`, {
      method: "POST",
    });
    if (res.ok) await loadSeo();
  }

  function copyJsonLd() {
    if (!data) return;
    navigator.clipboard.writeText(JSON.stringify(data.json_ld_payload, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <div className="space-y-6">
      {/* KPI Strip */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">Domain Health</p>
          <p className="mt-1 text-xl font-bold text-slate-900">
            {data?.current_grade} → <span className="text-emerald-600">{data?.target_grade}</span>
          </p>
          <p className="mt-1 text-xs text-slate-500">{data?.domain}</p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">Google Maps Rating</p>
          <p className="mt-1 flex items-center gap-1.5 text-xl font-bold text-amber-600">
            <Star className="h-5 w-5 fill-amber-400 text-amber-500" />
            {data?.current_maps_rating.toFixed(1)} → {data?.target_maps_rating.toFixed(1)}
          </p>
          <p className="mt-1 text-xs text-slate-500">HIPAA-Compliant Review Recovery</p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">Hosting Governance</p>
          <p className="mt-1 text-xs font-semibold text-blue-700">{data?.hosting_governance}</p>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        {/* Structural Defects */}
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h2 className="mb-4 flex items-center gap-2 text-lg font-semibold text-slate-900">
            <Globe className="h-5 w-5 text-blue-600" />
            Structural SEO & Schema Defects
          </h2>
          <div className="space-y-2.5">
            {data?.defects.map((d) => (
              <div
                key={d.id}
                className="flex items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs"
              >
                <div>
                  <span className="font-semibold text-blue-700">{d.category}: </span>
                  <span className="text-slate-800">{d.description}</span>
                </div>
                {d.status === "resolved" ? (
                  <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 font-semibold text-emerald-700">
                    <CheckCircle className="h-3 w-3" /> Resolved
                  </span>
                ) : (
                  <button
                    onClick={() => resolveDefect(d.id)}
                    className="shrink-0 rounded-lg border border-blue-200 bg-blue-50 px-2.5 py-1 font-semibold text-blue-700 hover:bg-blue-100"
                  >
                    Mark Resolved
                  </button>
                )}
              </div>
            ))}
          </div>
        </section>

        {/* JSON-LD Injection Payload for Ross */}
        <section className="space-y-6">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-base font-semibold text-slate-900">
                <Code2 className="h-4 w-4 text-blue-600" />
                JSON-LD Payload (For Ross Screen-Share)
              </h2>
              <button
                onClick={copyJsonLd}
                className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-100"
              >
                {copied ? "Copied!" : "Copy JSON-LD"}
              </button>
            </div>
            <pre className="max-h-72 overflow-auto rounded-lg bg-slate-900 p-3.5 font-mono text-[11px] text-emerald-300">
              {JSON.stringify(data?.json_ld_payload, null, 2)}
            </pre>
          </div>

          <div className="rounded-xl border border-emerald-200 bg-emerald-50/70 p-4 text-xs text-emerald-900">
            <p className="font-semibold text-emerald-800">HIPAA Review Workflow Rules:</p>
            <ul className="mt-1.5 list-disc space-y-1 pl-4">
              {data?.hipaa_review_guidelines.map((rule) => (
                <li key={rule}>{rule}</li>
              ))}
            </ul>
          </div>
        </section>
      </div>
    </div>
  );
}
