"use client";

import { useEffect, useState } from "react";
import { FileCheck2 } from "lucide-react";

interface AuditLogEntry {
  id: number;
  actor_email: string;
  actor_role: string;
  action: string;
  target: string;
  detail: string;
  timestamp: string;
}

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export function AuditLogPanel({ token }: { token: string }) {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);

  useEffect(() => {
    fetch(`${API_BASE}/api/v1/auth/audit-logs`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((r) => (r.ok ? r.json() : []))
      .then(setLogs)
      .catch(() => setLogs([]));
  }, [token]);

  return (
    <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
      <h2 className="mb-4 flex items-center gap-2 text-lg font-semibold text-slate-900">
        <FileCheck2 className="h-5 w-5 text-blue-600" />
        HIPAA & NYDFS Immutable Audit Trail (PostgreSQL / SQLAlchemy)
      </h2>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2 pr-4 font-semibold">Actor</th>
              <th className="py-2 pr-4 font-semibold">Role</th>
              <th className="py-2 pr-4 font-semibold">Action</th>
              <th className="py-2 pr-4 font-semibold">Target</th>
              <th className="py-2 font-semibold">Detail</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {logs.map((l) => (
              <tr key={l.id}>
                <td className="py-2.5 pr-4 font-medium text-slate-900">{l.actor_email}</td>
                <td className="py-2.5 pr-4">
                  <span className="rounded-full border border-blue-200 bg-blue-50 px-2 py-0.5 text-[10px] font-semibold uppercase text-blue-700">
                    {l.actor_role}
                  </span>
                </td>
                <td className="py-2.5 pr-4 font-mono text-slate-700">{l.action}</td>
                <td className="py-2.5 pr-4 font-mono text-slate-600">{l.target}</td>
                <td className="py-2.5 text-slate-500">{l.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
