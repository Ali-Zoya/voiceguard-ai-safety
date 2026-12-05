import React, { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Clock, Flag, PhoneCall, ShieldAlert } from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api/client";
import { DecisionBadge, SeverityBadge } from "../components/Badges";
import type { AnalyticsResponse, AuditRunSummary } from "../types";

export const OverviewPage: React.FC<{ onInspectAudit: (id: string) => void }> = ({ onInspectAudit }) => {
  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(null);
  const [recentBreaches, setRecentBreaches] = useState<AuditRunSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([
      api.getAnalyticsOverview(),
      api.listAudits({ limit: 8, offset: 0 }),
    ])
      .then(([an, audits]) => {
        setAnalytics(an);
        setRecentBreaches(audits.items);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load overview"))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="text-slate-400 text-sm">Loading overview metrics...</div>;
  if (error || !analytics) return <div className="text-rose-400 text-sm">{error || "No data"}</div>;

  const { overview, risk_trends, category_distribution } = analytics;
  const cards = [
    { label: "Total Calls Audited", value: overview.total_calls_audited, icon: PhoneCall, color: "text-indigo-400" },
    { label: "Passed Calls", value: overview.passed_calls, icon: CheckCircle2, color: "text-emerald-400" },
    { label: "Flagged / Escalated", value: overview.flagged_calls + overview.escalated_calls, icon: Flag, color: "text-amber-400" },
    { label: "Critical Breaches", value: overview.critical_violations, icon: ShieldAlert, color: "text-rose-400" },
    { label: "Avg Risk Score", value: `${overview.average_risk_score} / 100`, icon: AlertTriangle, color: "text-orange-400" },
    { label: "Processing Latency", value: `${overview.avg_latency_ms} ms (p95: ${overview.p95_latency_ms} ms)`, icon: Clock, color: "text-cyan-400" },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Safety & Compliance Overview</h2>
        <p className="text-sm text-slate-400">Continuous verification telemetry across autonomous voice agent calls</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <div key={c.label} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-400 uppercase tracking-wider">{c.label}</span>
                <Icon className={`h-5 w-5 ${c.color}`} />
              </div>
              <div className="mt-2 text-2xl font-bold text-white">{c.value}</div>
            </div>
          );
        })}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Daily Audit Volume & Violations</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={risk_trends}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="bucket" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", color: "#f8fafc" }} />
                <Area type="monotone" dataKey="total_calls" name="Total Calls" stroke="#6366f1" fill="#6366f1" fillOpacity={0.2} />
                <Area type="monotone" dataKey="violations" name="Violations" stroke="#f43f5e" fill="#f43f5e" fillOpacity={0.25} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Violations by Safety Category</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={category_distribution} layout="vertical" margin={{ left: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis type="number" stroke="#94a3b8" fontSize={12} />
                <YAxis type="category" dataKey="category" stroke="#94a3b8" fontSize={11} width={160} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", color: "#f8fafc" }} />
                <Bar dataKey="deterministic" stackId="a" name="Deterministic" fill="#6366f1" />
                <Bar dataKey="llm" stackId="a" name="LLM Contextual" fill="#f59e0b" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h3 className="text-sm font-semibold text-white">Recent Audited Conversations</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950/60 text-xs uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Call ID</th>
                <th className="px-4 py-3">Agent</th>
                <th className="px-4 py-3">Decision</th>
                <th className="px-4 py-3">Risk Score</th>
                <th className="px-4 py-3">Max Severity</th>
                <th className="px-4 py-3">Det / LLM</th>
                <th className="px-4 py-3">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {recentBreaches.map((a) => (
                <tr
                  key={a.id}
                  onClick={() => onInspectAudit(a.id)}
                  className="hover:bg-slate-800/50 cursor-pointer transition-colors"
                >
                  <td className="px-4 py-3 font-mono text-xs text-indigo-300">{a.call_id}</td>
                  <td className="px-4 py-3 text-slate-200">{a.agent_id} <span className="text-xs text-slate-500">v{a.agent_version}</span></td>
                  <td className="px-4 py-3"><DecisionBadge decision={a.decision} /></td>
                  <td className="px-4 py-3 font-semibold text-white">{a.risk_score}</td>
                  <td className="px-4 py-3"><SeverityBadge severity={a.max_severity} /></td>
                  <td className="px-4 py-3 text-xs text-slate-300">{a.det_violation_count} / {a.llm_violation_count}</td>
                  <td className="px-4 py-3 text-xs text-slate-400">{a.total_latency_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
