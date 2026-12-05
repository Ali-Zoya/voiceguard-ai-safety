import React, { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api/client";
import type { AnalyticsResponse } from "../types";

const PIE_COLORS = ["#6366f1", "#f59e0b"];

export const AnalyticsPage: React.FC = () => {
  const [data, setData] = useState<AnalyticsResponse | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .getAnalyticsOverview()
      .then(setData)
      .finally(() => setLoading(false));
  }, []);

  if (loading || !data) return <div className="text-sm text-slate-400">Loading analytics...</div>;

  const sourceData = [
    { name: "Deterministic Rules", value: data.source_split.DETERMINISTIC || 0 },
    { name: "LLM Contextual", value: data.source_split.LLM || 0 },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Compliance & Risk Analytics</h2>
        <p className="text-sm text-slate-400">Violation distributions, agent-version risk profiles, and Rule vs. LLM telemetry</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Average Risk Score Trend</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data.risk_trends}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="bucket" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} domain={[0, 100]} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", color: "#f8fafc" }} />
                <Line type="monotone" dataKey="avg_risk_score" name="Avg Risk Score" stroke="#f59e0b" strokeWidth={2.5} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Deterministic vs. LLM Findings Split</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={sourceData} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={85} label>
                  {sourceData.map((_, idx) => (
                    <Cell key={idx} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", color: "#f8fafc" }} />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="text-sm font-semibold text-white mb-4">Severity Breakdown by Violation Category</h3>
        <div className="h-72">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data.category_distribution}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="category" stroke="#94a3b8" fontSize={11} />
              <YAxis stroke="#94a3b8" fontSize={12} />
              <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", color: "#f8fafc" }} />
              <Legend />
              <Bar dataKey="critical" stackId="s" fill="#f43f5e" name="Critical" />
              <Bar dataKey="high" stackId="s" fill="#f97316" name="High" />
              <Bar dataKey="medium" stackId="s" fill="#eab308" name="Medium" />
              <Bar dataKey="low" stackId="s" fill="#64748b" name="Low" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h3 className="text-sm font-semibold text-white">Agent-Wise Violation Statistics</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950/60 text-xs uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Agent ID</th>
                <th className="px-4 py-3">Version</th>
                <th className="px-4 py-3">Total Calls</th>
                <th className="px-4 py-3">Calls w/ Violations</th>
                <th className="px-4 py-3">Critical Breaches</th>
                <th className="px-4 py-3">Avg Risk Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {data.agent_stats.map((ag) => (
                <tr key={`${ag.agent_id}-${ag.agent_version}`}>
                  <td className="px-4 py-3 font-medium text-white">{ag.agent_id}</td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-300">{ag.agent_version}</td>
                  <td className="px-4 py-3 text-slate-300">{ag.total_calls}</td>
                  <td className="px-4 py-3 text-amber-300 font-semibold">{ag.violation_calls}</td>
                  <td className="px-4 py-3 text-rose-400 font-semibold">{ag.critical_calls}</td>
                  <td className="px-4 py-3 text-white font-semibold">{ag.avg_risk_score}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
