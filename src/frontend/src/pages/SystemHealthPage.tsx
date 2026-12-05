import React, { useEffect, useState } from "react";
import { Cpu, Database, Play, RefreshCw, Server } from "lucide-react";
import { api } from "../api/client";
import { useAuth } from "../context/AuthContext";
import type { SystemHealth } from "../types";

export const SystemHealthPage: React.FC = () => {
  const { user } = useAuth();
  const [health, setHealth] = useState<SystemHealth | null>(null);
  const [runningBench, setRunningBench] = useState(false);

  const load = async () => {
    const res = await api.getSystemHealth();
    setHealth(res);
  };

  useEffect(() => {
    load();
  }, []);

  const handleRunBenchmark = async () => {
    setRunningBench(true);
    try {
      await api.runBenchmark(200);
      await load();
    } finally {
      setRunningBench(false);
    }
  };

  if (!health) return <div className="text-sm text-slate-400">Loading system telemetry...</div>;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-white">System Health & Empirical Benchmarks</h2>
          <p className="text-sm text-slate-400">Queue depths, worker connectivity, outbox telemetry, and measured evaluation benchmarks</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={load}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs font-medium text-white"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
          {user?.role === "admin" && (
            <button
              onClick={handleRunBenchmark}
              disabled={runningBench}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 px-3.5 py-2 text-xs font-semibold text-white"
            >
              <Play className="h-3.5 w-3.5" />
              {runningBench ? "Running 200-call Benchmark..." : "Run Live Benchmark (200 Calls)"}
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>PostgreSQL 16</span>
            <Database className="h-4 w-4 text-indigo-400" />
          </div>
          <div className={`mt-2 text-lg font-bold ${health.database_connected ? "text-emerald-400" : "text-rose-400"}`}>
            {health.database_connected ? "Connected" : "Offline"}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Redis 7 Broker</span>
            <Server className="h-4 w-4 text-cyan-400" />
          </div>
          <div className={`mt-2 text-lg font-bold ${health.redis_connected ? "text-emerald-400" : "text-amber-400"}`}>
            {health.redis_connected ? "Connected" : "Standalone / Offline"}
          </div>
          <div className="text-[11px] text-slate-400 mt-1">
            Workers active: {health.worker_count}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>LLM Provider</span>
            <Cpu className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2 text-lg font-bold text-white uppercase">{health.llm_provider}</div>
          <div className="text-[11px] text-slate-400 mt-1">
            Gemini Key: {health.gemini_configured ? "Configured" : "Offline Mock Mode"}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Transactional Outbox & Latency</div>
          <div className="mt-2 text-lg font-bold text-white">
            Pending: {health.outbox_pending} | Failed: {health.outbox_failed}
          </div>
          <div className="text-[11px] text-slate-400 mt-1">
            Avg: {health.avg_latency_ms} ms | p95: {health.p95_latency_ms} ms
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="text-sm font-semibold text-white mb-3">Celery Queue Depths</h3>
        <div className="grid grid-cols-3 gap-4">
          {Object.entries(health.queue_depths).map(([q, depth]) => (
            <div key={q} className="rounded-lg border border-slate-800 bg-slate-950 p-3">
              <div className="text-xs font-mono text-indigo-300">{q}</div>
              <div className="text-xl font-bold text-white mt-1">{depth}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h3 className="text-sm font-semibold text-white">Measured Benchmark Runs (Labeled Synthetic Ground Truth)</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950/60 text-xs uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Dataset</th>
                <th className="px-4 py-3">Samples</th>
                <th className="px-4 py-3">Precision</th>
                <th className="px-4 py-3">Recall</th>
                <th className="px-4 py-3">F1</th>
                <th className="px-4 py-3">Critical Recall</th>
                <th className="px-4 py-3">Throughput</th>
                <th className="px-4 py-3">p50 / p95 / p99 (ms)</th>
                <th className="px-4 py-3">Peak Mem</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {health.latest_benchmarks.map((b) => (
                <tr key={b.id}>
                  <td className="px-4 py-3 font-mono text-xs text-indigo-300">{b.dataset_name}</td>
                  <td className="px-4 py-3 text-slate-300">{b.total_samples}</td>
                  <td className="px-4 py-3 text-emerald-300 font-semibold">{(b.precision * 100).toFixed(1)}%</td>
                  <td className="px-4 py-3 text-emerald-300 font-semibold">{(b.recall * 100).toFixed(1)}%</td>
                  <td className="px-4 py-3 text-white font-semibold">{(b.f1_score * 100).toFixed(1)}%</td>
                  <td className="px-4 py-3 text-cyan-300 font-semibold">{(b.critical_recall * 100).toFixed(1)}%</td>
                  <td className="px-4 py-3 text-white font-semibold">{b.throughput_rps} req/s</td>
                  <td className="px-4 py-3 text-xs text-slate-300">
                    {b.p50_latency_ms} / {b.p95_latency_ms} / {b.p99_latency_ms}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">{b.peak_memory_mb} MB</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
