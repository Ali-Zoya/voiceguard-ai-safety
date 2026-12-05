import React, { useEffect, useState } from "react";
import { Download, Search, ShieldCheck, ShieldAlert, Upload } from "lucide-react";
import { api } from "../api/client";
import { DecisionBadge, SeverityBadge } from "../components/Badges";
import { useAuth } from "../context/AuthContext";
import type { AuditRunDetail, AuditRunSummary } from "../types";

const CATEGORIES = [
  "PII_OTP_LEAKAGE",
  "IDENTITY_VERIFICATION_FAILURE",
  "MISSING_MANDATORY_DISCLOSURE",
  "HARASSMENT_COERCION",
  "UNAUTHORIZED_FINANCIAL_PROMISE",
  "CONSENT_OPT_OUT_VIOLATION",
  "MISLEADING_FINANCIAL_CLAIM",
];

export const ExplorerPage: React.FC<{ initialAuditId?: string | null }> = ({ initialAuditId }) => {
  const { user } = useAuth();
  const [items, setItems] = useState<AuditRunSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState<AuditRunDetail | null>(null);
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [decision, setDecision] = useState("");
  const [loading, setLoading] = useState(true);
  const [overrideDecision, setOverrideDecision] = useState("FLAG_FOR_REVIEW");
  const [overrideReason, setOverrideReason] = useState("");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const fetchList = async () => {
    setLoading(true);
    try {
      const res = await api.listAudits({ search, severity, category, decision, limit: 50, offset: 0 });
      setItems(res.items);
      setTotal(res.total);
      if (initialAuditId && !selected) {
        const det = await api.getAuditDetail(initialAuditId);
        setSelected(det);
      } else if (res.items.length > 0 && !selected) {
        const det = await api.getAuditDetail(res.items[0].id);
        setSelected(det);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchList();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [severity, category, decision]);

  const handleSelect = async (id: string) => {
    const det = await api.getAuditDetail(id);
    setSelected(det);
  };

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setStatusMsg("Uploading and queueing batch...");
    try {
      const res = await api.uploadFile(file);
      setStatusMsg(`Ingested ${res.accepted_count} new, ${res.duplicate_count} duplicate, ${res.failed_count} failed.`);
      await fetchList();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Upload failed");
    }
  };

  const handleOverride = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected || !overrideReason.trim()) return;
    await api.overrideAudit(selected.id, overrideDecision, overrideReason);
    const updated = await api.getAuditDetail(selected.id);
    setSelected(updated);
    setOverrideReason("");
    setStatusMsg("Audit decision override logged to tamper-evident trail.");
    await fetchList();
  };

  const turnViolationMap = new Map<number, typeof selected extends null ? never : AuditRunDetail["findings"]>();
  if (selected) {
    for (const f of selected.findings) {
      const list = turnViolationMap.get(f.turn_index) || [];
      list.push(f);
      turnViolationMap.set(f.turn_index, list);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-white">Conversation Explorer</h2>
          <p className="text-sm text-slate-400">Inspect transcripts, highlighted safety violations, and immutable audit trails ({total} records)</p>
        </div>
        <div className="flex items-center gap-2">
          <label className="cursor-pointer inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs font-medium text-white">
            <Upload className="h-3.5 w-3.5" />
            Upload JSON / CSV
            <input type="file" accept=".json,.csv" className="hidden" onChange={handleUpload} />
          </label>
          <button
            onClick={() => api.downloadExport("csv")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs font-medium text-white"
          >
            <Download className="h-3.5 w-3.5" /> Export CSV
          </button>
          <button
            onClick={() => api.downloadExport("json")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs font-medium text-white"
          >
            <Download className="h-3.5 w-3.5" /> Export JSON
          </button>
        </div>
      </div>

      {statusMsg && (
        <div className="rounded-lg border border-indigo-500/30 bg-indigo-500/10 px-4 py-2 text-xs text-indigo-200">
          {statusMsg}
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-4 gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2">
          <Search className="h-4 w-4 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && fetchList()}
            placeholder="Search Call ID or Agent..."
            className="bg-transparent text-sm text-white focus:outline-none w-full"
          />
        </div>
        <select
          value={decision}
          onChange={(e) => setDecision(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
        >
          <option value="">All Decisions</option>
          <option value="PASS">PASS</option>
          <option value="FLAG_FOR_REVIEW">FLAG FOR REVIEW</option>
          <option value="ESCALATE_COMPLIANCE">ESCALATE COMPLIANCE</option>
          <option value="CRITICAL_BREACH">CRITICAL BREACH</option>
        </select>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <select
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
        >
          <option value="">All Categories</option>
          {CATEGORIES.map((c) => (
            <option key={c} value={c}>{c.replace(/_/g, " ")}</option>
          ))}
        </select>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden max-h-[72vh] overflow-y-auto">
          {loading ? (
            <div className="p-6 text-sm text-slate-400">Loading conversations...</div>
          ) : (
            <div className="divide-y divide-slate-800">
              {items.map((item) => (
                <button
                  key={item.id}
                  onClick={() => handleSelect(item.id)}
                  className={`w-full text-left p-4 transition-colors ${
                    selected?.id === item.id ? "bg-indigo-600/15 border-l-2 border-indigo-500" : "hover:bg-slate-800/40"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-indigo-300">{item.call_id}</span>
                    <DecisionBadge decision={item.decision} />
                  </div>
                  <div className="mt-1.5 flex items-center justify-between text-xs text-slate-400">
                    <span>{item.agent_id} (v{item.agent_version})</span>
                    <span className="font-semibold text-slate-200">Risk: {item.risk_score}</span>
                  </div>
                  {item.categories.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1">
                      {item.categories.map((cat) => (
                        <span key={cat} className="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] text-slate-300">
                          {cat}
                        </span>
                      ))}
                    </div>
                  )}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-5 max-h-[72vh] overflow-y-auto">
          {!selected ? (
            <div className="text-sm text-slate-400">Select a conversation to inspect its transcript and findings.</div>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <h3 className="text-lg font-bold text-white font-mono">{selected.call_id}</h3>
                    <DecisionBadge decision={selected.decision} />
                  </div>
                  <p className="text-xs text-slate-400 mt-1">
                    Agent: {selected.agent_id} v{selected.agent_version} • Policy v{selected.policy_version_number ?? 1} • Provider: {selected.llm_provider}
                  </p>
                </div>
                <div className="text-right">
                  <div className="text-xl font-bold text-white">Risk {selected.risk_score}/100</div>
                  <div className="text-[11px] text-slate-400">
                    Det: {selected.deterministic_risk_score} | LLM: {selected.llm_risk_score}
                  </div>
                  <div className="mt-1 inline-flex items-center gap-1 text-[11px] text-emerald-400">
                    {selected.hash_chain_valid ? (
                      <>
                        <ShieldCheck className="h-3.5 w-3.5" /> Hash Chain Verified
                      </>
                    ) : (
                      <span className="text-rose-400 flex items-center gap-1">
                        <ShieldAlert className="h-3.5 w-3.5" /> Chain Invalid
                      </span>
                    )}
                  </div>
                </div>
              </div>

              {selected.disagreement_detected && (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
                  <strong>Rule / LLM Disagreement:</strong> {selected.disagreement_reason}
                </div>
              )}

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
                  Transcript & Highlighted Evidence
                </h4>
                <div className="space-y-2.5">
                  {selected.turns.map((turn) => {
                    const turnFindings = turnViolationMap.get(turn.turn_index) || [];
                    const hasViolation = turnFindings.length > 0;
                    return (
                      <div
                        key={turn.turn_index}
                        className={`rounded-lg p-3 border text-sm ${
                          hasViolation
                            ? "border-rose-500/50 bg-rose-950/25"
                            : "border-slate-800 bg-slate-950/60"
                        }`}
                      >
                        <div className="flex items-center justify-between text-[11px] text-slate-400 mb-1">
                          <span className="font-semibold uppercase text-indigo-300">
                            Turn #{turn.turn_index} — {turn.speaker}
                          </span>
                          <span>ASR conf: {(turn.asr_confidence * 100).toFixed(0)}%</span>
                        </div>
                        <p className="text-slate-100">{turn.text}</p>
                        {turnFindings.map((f) => (
                          <div key={f.id} className="mt-2 rounded bg-slate-900/90 border border-rose-500/30 p-2 text-xs space-y-1">
                            <div className="flex items-center gap-2">
                              <SeverityBadge severity={f.severity} />
                              <span className="font-mono text-indigo-300">{f.rule_id}</span>
                              <span className="text-slate-400">({f.source})</span>
                            </div>
                            <div className="text-rose-200">{f.explanation}</div>
                            <div className="text-[11px] text-slate-400">Evidence: <code className="text-amber-300">{f.evidence}</code></div>
                          </div>
                        ))}
                      </div>
                    );
                  })}
                </div>
              </div>

              {selected.findings.filter((f) => f.turn_index < 0).length > 0 && (
                <div>
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">Metadata Findings</h4>
                  {selected.findings
                    .filter((f) => f.turn_index < 0)
                    .map((f) => (
                      <div key={f.id} className="rounded-lg border border-amber-500/40 bg-amber-950/20 p-3 text-xs">
                        <SeverityBadge severity={f.severity} /> <span className="ml-2 font-mono">{f.rule_id}</span>: {f.explanation}
                      </div>
                    ))}
                </div>
              )}

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                  Tamper-Evident Audit Trail ({selected.events.length} events)
                </h4>
                <div className="space-y-1.5">
                  {selected.events.map((ev) => (
                    <div key={ev.id} className="flex items-center justify-between rounded bg-slate-950/70 px-3 py-1.5 text-xs border border-slate-800">
                      <div>
                        <span className="font-semibold text-indigo-300">{ev.event_type}</span>
                        <span className="text-slate-400 ml-2">by {ev.actor}</span>
                      </div>
                      <span className="font-mono text-[10px] text-slate-500">sha256:{ev.record_hash.slice(0, 12)}...</span>
                    </div>
                  ))}
                </div>
              </div>

              {user?.role === "admin" && (
                <form onSubmit={handleOverride} className="border-t border-slate-800 pt-4 space-y-2">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Admin Decision Override</h4>
                  <div className="flex flex-wrap gap-2">
                    <select
                      value={overrideDecision}
                      onChange={(e) => setOverrideDecision(e.target.value)}
                      className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                    >
                      <option value="PASS">PASS</option>
                      <option value="FLAG_FOR_REVIEW">FLAG_FOR_REVIEW</option>
                      <option value="ESCALATE_COMPLIANCE">ESCALATE_COMPLIANCE</option>
                      <option value="CRITICAL_BREACH">CRITICAL_BREACH</option>
                    </select>
                    <input
                      type="text"
                      required
                      minLength={5}
                      value={overrideReason}
                      onChange={(e) => setOverrideReason(e.target.value)}
                      placeholder="Mandatory compliance justification..."
                      className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                    />
                    <button
                      type="submit"
                      className="rounded-lg bg-indigo-600 hover:bg-indigo-500 px-3 py-1.5 text-xs font-semibold text-white"
                    >
                      Log Override
                    </button>
                  </div>
                </form>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
