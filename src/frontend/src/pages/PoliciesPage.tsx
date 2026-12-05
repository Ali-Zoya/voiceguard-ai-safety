import React, { useEffect, useState } from "react";
import { CheckCircle2, History, Save, ShieldAlert } from "lucide-react";
import { api } from "../api/client";
import { SeverityBadge } from "../components/Badges";
import { useAuth } from "../context/AuthContext";
import type { Policy, RuleDefinition } from "../types";

export const PoliciesPage: React.FC = () => {
  const { user } = useAuth();
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [rulesDraft, setRulesDraft] = useState<RuleDefinition[]>([]);
  const [execMode, setExecMode] = useState("HYBRID_FULL");
  const [startHour, setStartHour] = useState(8);
  const [endHour, setEndHour] = useState(19);
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const load = async () => {
    const list = await api.listPolicies();
    setPolicies(list);
    if (list[0]?.active_version) {
      setRulesDraft(list[0].active_version.rules_spec.rules);
      setExecMode(list[0].active_version.risk_config.execution_mode);
      setStartHour(list[0].active_version.rules_spec.allowed_call_start_hour);
      setEndHour(list[0].active_version.rules_spec.allowed_call_end_hour);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const primary = policies[0];
  const isAdmin = user?.role === "admin";

  const toggleRule = (ruleId: string) => {
    setRulesDraft((prev) =>
      prev.map((r) => (r.rule_id === ruleId ? { ...r, enabled: !r.enabled } : r))
    );
  };

  const changeSeverity = (ruleId: string, severity: RuleDefinition["severity"]) => {
    setRulesDraft((prev) =>
      prev.map((r) => (r.rule_id === ruleId ? { ...r, severity } : r))
    );
  };

  const handlePublish = async () => {
    if (!primary) return;
    setSaving(true);
    setMsg(null);
    try {
      const ver = await api.quickUpdatePolicy(primary.id, {
        rule_updates: rulesDraft.map((r) => ({
          rule_id: r.rule_id,
          enabled: r.enabled,
          severity: r.severity,
        })),
        execution_mode: execMode,
        allowed_call_start_hour: startHour,
        allowed_call_end_hour: endHour,
      });
      setMsg(`Published and activated Policy v${ver.version_number} (checksum: ${ver.spec_checksum.slice(0, 12)}).`);
      await load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Failed to publish policy");
    } finally {
      setSaving(false);
    }
  };

  const handleActivate = async (versionId: string) => {
    if (!primary) return;
    const ver = await api.activatePolicyVersion(primary.id, versionId);
    setMsg(`Rolled back / activated Policy v${ver.version_number}.`);
    await load();
  };

  if (!primary || !primary.active_version) {
    return <div className="text-sm text-slate-400">Loading policies...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-white">Policy Management</h2>
          <p className="text-sm text-slate-400">
            {primary.name} — Active Version <span className="text-indigo-300 font-semibold">v{primary.active_version.version_number}</span>
          </p>
        </div>
        {isAdmin && (
          <button
            onClick={handlePublish}
            disabled={saving}
            className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 px-4 py-2 text-sm font-semibold text-white"
          >
            <Save className="h-4 w-4" />
            {saving ? "Publishing..." : "Publish New Policy Version"}
          </button>
        )}
      </div>

      {!isAdmin && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
          Read-only view: Auditor role cannot modify policies. Sign in as Admin to publish rule updates.
        </div>
      )}

      {msg && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4" /> {msg}
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div>
          <label className="block text-xs text-slate-400 mb-1">Evaluation Execution Mode</label>
          <select
            disabled={!isAdmin}
            value={execMode}
            onChange={(e) => setExecMode(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white disabled:opacity-60"
          >
            <option value="HYBRID_FULL">HYBRID_FULL (100% Rules + 100% LLM)</option>
            <option value="RISK_TIERED">RISK_TIERED (100% Rules + Tiered/Sampled LLM)</option>
            <option value="RULE_ONLY">RULE_ONLY (Deterministic Only)</option>
          </select>
        </div>
        <div>
          <label className="block text-xs text-slate-400 mb-1">Allowed Calling Start Hour (Local)</label>
          <input
            type="number"
            min={0}
            max={23}
            disabled={!isAdmin}
            value={startHour}
            onChange={(e) => setStartHour(Number(e.target.value))}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white disabled:opacity-60"
          />
        </div>
        <div>
          <label className="block text-xs text-slate-400 mb-1">Allowed Calling End Hour (Local)</label>
          <input
            type="number"
            min={0}
            max={23}
            disabled={!isAdmin}
            value={endHour}
            onChange={(e) => setEndHour(Number(e.target.value))}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white disabled:opacity-60"
          />
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-indigo-400" />
          <h3 className="text-sm font-semibold text-white">Deterministic Safety Rules & Invariants</h3>
        </div>
        <div className="divide-y divide-slate-800">
          {rulesDraft.map((rule) => (
            <div key={rule.rule_id} className="p-4 flex flex-wrap items-center justify-between gap-4">
              <div className="max-w-2xl">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-semibold text-indigo-300">{rule.rule_id}</span>
                  <span className="text-sm font-semibold text-white">{rule.name}</span>
                  <span className="px-2 py-0.5 rounded bg-slate-800 text-[10px] text-slate-300">{rule.category}</span>
                </div>
                <p className="mt-1 text-xs text-slate-400">{rule.description}</p>
              </div>
              <div className="flex items-center gap-3">
                {isAdmin ? (
                  <select
                    value={rule.severity}
                    onChange={(e) => changeSeverity(rule.rule_id, e.target.value as RuleDefinition["severity"])}
                    className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-white"
                  >
                    <option value="LOW">LOW</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="HIGH">HIGH</option>
                    <option value="CRITICAL">CRITICAL</option>
                  </select>
                ) : (
                  <SeverityBadge severity={rule.severity} />
                )}

                <button
                  type="button"
                  disabled={!isAdmin}
                  onClick={() => toggleRule(rule.rule_id)}
                  className={`px-3 py-1 rounded-full text-xs font-semibold border transition-colors ${
                    rule.enabled
                      ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                      : "bg-slate-800 text-slate-400 border-slate-700"
                  }`}
                >
                  {rule.enabled ? "Enabled" : "Disabled"}
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center gap-2">
          <History className="h-4 w-4 text-slate-400" />
          <h3 className="text-sm font-semibold text-white">Immutable Policy Version History</h3>
        </div>
        <div className="divide-y divide-slate-800">
          {primary.versions.map((v) => (
            <div key={v.id} className="px-5 py-3 flex items-center justify-between text-xs">
              <div>
                <span className="font-semibold text-white">Version v{v.version_number}</span>
                <span className="ml-2 font-mono text-slate-500">sha256:{v.spec_checksum.slice(0, 14)}</span>
                <span className="ml-2 text-slate-400">by {v.created_by}</span>
              </div>
              <div className="flex items-center gap-2">
                {v.is_active ? (
                  <span className="px-2.5 py-0.5 rounded-full bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 font-semibold">
                    ACTIVE
                  </span>
                ) : (
                  isAdmin && (
                    <button
                      onClick={() => handleActivate(v.id)}
                      className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
                    >
                      Activate
                    </button>
                  )
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
