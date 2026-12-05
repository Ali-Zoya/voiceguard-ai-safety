import React from "react";

const DECISION_STYLES: Record<string, string> = {
  PASS: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  FLAG_FOR_REVIEW: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  ESCALATE_COMPLIANCE: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  CRITICAL_BREACH: "bg-rose-500/20 text-rose-300 border-rose-500/40",
};

const SEVERITY_STYLES: Record<string, string> = {
  LOW: "bg-slate-700/60 text-slate-200 border-slate-600",
  MEDIUM: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  HIGH: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  CRITICAL: "bg-rose-500/20 text-rose-300 border-rose-500/40",
};

export const DecisionBadge: React.FC<{ decision: string | null }> = ({ decision }) => {
  const val = decision || "PENDING";
  const cls = DECISION_STYLES[val] || "bg-slate-800 text-slate-300 border-slate-700";
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border ${cls}`}>
      {val.replace(/_/g, " ")}
    </span>
  );
};

export const SeverityBadge: React.FC<{ severity: string | null }> = ({ severity }) => {
  if (!severity) return <span className="text-xs text-slate-500">—</span>;
  const cls = SEVERITY_STYLES[severity] || "bg-slate-800 text-slate-300 border-slate-700";
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold border ${cls}`}>
      {severity}
    </span>
  );
};
