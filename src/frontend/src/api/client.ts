import type {
  AnalyticsResponse,
  AuditRunDetail,
  AuditRunSummary,
  BenchmarkRun,
  Policy,
  PolicyVersion,
  SystemHealth,
} from "../types";

const API_BASE = "/api/v1";

function getToken(): string | null {
  return localStorage.getItem("voiceguard_token");
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers = new Headers(init.headers);
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (!(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (res.status === 401) {
    localStorage.removeItem("voiceguard_token");
    localStorage.removeItem("voiceguard_user");
    window.dispatchEvent(new Event("voiceguard:unauthorized"));
  }
  if (!res.ok) {
    const errBody = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(errBody.detail || `Request failed (${res.status})`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  login: (email: string, password: string) =>
    request<{ access_token: string; role: "admin" | "auditor"; email: string; full_name: string }>(
      "/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ email, password }),
      }
    ),

  getAnalyticsOverview: () => request<AnalyticsResponse>("/analytics/overview"),

  listAudits: (params: Record<string, string | number | undefined>) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    return request<{ total: number; items: AuditRunSummary[] }>(`/audits?${qs.toString()}`);
  },

  getAuditDetail: (auditId: string) => request<AuditRunDetail>(`/audits/${auditId}`),

  overrideAudit: (auditId: string, decision: string, reason: string) =>
    request<AuditRunSummary>(`/audits/${auditId}/override`, {
      method: "POST",
      body: JSON.stringify({ decision, reason }),
    }),

  ingestCall: (payload: unknown) =>
    request<{ status: string; audit_run_id: string; call_id: string }>("/ingest/call", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  uploadFile: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<{ batch_id: string; accepted_count: number; duplicate_count: number; failed_count: number }>(
      "/ingest/upload",
      { method: "POST", body: form }
    );
  },

  exportAuditsUrl: (format: "csv" | "json") => `${API_BASE}/audits/export?format=${format}`,

  downloadExport: async (format: "csv" | "json") => {
    const token = getToken();
    const res = await fetch(`${API_BASE}/audits/export?format=${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) throw new Error("Export failed");
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `voiceguard_audits.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  },

  listPolicies: () => request<Policy[]>("/policies"),

  quickUpdatePolicy: (
    policyId: string,
    payload: {
      rule_updates?: { rule_id: string; enabled?: boolean; severity?: string }[];
      execution_mode?: string;
      allowed_call_start_hour?: number;
      allowed_call_end_hour?: number;
    }
  ) =>
    request<PolicyVersion>(`/policies/${policyId}/quick-update`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  activatePolicyVersion: (policyId: string, versionId: string) =>
    request<PolicyVersion>(`/policies/${policyId}/versions/${versionId}/activate`, {
      method: "POST",
    }),

  getSystemHealth: () => request<SystemHealth>("/system/health"),

  runBenchmark: (sampleCount: number) =>
    request<BenchmarkRun>(`/system/benchmarks/run?sample_count=${sampleCount}`, {
      method: "POST",
    }),
};
