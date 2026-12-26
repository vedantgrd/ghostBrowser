import type {
  Investigation, EvidenceFile, Artifact, TimelineEvent,
  EvidenceRelationship, Finding, AuditLog, DashboardData, NarrativeChapter, AppSettings
} from './types';

const API_BASE = '/api';

async function req<T>(path: string, opts?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, opts);
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      msg = err.detail || msg;
    } catch {
      /* ignore */
    }
    throw new Error(msg);
  }
  return res.json();
}

export const api = {
  health: () => req<{ status: string }>('/health'),
  dashboard: () => req<DashboardData>('/dashboard'),

  listInvestigations: () => req<Investigation[]>('/investigations'),
  createInvestigation: (data: { name: string; description: string; case_reference: string; browser_type: string }) =>
    req<Investigation>('/investigations', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    }),
  deleteInvestigation: (id: string) => req(`/investigations/${id}`, { method: 'DELETE' }),

  uploadEvidence: (invId: string, files: FileList | File[]) => {
    const fd = new FormData();
    Array.from(files).forEach((f) => fd.append('files', f));
    return req<EvidenceFile[]>(`/investigations/${invId}/evidence`, { method: 'POST', body: fd });
  },
  importLocalPath: (invId: string, path: string) =>
    req<EvidenceFile[]>(`/investigations/${invId}/evidence/local`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path }),
    }),
  listEvidence: (invId: string) => req<EvidenceFile[]>(`/investigations/${invId}/evidence`),
  analyze: (invId: string) => req<any>(`/investigations/${invId}/analyze`, { method: 'POST' }),
  loadSynthetic: (invId: string, scenario = 'deleted_history_chrome') =>
    req<any>(`/investigations/${invId}/load-synthetic?scenario=${encodeURIComponent(scenario)}`, { method: 'POST' }),

  getArtifacts: (invId: string, params = '') => req<Artifact[]>(`/investigations/${invId}/artifacts${params ? '?' + params : ''}`),
  getHistory: (invId: string) => req<Artifact[]>(`/investigations/${invId}/history`),
  getRecovered: (invId: string) => req<Artifact[]>(`/investigations/${invId}/recovered-records`),
  getCookies: (invId: string) => req<Artifact[]>(`/investigations/${invId}/cookies`),
  getCache: (invId: string) => req<Artifact[]>(`/investigations/${invId}/cache`),
  getDownloads: (invId: string) => req<Artifact[]>(`/investigations/${invId}/downloads`),
  getSessions: (invId: string) => req<Artifact[]>(`/investigations/${invId}/sessions`),
  getStorage: (invId: string) => req<Artifact[]>(`/investigations/${invId}/storage`),
  getTimeline: (invId: string) => req<TimelineEvent[]>(`/investigations/${invId}/timeline`),
  getNarrative: (invId: string) => req<{ chapters: NarrativeChapter[] }>(`/investigations/${invId}/narrative`),
  getRelationships: (invId: string) => req<EvidenceRelationship[]>(`/investigations/${invId}/relationships`),
  getFindings: (invId: string) => req<Finding[]>(`/investigations/${invId}/findings`),
  getAudit: (invId: string) => req<AuditLog[]>(`/investigations/${invId}/audit`),

  aiQuery: (invId: string, question: string) =>
    req<{ answer: string; evidence_refs: string[]; mode: string; limitations: string[] }>(
      `/investigations/${invId}/ai/query`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question }),
      }
    ),

  downloadReport: async (invId: string, format: 'pdf' | 'json' | 'csv') => {
    const res = await fetch(`${API_BASE}/investigations/${invId}/reports`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ format }),
    });
    if (!res.ok) throw new Error(`Report generation failed (HTTP ${res.status})`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ghostbrowser_report_${invId.slice(0, 8)}.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  },

  getSettings: () => req<AppSettings>('/settings'),
  updateSettings: (data: Partial<AppSettings>) =>
    req<AppSettings>('/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    }),
};
