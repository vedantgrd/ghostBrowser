import { useEffect, useState } from 'react';
import { api } from '../api';
import type { Artifact } from '../types';
import { StatusBadge, fmtTime } from '../components/StatusBadge';
import { EmptyState } from '../components/EmptyState';

export function SessionAnalysis({ investigationId }: { investigationId: string | null }) {
  const [sessions, setSessions] = useState<Artifact[]>([]);
  const [storage, setStorage] = useState<Artifact[]>([]);
  const [downloads, setDownloads] = useState<Artifact[]>([]);

  useEffect(() => {
    if (!investigationId) return;
    api.getSessions(investigationId).then(setSessions).catch(() => {});
    api.getStorage(investigationId).then(setStorage).catch(() => {});
    api.getDownloads(investigationId).then(setDownloads).catch(() => {});
  }, [investigationId]);

  if (!investigationId) return <EmptyState title="No active investigation" description="Select an investigation to examine session tabs, local storage, and downloads." />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-slate-100">Session, Storage & Downloads</h1>
        <p className="text-sm text-slate-400">Previously open tabs, Local Storage origins, and download records (never executed).</p>
      </div>

      <section className="space-y-2">
        <h2 className="text-sm font-semibold text-slate-200">Session Restore Tabs ({sessions.length})</h2>
        <div className="rounded-lg border border-[#1f293b] bg-[#101624] overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1f293b] text-slate-400">
              <tr><th className="p-3">Domain</th><th className="p-3">Title</th><th className="p-3">URL</th><th className="p-3">State</th><th className="p-3">Time</th></tr>
            </thead>
            <tbody className="divide-y divide-[#1a2334]">
              {sessions.map((s) => (
                <tr key={s.id}>
                  <td className="p-3 font-medium text-slate-100">{s.domain}</td>
                  <td className="p-3 text-slate-300">{s.title}</td>
                  <td className="p-3 max-w-xs truncate text-sky-400">{s.url}</td>
                  <td className="p-3"><StatusBadge status={s.raw_metadata?.closed ? 'closed_tab' : 'active_tab'} /></td>
                  <td className="p-3 text-slate-400">{fmtTime(s.artifact_timestamp)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="space-y-2">
        <h2 className="text-sm font-semibold text-slate-200">Local Storage Origins ({storage.length})</h2>
        <div className="rounded-lg border border-[#1f293b] bg-[#101624] overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1f293b] text-slate-400">
              <tr><th className="p-3">Origin</th><th className="p-3">Key</th><th className="p-3">Preview</th><th className="p-3">Time</th></tr>
            </thead>
            <tbody className="divide-y divide-[#1a2334]">
              {storage.map((st) => (
                <tr key={st.id}>
                  <td className="p-3 font-medium text-slate-100">{st.url || st.domain}</td>
                  <td className="p-3 font-mono text-violet-300">{st.title}</td>
                  <td className="p-3 font-mono text-[11px] text-slate-400">{st.raw_metadata?.value_preview || ''}</td>
                  <td className="p-3 text-slate-400">{fmtTime(st.artifact_timestamp)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="space-y-2">
        <h2 className="text-sm font-semibold text-slate-200">Download Records ({downloads.length})</h2>
        <div className="rounded-lg border border-[#1f293b] bg-[#101624] overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1f293b] text-slate-400">
              <tr><th className="p-3">File</th><th className="p-3">Source Domain</th><th className="p-3">MIME</th><th className="p-3">State</th><th className="p-3">Time</th></tr>
            </thead>
            <tbody className="divide-y divide-[#1a2334]">
              {downloads.map((d) => (
                <tr key={d.id}>
                  <td className="p-3 font-mono text-rose-300">{d.title}</td>
                  <td className="p-3 text-slate-200">{d.domain}</td>
                  <td className="p-3 text-slate-400">{d.raw_metadata?.mime_type || '—'}</td>
                  <td className="p-3"><StatusBadge status={d.raw_metadata?.state || 'complete'} /></td>
                  <td className="p-3 text-slate-400">{fmtTime(d.artifact_timestamp)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
