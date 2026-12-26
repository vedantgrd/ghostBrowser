import { useEffect, useState } from 'react';
import { Lock } from 'lucide-react';
import { api } from '../api';
import type { Artifact } from '../types';
import { StatusBadge, fmtTime } from '../components/StatusBadge';
import { EmptyState } from '../components/EmptyState';

export function CookieAnalysis({ investigationId }: { investigationId: string | null }) {
  const [items, setItems] = useState<Artifact[]>([]);
  useEffect(() => {
    if (!investigationId) return;
    api.getCookies(investigationId).then(setItems).catch(() => {});
  }, [investigationId]);

  if (!investigationId) return <EmptyState title="No active investigation" description="Select an investigation to inspect cookie metadata." />;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold text-slate-100">Cookie Forensics</h1>
          <p className="text-sm text-slate-400">Domain metadata, timestamps, and security flags. Raw auth/session values are redacted by default.</p>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs text-emerald-300">
          <Lock className="h-3.5 w-3.5" /> Secret Redaction Active
        </span>
      </div>

      {items.length === 0 ? (
        <EmptyState title="No cookie artifacts" description="Import a Chromium Cookies or Firefox cookies.sqlite database." />
      ) : (
        <div className="rounded-lg border border-[#1f293b] bg-[#101624] overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1f293b] bg-[#0c111d] text-slate-400">
              <tr>
                <th className="p-3">Domain</th>
                <th className="p-3">Cookie Name</th>
                <th className="p-3">Redacted Preview</th>
                <th className="p-3">Flags</th>
                <th className="p-3">Last Access (UTC)</th>
                <th className="p-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1a2334]">
              {items.map((c) => (
                <tr key={c.id} className="hover:bg-[#141c2e]">
                  <td className="p-3 font-medium text-slate-100">{c.domain}</td>
                  <td className="p-3 font-mono text-sky-300">{c.title}</td>
                  <td className="p-3 font-mono text-[11px] text-amber-300/90">{c.raw_metadata?.value_preview || '[REDACTED]'}</td>
                  <td className="p-3 space-x-1">
                    <span className={`px-1.5 py-0.5 rounded text-[10px] ${c.raw_metadata?.is_secure ? 'bg-emerald-500/20 text-emerald-300' : 'bg-red-500/20 text-red-300'}`}>
                      {c.raw_metadata?.is_secure ? 'Secure' : 'No Secure'}
                    </span>
                    <span className={`px-1.5 py-0.5 rounded text-[10px] ${c.raw_metadata?.is_httponly ? 'bg-emerald-500/20 text-emerald-300' : 'bg-red-500/20 text-red-300'}`}>
                      {c.raw_metadata?.is_httponly ? 'HttpOnly' : 'No HttpOnly'}
                    </span>
                  </td>
                  <td className="p-3 text-slate-300 whitespace-nowrap">{fmtTime(c.artifact_timestamp)}</td>
                  <td className="p-3"><StatusBadge status={c.evidence_status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
