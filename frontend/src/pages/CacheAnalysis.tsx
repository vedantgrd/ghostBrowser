import { useEffect, useState } from 'react';
import { api } from '../api';
import type { Artifact } from '../types';
import { StatusBadge, fmtBytes, fmtTime } from '../components/StatusBadge';
import { EmptyState } from '../components/EmptyState';

export function CacheAnalysis({ investigationId }: { investigationId: string | null }) {
  const [items, setItems] = useState<Artifact[]>([]);
  useEffect(() => {
    if (!investigationId) return;
    api.getCache(investigationId).then(setItems).catch(() => {});
  }, [investigationId]);

  if (!investigationId) return <EmptyState title="No active investigation" description="Select an investigation to inspect cached browser resources." />;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-semibold text-slate-100">Cache Analysis</h1>
        <p className="text-sm text-slate-400">Cached resources corroborate domains even after history deletion. A cache entry alone does not prove a top-level visit.</p>
      </div>
      {items.length === 0 ? (
        <EmptyState title="No cache artifacts" description="Import cache_index.json or supported raw cache index artifacts." />
      ) : (
        <div className="rounded-lg border border-[#1f293b] bg-[#101624] overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1f293b] bg-[#0c111d] text-slate-400">
              <tr>
                <th className="p-3">Domain</th>
                <th className="p-3">Cached URL</th>
                <th className="p-3">MIME Type</th>
                <th className="p-3">Size</th>
                <th className="p-3">Timestamp</th>
                <th className="p-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1a2334]">
              {items.map((a) => (
                <tr key={a.id} className="hover:bg-[#141c2e]">
                  <td className="p-3 font-medium text-slate-100">{a.domain}</td>
                  <td className="p-3 max-w-sm truncate text-sky-400">{a.url}</td>
                  <td className="p-3 font-mono text-slate-300">{a.raw_metadata?.mime_type || 'unknown'}</td>
                  <td className="p-3 text-slate-300">{fmtBytes(a.raw_metadata?.size_bytes)}</td>
                  <td className="p-3 text-slate-400 whitespace-nowrap">{fmtTime(a.artifact_timestamp)}</td>
                  <td className="p-3"><StatusBadge status={a.evidence_status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
