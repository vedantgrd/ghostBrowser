import { useEffect, useState } from 'react';
import { api } from '../api';
import type { Artifact } from '../types';
import { StatusBadge, fmtTime } from '../components/StatusBadge';
import { EmptyState } from '../components/EmptyState';

export function HistoryReconstruction({ investigationId }: { investigationId: string | null }) {
  const [items, setItems] = useState<Artifact[]>([]);
  const [filter, setFilter] = useState<'all' | 'confirmed' | 'recovered'>('all');
  const [search, setSearch] = useState('');

  useEffect(() => {
    if (!investigationId) return;
    api.getHistory(investigationId).then(setItems).catch(() => {});
  }, [investigationId]);

  if (!investigationId) {
    return <EmptyState title="No active investigation" description="Select or create an investigation to reconstruct deleted browsing history." />;
  }

  const filtered = items.filter((a) => {
    if (filter !== 'all' && a.evidence_status !== filter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (a.url || '').toLowerCase().includes(q) || (a.title || '').toLowerCase().includes(q) || (a.domain || '').toLowerCase().includes(q);
    }
    return true;
  });

  const recCount = items.filter((i) => i.evidence_status === 'recovered').length;
  const confCount = items.filter((i) => i.evidence_status === 'confirmed').length;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-semibold text-slate-100">History Reconstruction</h1>
        <p className="text-sm text-slate-400">
          Distinguishes <span className="text-emerald-300 font-medium">confirmed surviving records ({confCount})</span> from{' '}
          <span className="text-rose-300 font-medium">recovered deleted remnants ({recCount})</span> found in SQLite freelists, unallocated page space, and WAL frames.
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <div className="flex rounded-md border border-[#243044] bg-[#0e1420] p-0.5 text-xs">
          {(['all', 'confirmed', 'recovered'] as const).map((tab) => (
            <button
              key={tab}
              onClick={() => setFilter(tab)}
              className={`rounded px-3 py-1.5 capitalize transition ${filter === tab ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-slate-200'}`}
            >
              {tab}
            </button>
          ))}
        </div>
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter URL, domain, or title..."
          className="flex-1 min-w-[220px] rounded-md border border-[#243044] bg-[#0a0f1a] px-3 py-1.5 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
        />
      </div>

      {filtered.length === 0 ? (
        <EmptyState title="No matching history records" description="Records overwritten, securely erased, or absent from supplied artifacts cannot be recovered." />
      ) : (
        <div className="rounded-lg border border-[#1f293b] bg-[#101624] overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1f293b] bg-[#0c111d] text-slate-400">
              <tr>
                <th className="p-3">Timestamp (UTC)</th>
                <th className="p-3">Status</th>
                <th className="p-3">Domain & URL</th>
                <th className="p-3">Recovery Method</th>
                <th className="p-3">Source Offset / ID</th>
                <th className="p-3">Conf.</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1a2334]">
              {filtered.map((a) => (
                <tr key={a.id} className={`hover:bg-[#141c2e] ${a.evidence_status === 'recovered' ? 'bg-rose-950/10' : ''}`}>
                  <td className="p-3 whitespace-nowrap text-slate-300">{fmtTime(a.artifact_timestamp)}</td>
                  <td className="p-3"><StatusBadge status={a.evidence_status} /></td>
                  <td className="p-3 max-w-md">
                    <div className="font-medium text-slate-100">{a.domain || '—'}</div>
                    <div className="truncate text-[11px] text-sky-400">{a.url}</div>
                    <div className="truncate text-[11px] text-slate-400">{a.title}</div>
                  </td>
                  <td className="p-3 font-mono text-[11px] text-slate-300">{a.recovery_method}</td>
                  <td className="p-3 font-mono text-[11px] text-slate-400">{a.source_identifier}</td>
                  <td className="p-3 text-slate-200">{Math.round(a.confidence * 100)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
