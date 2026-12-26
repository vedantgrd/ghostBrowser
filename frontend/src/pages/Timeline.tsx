import { useEffect, useState } from 'react';
import { BookOpen } from 'lucide-react';
import { api } from '../api';
import type { TimelineEvent, NarrativeChapter } from '../types';
import { StatusBadge, fmtTime } from '../components/StatusBadge';
import { EmptyState } from '../components/EmptyState';

export function Timeline({ investigationId }: { investigationId: string | null }) {
  const [events, setEvents] = useState<TimelineEvent[]>([]);
  const [chapters, setChapters] = useState<NarrativeChapter[]>([]);
  const [statusFilter, setStatusFilter] = useState('all');

  useEffect(() => {
    if (!investigationId) return;
    api.getTimeline(investigationId).then(setEvents).catch(() => {});
    api.getNarrative(investigationId).then((r) => setChapters(r.chapters)).catch(() => {});
  }, [investigationId]);

  if (!investigationId) return <EmptyState title="No active investigation" description="Select an investigation to view the reconstructed timeline." />;

  const shown = events.filter((e) => statusFilter === 'all' || e.evidence_status === statusFilter);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold text-slate-100">Activity Timeline & Story Mode</h1>
          <p className="text-sm text-slate-400">Unified chronological reconstruction with explicit timestamp precision and evidence status.</p>
        </div>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-md border border-[#243044] bg-[#0e1420] px-3 py-1.5 text-xs text-slate-200"
        >
          <option value="all">All statuses</option>
          <option value="confirmed">Confirmed</option>
          <option value="recovered">Recovered</option>
          <option value="correlated">Correlated</option>
          <option value="uncertain">Uncertain</option>
        </select>
      </div>

      {chapters.length > 0 && (
        <div className="rounded-lg border border-sky-500/30 bg-sky-950/15 p-4 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-sky-300">
            <BookOpen className="h-4 w-4" /> Investigation Story Mode
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            {chapters.map((c) => (
              <div key={c.step} className="rounded border border-[#223047] bg-[#0b101b] p-3">
                <div className="text-xs font-semibold text-slate-100">{c.step}. {c.title}</div>
                <p className="mt-1 text-xs text-slate-400">{c.summary}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {shown.length === 0 ? (
        <EmptyState title="No timeline events" description="Run analysis on an investigation with imported browser artifacts." />
      ) : (
        <div className="relative border-l-2 border-[#1f293b] pl-6 space-y-4 ml-2">
          {shown.map((e) => (
            <div key={e.id} className="relative rounded-lg border border-[#1f293b] bg-[#101624] p-3.5">
              <span
                className={`absolute -left-[31px] top-4 h-3 w-3 rounded-full border-2 border-[#080b12] ${
                  e.evidence_status === 'recovered'
                    ? 'bg-rose-400'
                    : e.evidence_status === 'correlated'
                    ? 'bg-violet-400'
                    : e.evidence_status === 'uncertain'
                    ? 'bg-amber-400'
                    : 'bg-emerald-400'
                }`}
              />
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] text-slate-400">{fmtTime(e.timestamp)}</span>
                  <span className="text-[10px] uppercase tracking-wider text-slate-500">({e.timestamp_precision})</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-sky-300">{e.event_type}</span>
                  <StatusBadge status={e.evidence_status} />
                </div>
              </div>
              <p className="mt-1.5 text-sm text-slate-100">{e.description}</p>
              {e.url && <div className="mt-0.5 truncate text-[11px] text-sky-400/90">{e.url}</div>}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
