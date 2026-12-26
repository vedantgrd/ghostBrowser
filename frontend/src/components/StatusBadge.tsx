export function StatusBadge({ status }: { status: string }) {
  const s = (status || '').toLowerCase();
  const cls =
    s === 'confirmed' || s === 'verified' || s === 'completed'
      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
      : s === 'recovered'
      ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
      : s === 'correlated'
      ? 'bg-violet-500/15 text-violet-300 border-violet-500/30'
      : s === 'uncertain' || s === 'warning' || s === 'completed_with_warnings'
      ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
      : s === 'high' || s === 'critical' || s === 'corrupted' || s === 'failed'
      ? 'bg-red-500/15 text-red-300 border-red-500/30'
      : s === 'medium'
      ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
      : s === 'low' || s === 'info'
      ? 'bg-sky-500/15 text-sky-300 border-sky-500/30'
      : 'bg-slate-500/15 text-slate-300 border-slate-500/30';

  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-[11px] font-medium uppercase tracking-wide rounded border ${cls}`}>
      {status.replace(/_/g, ' ')}
    </span>
  );
}

export function fmtTime(ts: string | null | undefined) {
  if (!ts) return 'Missing timestamp';
  try {
    return new Date(ts).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  } catch {
    return ts;
  }
}

export function fmtBytes(bytes: number | undefined) {
  if (!bytes) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
