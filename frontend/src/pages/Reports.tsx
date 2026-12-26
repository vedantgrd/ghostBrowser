import { useState } from 'react';
import { FileDown, FileJson, FileSpreadsheet } from 'lucide-react';
import { api } from '../api';
import { EmptyState } from '../components/EmptyState';

export function Reports({ investigationId }: { investigationId: string | null }) {
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState('');

  if (!investigationId) return <EmptyState title="No active investigation" description="Select an investigation to generate forensic reports." />;

  async function exp(fmt: 'pdf' | 'json' | 'csv') {
    if (!investigationId) return;
    setBusy(fmt);
    setMsg('');
    try {
      await api.downloadReport(investigationId, fmt);
      setMsg(`${fmt.toUpperCase()} forensic report generated and downloaded.`);
    } catch (e: any) {
      setMsg(`Error: ${e.message}`);
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-slate-100">Forensic Reports</h1>
        <p className="text-sm text-slate-400">
          Export evidence-backed reports containing SHA-256 hashes, recovered records, correlations, findings, timeline, audit logs, and explicit limitations.
        </p>
      </div>
      {msg && <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-2 text-xs text-emerald-300">{msg}</div>}
      <div className="grid gap-4 md:grid-cols-3">
        {[
          { fmt: 'pdf' as const, title: 'PDF Report', desc: 'Formatted forensic summary with integrity table, recovered items & disclaimer.', icon: FileDown },
          { fmt: 'json' as const, title: 'JSON Export', desc: 'Full machine-readable evidence graph, timeline, hashes & audit trail.', icon: FileJson },
          { fmt: 'csv' as const, title: 'CSV Timeline', desc: 'Spreadsheet-ready chronological timeline events with confidence scores.', icon: FileSpreadsheet },
        ].map((card) => (
          <div key={card.fmt} className="rounded-lg border border-[#1f293b] bg-[#101624] p-5 flex flex-col justify-between gap-4">
            <div>
              <card.icon className="h-6 w-6 text-sky-400 mb-2" />
              <h3 className="text-sm font-semibold text-slate-100">{card.title}</h3>
              <p className="mt-1 text-xs text-slate-400">{card.desc}</p>
            </div>
            <button
              disabled={busy !== null}
              onClick={() => exp(card.fmt)}
              className="rounded-md bg-sky-600 px-3 py-2 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
            >
              {busy === card.fmt ? 'Generating...' : `Export ${card.fmt.toUpperCase()}`}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
