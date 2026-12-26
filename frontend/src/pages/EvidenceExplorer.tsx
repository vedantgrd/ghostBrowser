import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api } from '../api';
import type { EvidenceFile, AuditLog } from '../types';
import { StatusBadge, fmtBytes, fmtTime } from '../components/StatusBadge';
import { EmptyState } from '../components/EmptyState';

export function EvidenceExplorer({ investigationId }: { investigationId: string | null }) {
  const [files, setFiles] = useState<EvidenceFile[]>([]);
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [busy, setBusy] = useState(false);

  const load = () => {
    if (!investigationId) return;
    api.listEvidence(investigationId).then(setFiles).catch(() => {});
    api.getAudit(investigationId).then(setLogs).catch(() => {});
  };

  useEffect(load, [investigationId]);

  if (!investigationId) {
    return <EmptyState title="No active investigation" description="Select or create an investigation to inspect acquired evidence files and SHA-256 hashes." />;
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold text-slate-100">Evidence Explorer</h1>
          <p className="text-sm text-slate-400">Read-only working copies, SHA-256 integrity hashes, and chain-of-custody audit log.</p>
        </div>
        <button
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            try {
              await api.analyze(investigationId);
              load();
            } finally {
              setBusy(false);
            }
          }}
          className="inline-flex items-center gap-2 rounded-md border border-[#2b3a54] bg-[#141c2d] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-[#1b263d]"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} /> Re-run Pipeline
        </button>
      </div>

      <div className="rounded-lg border border-[#1f293b] bg-[#101624] overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-[#1f293b] bg-[#0c111d] text-slate-400">
            <tr>
              <th className="p-3">Filename</th>
              <th className="p-3">Type</th>
              <th className="p-3">Size</th>
              <th className="p-3">Integrity</th>
              <th className="p-3">SHA-256 Hash</th>
              <th className="p-3">Acquired</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1a2334]">
            {files.map((f) => (
              <tr key={f.id} className="hover:bg-[#141c2e]">
                <td className="p-3 font-medium text-slate-100">{f.filename}</td>
                <td className="p-3 font-mono text-sky-300">{f.file_type}</td>
                <td className="p-3 text-slate-300">{fmtBytes(f.file_size)}</td>
                <td className="p-3"><StatusBadge status={f.integrity_status} /></td>
                <td className="p-3 font-mono text-[11px] text-slate-400">{f.sha256}</td>
                <td className="p-3 text-slate-400">{fmtTime(f.acquired_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="rounded-lg border border-[#1f293b] bg-[#101624] p-4">
        <h2 className="mb-3 text-sm font-semibold text-slate-200">Audit Log</h2>
        <div className="space-y-2 max-h-72 overflow-y-auto">
          {logs.map((l) => (
            <div key={l.id} className="flex items-start justify-between gap-4 rounded border border-[#1b2436] bg-[#0a0f1a] px-3 py-2 text-xs">
              <div>
                <span className="font-mono text-sky-400 mr-2">{l.action}</span>
                <span className="text-slate-300">{l.details}</span>
              </div>
              <span className="shrink-0 text-[10px] text-slate-500">{fmtTime(l.timestamp)}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
