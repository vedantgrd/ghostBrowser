import { useEffect, useState } from 'react';
import { api } from '../api';
import type { Finding } from '../types';
import { StatusBadge } from '../components/StatusBadge';
import { EmptyState } from '../components/EmptyState';

export function SuspiciousActivity({ investigationId }: { investigationId: string | null }) {
  const [findings, setFindings] = useState<Finding[]>([]);
  useEffect(() => {
    if (!investigationId) return;
    api.getFindings(investigationId).then(setFindings).catch(() => {});
  }, [investigationId]);

  if (!investigationId) return <EmptyState title="No active investigation" description="Select an investigation to review rule-based suspicious activity findings." />;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-semibold text-slate-100">Suspicious Activity Findings</h1>
        <p className="text-sm text-slate-400">Transparent rule-based detections. Flagged events require investigator review and do not automatically imply malicious intent.</p>
      </div>
      {findings.length === 0 ? (
        <EmptyState title="No findings triggered" description="No rule-based indicators matched the current investigation artifacts." />
      ) : (
        <div className="space-y-3">
          {findings.map((f) => (
            <div key={f.id} className="rounded-lg border border-[#1f293b] bg-[#101624] p-4 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <StatusBadge status={f.severity} />
                  <h3 className="text-sm font-semibold text-slate-100">{f.title}</h3>
                </div>
                <span className="font-mono text-[11px] text-sky-300">{f.detection_rule} · {Math.round(f.confidence * 100)}% conf</span>
              </div>
              <p className="text-xs leading-relaxed text-slate-300">{f.description}</p>
              <div className="text-[11px] text-slate-500">
                Supporting artifact IDs: {f.related_artifact_ids.slice(0, 6).map((id) => id.slice(0, 8)).join(', ') || 'none'}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
