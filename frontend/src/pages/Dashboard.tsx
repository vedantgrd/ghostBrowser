import { useEffect, useState } from 'react';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, PieChart, Pie, Cell,
} from 'recharts';
import { ShieldCheck, FileSearch, Database, RotateCcw, AlertTriangle, Plus } from 'lucide-react';
import { api } from '../api';
import type { DashboardData, PageKey } from '../types';
import { StatusBadge, fmtTime } from '../components/StatusBadge';
import { EmptyState } from '../components/EmptyState';

const PIE_COLORS = ['#10b981', '#f43f5e', '#8b5cf6', '#f59e0b', '#38bdf8'];

export function Dashboard({
  onNavigate,
  onSelectInvestigation,
}: {
  onNavigate: (p: PageKey) => void;
  onSelectInvestigation: (id: string) => void;
}) {
  const [data, setData] = useState<DashboardData | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    api.dashboard().then(setData).catch((e) => setError(e.message));
  }, []);

  if (error) {
    return (
      <EmptyState
        title="Backend unavailable"
        description={`Could not reach GhostBrowser API (${error}). Start the FastAPI backend on port 8000.`}
      />
    );
  }
  if (!data) {
    return <div className="p-8 text-sm text-slate-400">Loading forensic workspace metrics...</div>;
  }

  const s = data.stats;
  const kpis = [
    { label: 'Investigations', value: s.total_investigations, icon: FileSearch, accent: 'text-sky-400' },
    { label: 'Evidence Files', value: s.total_evidence, icon: Database, accent: 'text-indigo-400' },
    { label: 'Extracted Artifacts', value: s.total_artifacts, icon: ShieldCheck, accent: 'text-emerald-400' },
    { label: 'Recovered Records', value: s.recovered_records, icon: RotateCcw, accent: 'text-rose-400' },
    { label: 'Suspicious Findings', value: s.suspicious_findings, icon: AlertTriangle, accent: 'text-amber-400' },
    { label: 'Integrity Verified', value: `${s.integrity_verified_pct}%`, icon: ShieldCheck, accent: 'text-emerald-400' },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">Investigation Overview</h1>
          <p className="text-sm text-slate-400">
            A deleted browsing record is only one missing piece. GhostBrowser looks for the pieces that remain.
          </p>
        </div>
        <button
          onClick={() => onNavigate('new-investigation')}
          className="inline-flex items-center gap-2 rounded-md bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 transition"
        >
          <Plus className="h-4 w-4" /> New Investigation
        </button>
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {kpis.map((k) => (
          <div key={k.label} className="rounded-lg border border-[#1f293b] bg-[#101624] p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-400">{k.label}</span>
              <k.icon className={`h-4 w-4 ${k.accent}`} />
            </div>
            <div className="mt-2 text-2xl font-semibold text-slate-100">{k.value}</div>
          </div>
        ))}
      </div>

      {s.total_investigations === 0 ? (
        <EmptyState
          title="No investigations yet"
          description="Create your first investigation and import authorized Chrome, Edge, or Firefox artifacts — or load a labeled synthetic deleted-history dataset."
          action={
            <button
              onClick={() => onNavigate('new-investigation')}
              className="rounded-md bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500"
            >
              Start First Investigation
            </button>
          }
        />
      ) : (
        <>
          <div className="grid gap-4 lg:grid-cols-3">
            <div className="rounded-lg border border-[#1f293b] bg-[#101624] p-4 lg:col-span-2">
              <h2 className="mb-3 text-sm font-semibold text-slate-200">Artifact Category Distribution</h2>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.artifact_distribution}>
                    <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={11} />
                    <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155', color: '#e2e8f0' }} />
                    <Bar dataKey="value" fill="#38bdf8" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-lg border border-[#1f293b] bg-[#101624] p-4">
              <h2 className="mb-3 text-sm font-semibold text-slate-200">Evidence Status Breakdown</h2>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={data.evidence_status_distribution} dataKey="value" nameKey="name" cx="50%" cy="50%" innerRadius={42} outerRadius={72} paddingAngle={3}>
                      {data.evidence_status_distribution.map((_, idx) => (
                        <Cell key={idx} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155', color: '#e2e8f0' }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="flex flex-wrap gap-3 text-xs text-slate-400">
                {data.evidence_status_distribution.map((x, idx) => (
                  <span key={x.name} className="inline-flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-full" style={{ background: PIE_COLORS[idx % PIE_COLORS.length] }} />
                    {x.name}: {x.value}
                  </span>
                ))}
              </div>
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <div className="rounded-lg border border-[#1f293b] bg-[#101624] p-4 lg:col-span-2">
              <h2 className="mb-3 text-sm font-semibold text-slate-200">Recent Investigations</h2>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-[#1f293b] text-slate-400">
                    <tr>
                      <th className="py-2 pr-3">Name</th>
                      <th className="py-2 pr-3">Browser</th>
                      <th className="py-2 pr-3">Evidence</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2">Updated</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1a2334]">
                    {data.recent_investigations.map((inv) => (
                      <tr
                        key={inv.id}
                        onClick={() => {
                          onSelectInvestigation(inv.id);
                          onNavigate('history');
                        }}
                        className="cursor-pointer hover:bg-[#161f33] transition"
                      >
                        <td className="py-2.5 pr-3 font-medium text-sky-300">{inv.name}</td>
                        <td className="py-2.5 pr-3 capitalize text-slate-300">{inv.browser_type}</td>
                        <td className="py-2.5 pr-3 text-slate-300">{inv.evidence_count}</td>
                        <td className="py-2.5 pr-3"><StatusBadge status={inv.status} /></td>
                        <td className="py-2.5 text-slate-400">{fmtTime(inv.updated_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-lg border border-[#1f293b] bg-[#101624] p-4">
              <h2 className="mb-3 text-sm font-semibold text-slate-200">Chain of Custody Log</h2>
              <div className="space-y-2.5 max-h-64 overflow-y-auto pr-1">
                {data.recent_logs.map((l) => (
                  <div key={l.id} className="rounded border border-[#1d2739] bg-[#0b101b] p-2.5 text-xs">
                    <div className="font-mono text-[10px] text-sky-400">{l.action}</div>
                    <div className="mt-0.5 text-slate-300">{l.details}</div>
                    <div className="mt-1 text-[10px] text-slate-500">{fmtTime(l.timestamp)}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
