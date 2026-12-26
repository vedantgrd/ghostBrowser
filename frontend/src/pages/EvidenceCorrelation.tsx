import { useEffect, useMemo, useState } from 'react';
import { ReactFlow, Background, Controls, Node, Edge } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { api } from '../api';
import type { Artifact, EvidenceRelationship } from '../types';
import { StatusBadge } from '../components/StatusBadge';
import { EmptyState } from '../components/EmptyState';

const STATUS_BORDER: Record<string, string> = {
  confirmed: '#10b981',
  recovered: '#f43f5e',
  correlated: '#8b5cf6',
  uncertain: '#f59e0b',
};

export function EvidenceCorrelation({ investigationId }: { investigationId: string | null }) {
  const [artifacts, setArtifacts] = useState<Artifact[]>([]);
  const [rels, setRels] = useState<EvidenceRelationship[]>([]);
  const [selected, setSelected] = useState<Artifact | null>(null);

  useEffect(() => {
    if (!investigationId) return;
    api.getArtifacts(investigationId).then(setArtifacts).catch(() => {});
    api.getRelationships(investigationId).then(setRels).catch(() => {});
  }, [investigationId]);

  const { nodes, edges } = useMemo(() => {
    const connectedIds = new Set<string>();
    rels.slice(0, 60).forEach((r) => {
      connectedIds.add(r.source_artifact_id);
      connectedIds.add(r.target_artifact_id);
    });
    const active = artifacts.filter((a) => connectedIds.has(a.id)).slice(0, 40);
    const cols = Math.max(3, Math.ceil(Math.sqrt(active.length)));

    const n: Node[] = active.map((a, idx) => ({
      id: a.id,
      position: { x: (idx % cols) * 260, y: Math.floor(idx / cols) * 125 },
      data: {
        label: (
          <div className="text-left">
            <div className="text-[10px] font-mono uppercase text-sky-300">{a.artifact_type} · {a.evidence_status}</div>
            <div className="truncate text-xs font-semibold text-slate-100">{a.domain || a.title || a.artifact_type}</div>
            <div className="truncate text-[10px] text-slate-400">{a.title}</div>
          </div>
        ),
      },
      style: {
        background: '#111827',
        border: `2px solid ${STATUS_BORDER[a.evidence_status] || '#475569'}`,
        borderRadius: 8,
        padding: 10,
        width: 220,
        color: '#e2e8f0',
      },
    }));

    const activeIds = new Set(active.map((a) => a.id));
    const e: Edge[] = rels
      .filter((r) => activeIds.has(r.source_artifact_id) && activeIds.has(r.target_artifact_id))
      .slice(0, 60)
      .map((r) => ({
        id: r.id,
        source: r.source_artifact_id,
        target: r.target_artifact_id,
        label: r.relationship_type.replace(/_/g, ' '),
        animated: r.relationship_type.includes('HISTORY'),
        style: { stroke: '#6366f1', strokeWidth: 1.5 },
        labelStyle: { fill: '#94a3b8', fontSize: 9 },
        labelBgStyle: { fill: '#0b101b' },
      }));

    return { nodes: n, edges: e };
  }, [artifacts, rels]);

  if (!investigationId) return <EmptyState title="No active investigation" description="Select an investigation to explore the evidence correlation graph." />;

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold text-slate-100">Evidence Correlation Graph</h1>
        <p className="text-sm text-slate-400">
          Visualizes cross-artifact relationships ({rels.length} links). Click any node to inspect its source identifier and provenance.
        </p>
      </div>

      {nodes.length === 0 ? (
        <EmptyState title="No correlated relationships yet" description="Run analysis on an investigation with overlapping domains across history, cookies, cache, or sessions." />
      ) : (
        <div className="grid gap-4 lg:grid-cols-4">
          <div className="lg:col-span-3 h-[540px] rounded-lg border border-[#1f293b] bg-[#0a0f1a] overflow-hidden">
            <ReactFlow
              nodes={nodes}
              edges={edges}
              fitView
              onNodeClick={(_, node) => {
                const found = artifacts.find((a) => a.id === node.id) || null;
                setSelected(found);
              }}
            >
              <Background color="#1e293b" gap={20} />
              <Controls />
            </ReactFlow>
          </div>
          <div className="rounded-lg border border-[#1f293b] bg-[#101624] p-4 space-y-3">
            <h2 className="text-sm font-semibold text-slate-200">Artifact Inspector</h2>
            {!selected ? (
              <p className="text-xs text-slate-400">Click a node in the correlation graph to view its forensic metadata and recovery details.</p>
            ) : (
              <div className="space-y-2.5 text-xs">
                <StatusBadge status={selected.evidence_status} />
                <div>
                  <div className="text-slate-500">Type / Browser</div>
                  <div className="font-mono text-sky-300">{selected.artifact_type} ({selected.browser_name})</div>
                </div>
                <div>
                  <div className="text-slate-500">Domain</div>
                  <div className="text-slate-100 break-all">{selected.domain || '—'}</div>
                </div>
                <div>
                  <div className="text-slate-500">URL / Origin</div>
                  <div className="text-sky-400 break-all">{selected.url || '—'}</div>
                </div>
                <div>
                  <div className="text-slate-500">Recovery Method</div>
                  <div className="font-mono text-slate-300">{selected.recovery_method}</div>
                </div>
                <div>
                  <div className="text-slate-500">Source Identifier</div>
                  <div className="font-mono text-[11px] text-slate-400 break-all">{selected.source_identifier}</div>
                </div>
                <div>
                  <div className="text-slate-500">Confidence</div>
                  <div className="text-slate-100">{Math.round(selected.confidence * 100)}%</div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
