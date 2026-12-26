import { useEffect, useState } from 'react';
import {
  LayoutDashboard, PlusCircle, FolderSearch, History, Cookie, HardDrive,
  Layers, Clock, Network, AlertTriangle, Bot, FileText, Settings as SettingsIcon, Shield,
} from 'lucide-react';
import { api } from './api';
import type { Investigation, PageKey } from './types';
import { Dashboard } from './pages/Dashboard';
import { NewInvestigation } from './pages/NewInvestigation';
import { EvidenceExplorer } from './pages/EvidenceExplorer';
import { HistoryReconstruction } from './pages/HistoryReconstruction';
import { CookieAnalysis } from './pages/CookieAnalysis';
import { CacheAnalysis } from './pages/CacheAnalysis';
import { SessionAnalysis } from './pages/SessionAnalysis';
import { Timeline } from './pages/Timeline';
import { EvidenceCorrelation } from './pages/EvidenceCorrelation';
import { SuspiciousActivity } from './pages/SuspiciousActivity';
import { AIAssistant } from './pages/AIAssistant';
import { Reports } from './pages/Reports';
import { Settings } from './pages/Settings';

const NAV: { key: PageKey; label: string; icon: any }[] = [
  { key: 'overview', label: 'Overview', icon: LayoutDashboard },
  { key: 'new-investigation', label: 'New Investigation', icon: PlusCircle },
  { key: 'evidence', label: 'Evidence Explorer', icon: FolderSearch },
  { key: 'history', label: 'History Reconstruction', icon: History },
  { key: 'cookies', label: 'Cookie Analysis', icon: Cookie },
  { key: 'cache', label: 'Cache Analysis', icon: HardDrive },
  { key: 'sessions', label: 'Session & Storage', icon: Layers },
  { key: 'timeline', label: 'Activity Timeline', icon: Clock },
  { key: 'correlation', label: 'Evidence Correlation', icon: Network },
  { key: 'suspicious', label: 'Suspicious Activity', icon: AlertTriangle },
  { key: 'ai', label: 'AI Assistant', icon: Bot },
  { key: 'reports', label: 'Reports', icon: FileText },
  { key: 'settings', label: 'Settings', icon: SettingsIcon },
];

export default function App() {
  const [page, setPage] = useState<PageKey>('overview');
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);

  const refreshInvestigations = () => {
    api.listInvestigations().then((list) => {
      setInvestigations(list);
      if (!activeId && list.length > 0) setActiveId(list[0].id);
    }).catch(() => {});
  };

  useEffect(refreshInvestigations, []);

  return (
    <div className="flex h-screen overflow-hidden bg-[#080b12] text-slate-100">
      <aside className="w-60 shrink-0 border-r border-[#1a2334] bg-[#0b0f19] flex flex-col">
        <div className="flex items-center gap-2.5 border-b border-[#1a2334] px-4 py-4">
          <div className="rounded-md bg-sky-500/15 p-1.5 text-sky-400 border border-sky-500/30">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-slate-100">GhostBrowser</div>
            <div className="text-[10px] text-slate-400">See What History Tried to Hide</div>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto px-2 py-3 space-y-0.5">
          {NAV.map((item) => {
            const active = page === item.key;
            return (
              <button
                key={item.key}
                onClick={() => setPage(item.key)}
                className={`w-full flex items-center gap-2.5 rounded-md px-3 py-2 text-xs font-medium transition ${
                  active
                    ? 'bg-sky-600/20 text-sky-300 border border-sky-500/30'
                    : 'text-slate-400 hover:bg-[#131b2c] hover:text-slate-200 border border-transparent'
                }`}
              >
                <item.icon className="h-4 w-4 shrink-0" />
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-[#1a2334] p-3 text-[10px] text-slate-500">
          Read-only evidence handling · Local processing
        </div>
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 shrink-0 border-b border-[#1a2334] bg-[#0b0f19]/90 px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 text-xs">
            <span className="text-slate-400">Active Case:</span>
            <select
              value={activeId || ''}
              onChange={(e) => setActiveId(e.target.value || null)}
              className="rounded-md border border-[#243044] bg-[#101624] px-2.5 py-1.5 text-xs text-slate-100 focus:border-sky-500 focus:outline-none max-w-xs"
            >
              {investigations.length === 0 && <option value="">No investigations yet</option>}
              {investigations.map((i) => (
                <option key={i.id} value={i.id}>
                  {i.name} ({i.browser_type})
                </option>
              ))}
            </select>
          </div>
          <span className="text-[11px] font-mono text-emerald-400">● Defensive DFIR Workstation</span>
        </header>

        <main className="flex-1 overflow-y-auto p-6">
          {page === 'overview' && (
            <Dashboard
              onNavigate={setPage}
              onSelectInvestigation={(id) => {
                setActiveId(id);
                refreshInvestigations();
              }}
            />
          )}
          {page === 'new-investigation' && (
            <NewInvestigation
              onCreated={(id) => {
                setActiveId(id);
                refreshInvestigations();
              }}
              onNavigate={setPage}
            />
          )}
          {page === 'evidence' && <EvidenceExplorer investigationId={activeId} />}
          {page === 'history' && <HistoryReconstruction investigationId={activeId} />}
          {page === 'cookies' && <CookieAnalysis investigationId={activeId} />}
          {page === 'cache' && <CacheAnalysis investigationId={activeId} />}
          {page === 'sessions' && <SessionAnalysis investigationId={activeId} />}
          {page === 'timeline' && <Timeline investigationId={activeId} />}
          {page === 'correlation' && <EvidenceCorrelation investigationId={activeId} />}
          {page === 'suspicious' && <SuspiciousActivity investigationId={activeId} />}
          {page === 'ai' && <AIAssistant investigationId={activeId} />}
          {page === 'reports' && <Reports investigationId={activeId} />}
          {page === 'settings' && <Settings />}
        </main>
      </div>
    </div>
  );
}
