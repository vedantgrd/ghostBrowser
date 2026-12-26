import { useState } from 'react';
import { Upload, FolderInput, FlaskConical, Play } from 'lucide-react';
import { api } from '../api';
import type { PageKey } from '../types';

export function NewInvestigation({
  onCreated,
  onNavigate,
}: {
  onCreated: (id: string) => void;
  onNavigate: (p: PageKey) => void;
}) {
  const [name, setName] = useState('');
  const [caseRef, setCaseRef] = useState('');
  const [browser, setBrowser] = useState('chrome');
  const [description, setDescription] = useState('');
  const [localPath, setLocalPath] = useState('');
  const [files, setFiles] = useState<FileList | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  async function handleCreateAndAnalyze(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim()) {
      setError('Please enter an investigation name.');
      return;
    }
    setBusy(true);
    setError('');
    setMessage('Creating investigation record...');
    try {
      const inv = await api.createInvestigation({
        name,
        description,
        case_reference: caseRef,
        browser_type: browser,
      });
      if (files && files.length > 0) {
        setMessage(`Acquiring read-only copies of ${files.length} file(s) & computing SHA-256 hashes...`);
        await api.uploadEvidence(inv.id, files);
      }
      if (localPath.trim()) {
        setMessage('Importing authorized local path (read-only)...');
        await api.importLocalPath(inv.id, localPath.trim());
      }
      if ((files && files.length > 0) || localPath.trim()) {
        setMessage('Running extraction, SQLite recovery, correlation & detection pipeline...');
        await api.analyze(inv.id);
      }
      onCreated(inv.id);
      onNavigate('history');
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleLoadSynthetic(scenario: string) {
    setBusy(true);
    setError('');
    setMessage(`Loading labeled SYNTHETIC test dataset: ${scenario}...`);
    try {
      const inv = await api.createInvestigation({
        name: name.trim() || `Synthetic Demo — ${scenario.replace(/_/g, ' ')}`,
        description: `SYNTHETIC TEST CASE (${scenario}) generated locally for forensic validation and demonstration.`,
        case_reference: caseRef.trim() || `SYN-${scenario.slice(0, 6).toUpperCase()}`,
        browser_type: scenario.includes('firefox') ? 'firefox' : 'chrome',
      });
      await api.loadSynthetic(inv.id, scenario);
      onCreated(inv.id);
      onNavigate('history');
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-slate-100">New Investigation</h1>
        <p className="text-sm text-slate-400">
          Import authorized browser profile artifacts using read-only working copies and SHA-256 chain-of-custody hashing.
        </p>
      </div>

      {error && (
        <div className="rounded-md border border-red-500/40 bg-red-500/10 px-4 py-2.5 text-sm text-red-300">
          {error}
        </div>
      )}
      {message && busy && (
        <div className="rounded-md border border-sky-500/40 bg-sky-500/10 px-4 py-2.5 text-sm text-sky-300">
          {message}
        </div>
      )}

      <form onSubmit={handleCreateAndAnalyze} className="space-y-4 rounded-lg border border-[#1f293b] bg-[#101624] p-6">
        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Investigation Name *</label>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Workstation-04 Browser Triage"
              className="w-full rounded-md border border-[#243044] bg-[#0a0f1a] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Case Reference (optional)</label>
            <input
              value={caseRef}
              onChange={(e) => setCaseRef(e.target.value)}
              placeholder="e.g. IR-2026-042"
              className="w-full rounded-md border border-[#243044] bg-[#0a0f1a] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Primary Browser</label>
            <select
              value={browser}
              onChange={(e) => setBrowser(e.target.value)}
              className="w-full rounded-md border border-[#243044] bg-[#0a0f1a] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            >
              <option value="chrome">Google Chrome</option>
              <option value="edge">Microsoft Edge</option>
              <option value="firefox">Mozilla Firefox</option>
              <option value="multi">Multi-Browser Evidence</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Authorized Local Profile / File Path (optional)</label>
            <div className="relative">
              <FolderInput className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
              <input
                value={localPath}
                onChange={(e) => setLocalPath(e.target.value)}
                placeholder="C:\Evidence\Chrome\Default"
                className="w-full rounded-md border border-[#243044] bg-[#0a0f1a] pl-9 pr-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              />
            </div>
          </div>
        </div>

        <div>
          <label className="mb-1 block text-xs font-medium text-slate-300">Investigation Description</label>
          <textarea
            rows={2}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Scope, authorization reference, and investigative objectives..."
            className="w-full rounded-md border border-[#243044] bg-[#0a0f1a] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div>
          <label className="mb-1 block text-xs font-medium text-slate-300">
            Upload Artifact Files (`History`, `History-wal`, `Cookies`, `places.sqlite`, `cache_index.json`, `session_restore.json`, etc.)
          </label>
          <label className="flex cursor-pointer flex-col items-center justify-center rounded-md border border-dashed border-[#2b3a54] bg-[#0a0f1a] py-6 hover:border-sky-500 transition">
            <Upload className="h-5 w-5 text-sky-400 mb-1" />
            <span className="text-xs text-slate-300">
              {files && files.length > 0 ? `${files.length} file(s) selected` : 'Click to select browser forensic artifacts'}
            </span>
            <input type="file" multiple className="hidden" onChange={(e) => setFiles(e.target.files)} />
          </label>
        </div>

        <button
          disabled={busy}
          type="submit"
          className="inline-flex items-center gap-2 rounded-md bg-sky-600 px-5 py-2.5 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50"
        >
          <Play className="h-4 w-4" /> Create & Run Forensic Pipeline
        </button>
      </form>

      <div className="rounded-lg border border-violet-500/30 bg-violet-950/20 p-5">
        <div className="flex items-center gap-2 text-sm font-semibold text-violet-300">
          <FlaskConical className="h-4 w-4" /> Synthetic Test Scenarios (Labeled Test Data)
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Validate GhostBrowser immediately with generated synthetic profiles. Every synthetic artifact is strictly labeled as test data using `.test` / `.example` domains.
        </p>
        <div className="mt-4 flex flex-wrap gap-2.5">
          <button
            disabled={busy}
            onClick={() => handleLoadSynthetic('deleted_history_chrome')}
            className="rounded-md border border-violet-500/40 bg-violet-600/20 px-3.5 py-2 text-xs font-medium text-violet-200 hover:bg-violet-600/30 disabled:opacity-50"
          >
            Chrome: Deleted History + WAL + Remnants
          </button>
          <button
            disabled={busy}
            onClick={() => handleLoadSynthetic('firefox_profile')}
            className="rounded-md border border-sky-500/40 bg-sky-600/20 px-3.5 py-2 text-xs font-medium text-sky-200 hover:bg-sky-600/30 disabled:opacity-50"
          >
            Firefox: places.sqlite & cookies.sqlite
          </button>
          <button
            disabled={busy}
            onClick={() => handleLoadSynthetic('corrupted_sample')}
            className="rounded-md border border-amber-500/40 bg-amber-600/20 px-3.5 py-2 text-xs font-medium text-amber-200 hover:bg-amber-600/30 disabled:opacity-50"
          >
            Corrupted SQLite Resilience Test
          </button>
        </div>
      </div>
    </div>
  );
}
