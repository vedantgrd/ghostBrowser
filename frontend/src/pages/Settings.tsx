import { useEffect, useState } from 'react';
import { api } from '../api';

export function Settings() {
  const [redact, setRedact] = useState(true);
  const [watchlist, setWatchlist] = useState('');
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    api.getSettings().then((s) => {
      setRedact(s.redact_sensitive_values);
      setWatchlist((s.suspicious_domains || []).join('\n'));
    }).catch(() => {});
  }, []);

  async function save() {
    await api.updateSettings({
      redact_sensitive_values: redact,
      suspicious_domains: watchlist.split('\n').map((x) => x.trim()).filter(Boolean),
    });
    setSaved(true);
    setTimeout(() => setSaved(false), 2500);
  }

  return (
    <div className="max-w-2xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-slate-100">Settings</h1>
        <p className="text-sm text-slate-400">Configure privacy redaction and local suspicious-domain detection rules.</p>
      </div>
      <div className="rounded-lg border border-[#1f293b] bg-[#101624] p-5 space-y-5">
        <label className="flex items-center justify-between gap-4">
          <div>
            <div className="text-sm font-medium text-slate-100">Redact Cookie & Auth Token Values</div>
            <div className="text-xs text-slate-400">Recommended for forensic privacy and safe reporting.</div>
          </div>
          <input type="checkbox" checked={redact} onChange={(e) => setRedact(e.target.checked)} className="h-4 w-4 accent-sky-500" />
        </label>

        <div>
          <label className="block text-sm font-medium text-slate-100 mb-1">Local Watchlist Domains (one per line)</label>
          <textarea
            rows={8}
            value={watchlist}
            onChange={(e) => setWatchlist(e.target.value)}
            className="w-full rounded-md border border-[#243044] bg-[#0a0f1a] p-3 font-mono text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div className="flex items-center gap-3">
          <button onClick={save} className="rounded-md bg-sky-600 px-4 py-2 text-xs font-medium text-white hover:bg-sky-500">
            Save Settings
          </button>
          {saved && <span className="text-xs text-emerald-400">Settings saved.</span>}
        </div>
      </div>
    </div>
  );
}
