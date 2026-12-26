import { useState } from 'react';
import { Send, Bot } from 'lucide-react';
import { api } from '../api';
import { EmptyState } from '../components/EmptyState';

interface Msg {
  role: 'user' | 'assistant';
  text: string;
  refs?: string[];
  limitations?: string[];
}

const SUGGESTIONS = [
  'What happened during this investigation?',
  'Which deleted records were recovered?',
  'Show potentially suspicious downloads.',
  'What suspicious activity findings were raised?',
];

export function AIAssistant({ investigationId }: { investigationId: string | null }) {
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);

  if (!investigationId) return <EmptyState title="No active investigation" description="Select an investigation to ask evidence-grounded questions." />;

  async function ask(q: string) {
    if (!q.trim() || !investigationId) return;
    setMsgs((m) => [...m, { role: 'user', text: q }]);
    setInput('');
    setBusy(true);
    try {
      const res = await api.aiQuery(investigationId, q);
      setMsgs((m) => [...m, { role: 'assistant', text: res.answer, refs: res.evidence_refs, limitations: res.limitations }]);
    } catch (e: any) {
      setMsgs((m) => [...m, { role: 'assistant', text: `Error: ${e.message}` }]);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="max-w-4xl space-y-5">
      <div>
        <h1 className="text-2xl font-semibold text-slate-100">AI Investigation Assistant</h1>
        <p className="text-sm text-slate-400">
          Operates locally on structured extracted evidence. Cites artifact IDs, distinguishes facts from uncertainty, and never sends raw secrets externally.
        </p>
      </div>

      <div className="flex flex-wrap gap-2">
        {SUGGESTIONS.map((s) => (
          <button
            key={s}
            onClick={() => ask(s)}
            className="rounded-full border border-[#25324a] bg-[#111827] px-3 py-1.5 text-xs text-sky-300 hover:border-sky-500 transition"
          >
            {s}
          </button>
        ))}
      </div>

      <div className="rounded-lg border border-[#1f293b] bg-[#0c111d] p-4 min-h-[320px] max-h-[460px] overflow-y-auto space-y-4">
        {msgs.length === 0 && (
          <div className="flex flex-col items-center justify-center py-16 text-center text-slate-500">
            <Bot className="h-8 w-8 mb-2 text-sky-500/70" />
            <p className="text-xs">Ask a question about the current investigation or pick a suggested query above.</p>
          </div>
        )}
        {msgs.map((m, idx) => (
          <div key={idx} className={`rounded-lg p-3 text-xs whitespace-pre-wrap ${m.role === 'user' ? 'bg-sky-900/30 border border-sky-700/40 ml-12 text-slate-100' : 'bg-[#121a2b] border border-[#223047] mr-8 text-slate-200'}`}>
            <div>{m.text}</div>
            {m.refs && m.refs.length > 0 && (
              <div className="mt-2 pt-2 border-t border-[#1e293b] text-[10px] font-mono text-sky-400">
                Evidence refs: {m.refs.map((r) => r.slice(0, 8)).join(', ')}
              </div>
            )}
          </div>
        ))}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          ask(input);
        }}
        className="flex gap-2"
      >
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask about a domain, deleted records, downloads, or findings..."
          className="flex-1 rounded-md border border-[#243044] bg-[#0a0f1a] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
        />
        <button
          disabled={busy}
          type="submit"
          className="inline-flex items-center gap-2 rounded-md bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50"
        >
          <Send className="h-4 w-4" /> Ask
        </button>
      </form>
    </div>
  );
}
