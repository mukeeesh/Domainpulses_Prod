import { useState } from 'react';
import { Link2, X, Send, Loader2, AlertCircle, CheckCircle2, MessageSquare } from 'lucide-react';
import { sendChatMessage } from '@/lib/api';

interface Suggestion {
  label: string;
  message: string;
}

const SUGGESTIONS: Suggestion[] = [
  { label: 'How do SSL checks work?', message: 'How do SSL/TLS checks work?' },
  { label: 'What do reputation badges mean?', message: 'What do the reputation badges mean?' },
  { label: 'How do I get email alerts?', message: 'How do I get email alerts when a domain goes down?' },
  { label: 'How do I add domains?', message: 'How do I add or bulk add domains?' },
  { label: 'Membership question', message: 'How does paid membership work?' },
];

interface Message {
  role: 'user' | 'assistant';
  content: string;
}

export function Chatbot() {
  const [open, setOpen] = useState(false);
  const [messages, setMessages] = useState<Message[]>([
    {
      role: 'assistant',
      content:
        "Hi! I'm the DomainPulses assistant. Ask me about domain monitoring, SSL/TLS, reputation badges, alerts, or your account. You can also open a support ticket from here.",
    },
  ]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showTicket, setShowTicket] = useState(false);

  const send = async (text?: string) => {
    const content = (text ?? input).trim();
    if (!content || busy) return;
    setError(null);
    const next = [...messages, { role: 'user' as const, content }];
    setMessages(next);
    setInput('');
    setBusy(true);
    try {
      const { reply } = await sendChatMessage(next.slice(-10));
      setMessages((m) => [...m, { role: 'assistant', content: reply }]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Chat is unavailable right now.');
    } finally {
      setBusy(false);
    }
  };

  const suggestedTicket = () => {
    setShowTicket(true);
  };

  return (
    <>
      {/* Launcher */}
      <button
        onClick={() => setOpen((v) => !v)}
        className="fixed bottom-5 right-5 z-50 flex h-13 w-13 items-center justify-center rounded-full bg-primary-600 p-3.5 text-white shadow-2xl shadow-primary-900/40 transition-transform hover:scale-105 hover:bg-primary-700"
        aria-label={open ? 'Close support chat' : 'Open support chat'}
        title="Support chat"
      >
        {open ? <X className="h-5 w-5" /> : <MessageSquare className="h-5 w-5" />}
      </button>

      {open && (
        <div className="fixed bottom-20 right-5 z-50 flex h-[520px] w-[min(92vw,380px)] flex-col overflow-hidden rounded-2xl border dark:border-slate-700 dark:bg-slate-900 border-slate-200 bg-white shadow-2xl animate-slide-up">
          <div className="flex items-center gap-2 border-b dark:border-slate-800 border-slate-200 px-4 py-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary-600/20">
              <MessageSquare className="h-4 w-4 text-primary-500" />
            </div>
            <div>
              <p className="text-sm font-semibold dark:text-white text-slate-900">Support Chat</p>
              <p className="text-xs dark:text-slate-500 text-slate-400">Monitoring, SSL, reputation, account</p>
            </div>
          </div>

          <div className="flex-1 space-y-3 overflow-y-auto p-3">
            {messages.map((m, i) => (
              <div
                key={i}
                className={`max-w-[85%] rounded-xl px-3 py-2 text-sm ${
                  m.role === 'user'
                    ? 'ml-auto bg-primary-600 text-white'
                    : 'dark:bg-slate-800 dark:text-slate-200 bg-slate-100 text-slate-800'
                }`}
              >
                {m.content}
              </div>
            ))}
            {busy && (
              <div className="flex items-center gap-1.5 text-xs dark:text-slate-500 text-slate-400">
                <Loader2 className="h-3.5 w-3.5 animate-spin" /> Typing...
              </div>
            )}
            {error && (
              <div className="flex items-start gap-1.5 rounded-lg border border-error-500/20 bg-error-500/10 px-2.5 py-1.5 text-xs text-error-600 dark:text-error-400">
                <AlertCircle className="mt-0.5 h-3 w-3 shrink-0" /> {error}
              </div>
            )}
          </div>

          {messages.length <= 2 && (
            <div className="flex flex-wrap gap-1.5 px-3 pb-2">
              {SUGGESTIONS.map((s) => (
                <button
                  key={s.label}
                  onClick={() => send(s.message)}
                  className="rounded-full border dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 border-slate-300 px-2.5 py-1 text-xs text-slate-600 transition-colors hover:bg-slate-100"
                >
                  {s.label}
                </button>
              ))}
            </div>
          )}

          {showTicket ? (
            <div className="border-t dark:border-slate-800 border-slate-200 p-3">
              <div className="flex items-start gap-2 rounded-lg border border-accent-500/20 bg-accent-500/10 px-2.5 py-2 text-xs text-accent-700 dark:text-accent-300">
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>Open the Support Tickets page (link in the footer) and submit the form — a unique ticket ID will be created and emailed to you.</span>
              </div>
              <button
                onClick={() => setShowTicket(false)}
                className="mt-2 w-full rounded-lg border dark:border-slate-700 dark:text-slate-300 border-slate-300 py-1.5 text-xs font-medium dark:hover:bg-slate-800 text-slate-600 hover:bg-slate-100"
              >
                Back to chat
              </button>
            </div>
          ) : (
            <div className="border-t dark:border-slate-800 border-slate-200 p-3">
              <div className="flex gap-2">
                <input
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  onKeyDown={(e) => { if (e.key === 'Enter') send(); }}
                  placeholder="Ask a question..."
                  className="min-w-0 flex-1 rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-600 border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500"
                />
                <button
                  onClick={() => send()}
                  disabled={busy || !input.trim()}
                  className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary-600 text-white transition-colors hover:bg-primary-700 disabled:opacity-50"
                  aria-label="Send message"
                >
                  <Send className="h-4 w-4" />
                </button>
              </div>
              <button
                onClick={suggestedTicket}
                className="mt-2 flex items-center gap-1 text-xs dark:text-slate-500 text-slate-400 hover:dark:text-slate-300 hover:text-slate-600"
              >
                <Link2 className="h-3 w-3" /> Create a support ticket instead
              </button>
            </div>
          )}
        </div>
      )}
    </>
  );
}
