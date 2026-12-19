import { useCallback, useEffect, useState } from 'react';
import { LifeBuoy, Loader2, AlertCircle, CheckCircle2, Plus, ChevronDown, ChevronUp, Send, LogIn } from 'lucide-react';
import { fetchTickets, createTicket, fetchTicketMessages, addTicketMessage, updateTicketStatus, type NewTicketInput } from '@/lib/api';
import type { SupportTicket, TicketMessage, TicketPriority, TicketStatus } from '@/lib/supabase';
import { useApp } from '@/lib/theme';
import { formatTimestamp } from '@/lib/format';

const CATEGORIES = ['general', 'monitoring', 'ssl', 'reputation', 'account', 'billing', 'other'];
const PRIORITIES: TicketPriority[] = ['low', 'medium', 'high', 'urgent'];
const STATUSES: TicketStatus[] = ['OPEN', 'IN PROGRESS', 'RESOLVED', 'CLOSED'];

const STATUS_STYLES: Record<TicketStatus, string> = {
  'OPEN': 'bg-warning-500/15 text-warning-500 ring-warning-500/30',
  'IN PROGRESS': 'bg-primary-500/15 text-primary-400 ring-primary-500/30',
  'RESOLVED': 'bg-accent-500/15 text-accent-500 ring-accent-500/30',
  'CLOSED': 'bg-slate-500/15 text-slate-400 ring-slate-500/30',
};

export function TicketsPage({ isAdmin = false, onOpenAuth }: { isAdmin?: boolean; onOpenAuth?: () => void }) {
  const { session, isAdmin: contextIsAdmin } = useApp();
  const admin = isAdmin || contextIsAdmin;
  const [tickets, setTickets] = useState<SupportTicket[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!session) {
      setLoading(false);
      return;
    }
    setError(null);
    try {
      const data = await fetchTickets();
      setTickets(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load tickets');
    } finally {
      setLoading(false);
    }
  }, [session]);

  useEffect(() => {
    if (!session) {
      setLoading(false);
      return;
    }
    void load();
  }, [session, load]);

  if (!session) {
    return (
      <div className="mx-auto max-w-2xl px-4 py-16 sm:px-6">
        <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed dark:border-slate-800 dark:bg-slate-900/40 border-slate-300 bg-white/80 px-6 py-16 text-center">
          <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-primary-600/15 ring-1 ring-primary-500/25">
            <LifeBuoy className="h-7 w-7 text-primary-500" />
          </div>
          <h1 className="mt-4 text-xl font-bold dark:text-white text-slate-900">Support Tickets</h1>
          <p className="mt-2 max-w-md text-sm dark:text-slate-400 text-slate-600">
            Sign in or create an account to open support tickets and track replies from the DomainPulses team.
          </p>
          {onOpenAuth && (
            <button
              type="button"
              onClick={onOpenAuth}
              className="mt-5 inline-flex items-center gap-2 rounded-xl bg-primary-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-primary-700"
            >
              <LogIn className="h-4 w-4" />
              Sign In / Sign Up
            </button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-4xl px-4 py-10 sm:px-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-primary-600/15">
            <LifeBuoy className="h-5 w-5 text-primary-500" />
          </div>
          <div>
            <h1 className="text-2xl font-bold dark:text-white text-slate-900">Support Tickets</h1>
            <p className="text-sm dark:text-slate-400 text-slate-500">
              {admin ? 'All customer tickets' : 'Your tickets and replies'}
            </p>
          </div>
        </div>
        {!admin && (
          <button
            onClick={() => setShowForm((v) => !v)}
            className="flex items-center gap-2 rounded-xl bg-primary-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-primary-700"
          >
            <Plus className="h-4 w-4" /> New Ticket
          </button>
        )}
      </div>

      {!admin && showForm && (
        <TicketForm
          onCreated={async () => { setShowForm(false); await load(); }}
          onCancel={() => setShowForm(false)}
        />
      )}

      {error && (
        <div className="mt-6 flex items-center gap-2 rounded-xl border border-error-500/20 bg-error-500/10 px-4 py-3 text-sm text-error-600 dark:text-error-400">
          <AlertCircle className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}

      <div className="mt-6 space-y-3">
        {loading ? (
          <div className="flex items-center justify-center py-16">
            <Loader2 className="h-7 w-7 animate-spin dark:text-slate-600 text-slate-400" />
          </div>
        ) : tickets.length === 0 ? (
          <div className="rounded-2xl border border-dashed dark:border-slate-800 border-slate-300 py-16 text-center">
            <p className="text-sm dark:text-slate-400 text-slate-500">No tickets yet.</p>
          </div>
        ) : (
          tickets.map((t) => (
            <TicketRow
              key={t.id}
              ticket={t}
              admin={admin}
              expanded={expandedId === t.id}
              onToggle={() => setExpandedId((v) => (v === t.id ? null : t.id))}
              onChanged={load}
            />
          ))
        )}
      </div>
    </div>
  );
}

function TicketForm({ onCreated, onCancel }: { onCreated: () => void; onCancel: () => void }) {
  const [subject, setSubject] = useState('');
  const [category, setCategory] = useState('general');
  const [priority, setPriority] = useState<TicketPriority>('medium');
  const [description, setDescription] = useState('');
  const [attachmentUrl, setAttachmentUrl] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<SupportTicket | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!subject.trim() || !description.trim()) {
      setError('Subject and description are required.');
      return;
    }
    setBusy(true);
    try {
      const input: NewTicketInput = {
        subject,
        category,
        priority,
        description,
        attachment_url: attachmentUrl || null,
      };
      const t = await createTicket(input);
      setCreated(t);
      onCreated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create ticket');
    } finally {
      setBusy(false);
    }
  };

  if (created) {
    return (
      <div className="mt-6 flex items-start gap-2 rounded-xl border border-accent-500/20 bg-accent-500/10 px-4 py-3 text-sm text-accent-700 dark:text-accent-300">
        <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
        <span>Ticket <strong>{created.ticket_id}</strong> created. A confirmation email has been sent — track replies below.</span>
      </div>
    );
  }

  return (
    <form onSubmit={submit} className="mt-6 rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-5">
      {error && (
        <div className="mb-4 flex items-center gap-2 rounded-lg border border-error-500/20 bg-error-500/10 px-3 py-2 text-sm text-error-600 dark:text-error-400">
          <AlertCircle className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="sm:col-span-2">
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Subject *</label>
          <input
            value={subject}
            onChange={(e) => setSubject(e.target.value)}
            placeholder="Short summary of the issue"
            className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500 dark:placeholder-slate-600 placeholder-slate-400"
          />
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Category</label>
          <select value={category} onChange={(e) => setCategory(e.target.value)} className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500">
            {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Priority</label>
          <select value={priority} onChange={(e) => setPriority(e.target.value as TicketPriority)} className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500">
            {PRIORITIES.map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
        </div>
        <div className="sm:col-span-2">
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Description *</label>
          <textarea
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            rows={4}
            placeholder="What happened, what you expected, and any error text"
            className="w-full resize-none rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500 dark:placeholder-slate-600 placeholder-slate-400"
          />
        </div>
        <div className="sm:col-span-2">
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Attachment link (optional)</label>
          <input
            value={attachmentUrl}
            onChange={(e) => setAttachmentUrl(e.target.value)}
            placeholder="https://... (link to a screenshot or log file)"
            className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500 dark:placeholder-slate-600 placeholder-slate-400"
          />
        </div>
      </div>
      <div className="mt-4 flex justify-end gap-2">
        <button type="button" onClick={onCancel} className="rounded-lg border dark:border-slate-700 dark:text-slate-300 border-slate-300 px-4 py-2 text-sm font-medium dark:hover:bg-slate-800 text-slate-600 hover:bg-slate-100">
          Cancel
        </button>
        <button type="submit" disabled={busy} className="flex items-center gap-2 rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white hover:bg-primary-700 disabled:opacity-50">
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />} Submit Ticket
        </button>
      </div>
    </form>
  );
}

function TicketRow({ ticket, admin, expanded, onToggle, onChanged }: {
  ticket: SupportTicket;
  admin: boolean;
  expanded: boolean;
  onToggle: () => void;
  onChanged: () => void;
}) {
  const { timeZone } = useApp();
  const [messages, setMessages] = useState<TicketMessage[]>([]);
  const [loadingMessages, setLoadingMessages] = useState(false);
  const [reply, setReply] = useState('');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [newStatus, setNewStatus] = useState<TicketStatus>(ticket.status);

  useEffect(() => {
    if (!expanded) return;
    let active = true;
    setLoadingMessages(true);
    fetchTicketMessages(ticket.id)
      .then((m) => { if (active) setMessages(m); })
      .catch(() => { /* ignore */ })
      .finally(() => { if (active) setLoadingMessages(false); });
    return () => { active = false; };
  }, [expanded, ticket.id]);

  const sendReply = async () => {
    const body = reply.trim();
    if (!body) return;
    setSending(true);
    try {
      await addTicketMessage(ticket.id, body, admin);
      setMessages((m) => [...m, { id: `local-${Date.now()}`, ticket_id: ticket.id, user_id: 'me', is_admin: admin, body, created_at: new Date().toISOString() }]);
      setReply('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to send reply. Your reply was not delivered — try again.');
    } finally { setSending(false); }
  };

  const changeStatus = async () => {
    try {
      await updateTicketStatus(ticket.id, newStatus);
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update status');
    }
  };

  return (
    <div className="overflow-hidden rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white">
      <button onClick={onToggle} className="flex w-full items-center justify-between gap-3 px-5 py-4 text-left">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="rounded bg-slate-800/70 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-xs text-slate-300 bg-slate-100 text-slate-600">{ticket.ticket_id}</span>
            <span className={`rounded px-1.5 py-0.5 text-xs font-semibold ring-1 ${STATUS_STYLES[ticket.status]}`}>{ticket.status}</span>
          </div>
          <p className="mt-1 truncate text-sm font-semibold dark:text-white text-slate-900">{ticket.subject}</p>
          <p className="text-xs dark:text-slate-500 text-slate-400">
            {ticket.category} · {ticket.priority} priority · {formatTimestamp(ticket.created_at, timeZone)} {timeZone.id}
          </p>
        </div>
        {expanded ? <ChevronUp className="h-4 w-4 shrink-0 dark:text-slate-500 text-slate-400" /> : <ChevronDown className="h-4 w-4 shrink-0 dark:text-slate-500 text-slate-400" />}
      </button>

      {expanded && (
        <div className="border-t dark:border-slate-800 border-slate-200 px-5 py-4">
          {error && (
            <div className="mb-3 flex items-center gap-2 rounded-lg border border-error-500/20 bg-error-500/10 px-3 py-2 text-xs text-error-600 dark:text-error-400">
              <AlertCircle className="h-3.5 w-3.5 shrink-0" /> {error}
            </div>
          )}
          <p className="whitespace-pre-line text-sm dark:text-slate-300 text-slate-600">{ticket.description}</p>
          {ticket.attachment_url && (
            <a href={ticket.attachment_url} target="_blank" rel="noopener noreferrer" className="mt-2 inline-flex items-center gap-1 text-xs text-primary-500 hover:underline">
              Attachment <LifeBuoy className="h-3 w-3" />
            </a>
          )}

          <div className="mt-4 space-y-2">
            {loadingMessages ? (
              <div className="flex items-center gap-2 text-xs dark:text-slate-500 text-slate-400"><Loader2 className="h-3.5 w-3.5 animate-spin" /> Loading replies...</div>
            ) : (
              messages.map((m) => (
                <div key={m.id} className={`max-w-[85%] rounded-xl px-3 py-2 text-sm ${m.is_admin ? 'dark:bg-primary-600/15 dark:text-primary-200 bg-primary-50 text-primary-800 ml-auto' : 'dark:bg-slate-800 dark:text-slate-200 bg-slate-100 text-slate-800'}`}>
                  <div className="mb-0.5 text-xs font-semibold opacity-70">{m.is_admin ? 'Support team' : 'Customer'} · {formatTimestamp(m.created_at, timeZone)}</div>
                  {m.body}
                </div>
              ))
            )}
          </div>

          <div className="mt-4 flex flex-col gap-2 sm:flex-row">
            <input
              value={reply}
              onChange={(e) => setReply(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendReply(); }}}
              placeholder="Write a reply..."
              className="min-w-0 flex-1 rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500 dark:placeholder-slate-600 placeholder-slate-400"
            />
            <button onClick={sendReply} disabled={sending || !reply.trim()} className="flex items-center justify-center gap-1.5 rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white hover:bg-primary-700 disabled:opacity-50">
              {sending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />} Reply
            </button>
          </div>

          {admin && (
            <div className="mt-3 flex items-center gap-2">
              <select value={newStatus} onChange={(e) => setNewStatus(e.target.value as TicketStatus)} className="rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500">
                {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
              <button onClick={changeStatus} className="rounded-lg border dark:border-slate-700 dark:text-slate-300 border-slate-300 px-3 py-2 text-sm font-medium dark:hover:bg-slate-800 text-slate-600 hover:bg-slate-100">
                Update status
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
