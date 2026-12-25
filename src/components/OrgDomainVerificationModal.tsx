import { useEffect, useState } from 'react';
import { X, Building2, CheckCircle2, AlertCircle, Loader2, Copy, Check, ShieldCheck } from 'lucide-react';
import {
  fetchOrgDomainVerificationStatus,
  initiateOrgDomainVerification,
  verifyOrgDomainTxt,
  type OrgDomainChallenge,
} from '@/lib/api';

interface OrgDomainVerificationModalProps {
  userEmail: string;
  emailVerified: boolean;
  onClose: () => void;
  onVerified: () => Promise<void>;
}

export function OrgDomainVerificationModal({
  userEmail,
  emailVerified,
  onClose,
  onVerified,
}: OrgDomainVerificationModalProps) {
  const [domainInput, setDomainInput] = useState('');
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [copied, setCopied] = useState(false);
  const [orgDomain, setOrgDomain] = useState<string | null>(null);
  const [orgVerified, setOrgVerified] = useState(false);
  const [challenge, setChallenge] = useState<OrgDomainChallenge | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await fetchOrgDomainVerificationStatus();
        if (!active) return;
        setOrgDomain(res.profile?.org_domain ?? null);
        setOrgVerified(res.profile?.org_domain_verified === true);
        if (res.challenges.length > 0) {
          setChallenge(res.challenges[0]);
          setDomainInput(res.challenges[0].domain);
        } else if (res.profile?.org_domain) {
          setDomainInput(res.profile.org_domain);
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load organization domain status.');
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!domainInput.trim()) return;
    setSubmitting(true);
    setError(null);
    setNotice(null);
    try {
      const ch = await initiateOrgDomainVerification(domainInput.trim());
      setChallenge(ch);
      setOrgDomain(ch.domain);
      setOrgVerified(false);
      setNotice('Publish the DNS TXT record below, then click Verify DNS TXT Record.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate DNS challenge.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerifyDns = async () => {
    const targetDomain = challenge?.domain ?? domainInput.trim();
    if (!targetDomain) return;
    setVerifying(true);
    setError(null);
    setNotice(null);
    try {
      const res = await verifyOrgDomainTxt(targetDomain);
      if (!res.verified) {
        setError(res.error ?? 'DNS TXT record could not be verified yet.');
        return;
      }
      setOrgVerified(true);
      setNotice(`Organization domain ${res.domain ?? targetDomain} verified via DNS TXT record.`);
      await onVerified();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'DNS TXT verification failed.');
    } finally {
      setVerifying(false);
    }
  };

  const handleCopy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch { /* clipboard optional */ }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm animate-fade-in"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-2xl border border-slate-800 bg-slate-900 shadow-2xl animate-slide-up"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-slate-800 p-5">
          <div className="flex items-center gap-2.5">
            <Building2 className="h-5 w-5 text-primary-400" />
            <h2 className="text-lg font-semibold text-white">Organization Domain Verification</h2>
          </div>
          <button
            onClick={onClose}
            className="flex h-9 w-9 items-center justify-center rounded-lg text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="space-y-4 p-5">
          {/* Separate verification statuses */}
          <div className="grid gap-2.5 sm:grid-cols-2">
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
              <p className="text-[11px] font-medium text-slate-400">Mailbox Ownership</p>
              <p className="mt-1 flex items-center gap-1.5 text-xs font-semibold text-accent-400">
                <CheckCircle2 className="h-3.5 w-3.5" />
                {emailVerified ? 'Email Verified' : 'Pending'}
              </p>
              <p className="mt-0.5 truncate text-[11px] text-slate-500">{userEmail}</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
              <p className="text-[11px] font-medium text-slate-400">Organization Domain</p>
              {(() => {
                const emailDom = (userEmail ?? '').split('@')[1]?.toLowerCase() ?? '';
                const isFreePublic = new Set([
                  'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.in', 'outlook.com',
                  'hotmail.com', 'live.com', 'msn.com', 'icloud.com', 'me.com',
                  'proton.me', 'protonmail.com', 'aol.com', 'mail.com', 'gmx.com',
                  'yandex.com', 'zoho.com', 'rediffmail.com',
                ]).has(emailDom);
                const emailOrgVerified = Boolean(emailVerified && emailDom && !isFreePublic);
                const showVerified = orgVerified || emailOrgVerified;
                const displayDomain = orgDomain || (emailOrgVerified ? emailDom : '');
                return (
                  <>
                    <p className={`mt-1 flex items-center gap-1.5 text-xs font-semibold ${showVerified ? 'text-accent-400' : 'text-amber-400'}`}>
                      <ShieldCheck className="h-3.5 w-3.5" />
                      {showVerified
                        ? `Org Verified${displayDomain ? ` (${displayDomain})` : ''}`
                        : orgDomain
                        ? `Pending (${orgDomain})`
                        : 'Unverified'}
                    </p>
                    <p className="mt-0.5 text-[11px] text-slate-500">
                      {showVerified && !orgVerified
                        ? 'Verified via organization email'
                        : 'Requires DNS TXT record'}
                    </p>
                  </>
                );
              })()}
            </div>
          </div>

          <p className="text-xs text-slate-400">
            Verifying your mailbox confirms you control your email address. To verify organization-wide domain ownership,
            publish a unique DNS TXT record on your domain.
          </p>

          {error && (
            <div className="flex items-start gap-2 rounded-lg border border-error-500/30 bg-error-500/10 px-3 py-2 text-xs text-error-400">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {notice && (
            <div className="flex items-start gap-2 rounded-lg border border-accent-500/30 bg-accent-500/10 px-3 py-2 text-xs text-accent-300">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{notice}</span>
            </div>
          )}

          {loading ? (
            <div className="flex justify-center py-8">
              <Loader2 className="h-6 w-6 animate-spin text-slate-500" />
            </div>
          ) : (
            <>
              <form onSubmit={handleGenerate} className="flex gap-2">
                <input
                  type="text"
                  value={domainInput}
                  onChange={(e) => setDomainInput(e.target.value)}
                  placeholder="company.com"
                  className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-600 outline-none focus:border-primary-500"
                />
                <button
                  type="submit"
                  disabled={submitting || !domainInput.trim()}
                  className="flex items-center gap-1.5 rounded-xl bg-primary-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
                >
                  {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  {challenge ? 'Regenerate TXT' : 'Generate TXT'}
                </button>
              </form>

              {challenge && (
                <div className="space-y-2.5 rounded-xl border border-slate-800 bg-slate-950/70 p-3.5 text-xs">
                  <div>
                    <p className="text-slate-400">TXT Host / Name</p>
                    <p className="mt-0.5 font-mono text-white break-all">{challenge.txt_host}</p>
                  </div>
                  <div>
                    <div className="flex items-center justify-between">
                      <p className="text-slate-400">TXT Record Value</p>
                      <button
                        type="button"
                        onClick={() => void handleCopy(challenge.txt_record_value)}
                        className="flex items-center gap-1 text-primary-400 hover:underline"
                      >
                        {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                        {copied ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                    <p className="mt-0.5 rounded bg-slate-900 p-2 font-mono text-white break-all">{challenge.txt_record_value}</p>
                  </div>
                  <div className="flex justify-end pt-1">
                    <button
                      type="button"
                      onClick={handleVerifyDns}
                      disabled={verifying}
                      className="flex items-center gap-1.5 rounded-lg bg-accent-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-accent-700 disabled:opacity-50"
                    >
                      {verifying ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
                      Verify DNS TXT Record
                    </button>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
