import { Lock, Mail } from 'lucide-react';

export function PrivacyPage() {
  return (
    <div className="mx-auto max-w-3xl px-4 py-10 sm:px-6">
      <div className="flex items-center gap-3">
        <Lock className="h-6 w-6 text-primary-500" />
        <h1 className="text-2xl font-bold dark:text-white text-slate-900">Privacy Policy</h1>
      </div>
      <div className="mt-6 space-y-4 text-sm leading-relaxed dark:text-slate-300 text-slate-600">
        <p><strong className="dark:text-white text-slate-800">Data we collect.</strong> When you create an account we store your email address and name. When you add domains we store the domain names, check results, and the intelligence data gathered from public sources (WHOIS, DNS, certificate logs, reputation feeds).</p>
        <p><strong className="dark:text-white text-slate-800">How we use it.</strong> Your data is used only to operate the service: running checks, showing dashboards, sending status-change alerts and support-ticket emails you request.</p>
        <p><strong className="dark:text-white text-slate-800">Sharing.</strong> We do not sell your data. Data is shared only with the service providers required to run DomainPulses (hosting database, email delivery, intelligence APIs), each bound to process it on our behalf.</p>
        <p><strong className="dark:text-white text-slate-800">Security.</strong> Access control is enforced in the database: every customer can read only their own domains, checks, and alerts. Administrator access is role-based and audited.</p>
        <p><strong className="dark:text-white text-slate-800">Deletion.</strong> Removing a domain deletes its check history, intelligence, and alerts. To delete your account and all associated data, email <a className="text-primary-500 hover:underline" href="mailto:support@domainpulses.com">support@domainpulses.com</a>.</p>
        <p><strong className="dark:text-white text-slate-800">Contact.</strong> Privacy questions: <a className="text-primary-500 hover:underline" href="mailto:support@domainpulses.com">support@domainpulses.com</a>.</p>
      </div>
    </div>
  );
}

export function TermsPage() {
  return (
    <div className="mx-auto max-w-3xl px-4 py-10 sm:px-6">
      <div className="flex items-center gap-3">
        <Mail className="h-6 w-6 text-primary-500" />
        <h1 className="text-2xl font-bold dark:text-white text-slate-900">Terms &amp; Conditions</h1>
      </div>
      <div className="mt-6 space-y-4 text-sm leading-relaxed dark:text-slate-300 text-slate-600">
        <p><strong className="dark:text-white text-slate-800">Service.</strong> DomainPulses provides domain uptime monitoring, SSL/TLS certificate intelligence, reputation signals, parked-domain detection, and brand-impersonation detection on a best-effort basis.</p>
        <p><strong className="dark:text-white text-slate-800">Accounts.</strong> You are responsible for keeping your credentials secure. Accounts are for your own use; each customer's data is isolated and may not be shared or resold.</p>
        <p><strong className="dark:text-white text-slate-800">Membership.</strong> New accounts start on the FREE tier. Paid membership is activated manually by an administrator after verification; there is no self-service billing. We may expire memberships past their paid period.</p>
        <p><strong className="dark:text-white text-slate-800">Acceptable use.</strong> Do not use DomainPulses to attack, overload, or probe systems you do not own or have permission to monitor. Intelligence features only read publicly available information.</p>
        <p><strong className="dark:text-white text-slate-800">Accuracy.</strong> Reputation and impersonation findings are advisory signals backed by evidence — they are not legal determinations. We never mark a domain malicious without verified engine evidence.</p>
        <p><strong className="dark:text-white text-slate-800">Availability.</strong> The service is provided "as is" without warranties. We aim for continuous operation but do not guarantee uninterrupted availability of checks or alert emails.</p>
        <p><strong className="dark:text-white text-slate-800">Contact.</strong> Questions about these terms: <a className="text-primary-500 hover:underline" href="mailto:support@domainpulses.com">support@domainpulses.com</a>.</p>
      </div>
    </div>
  );
}
