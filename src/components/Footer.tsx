import { Link2, Mail, Shield, ExternalLink } from 'lucide-react';

export function Footer() {
  const year = new Date().getFullYear();
  return (
    <footer className="dark:border-slate-800 dark:bg-slate-900/60 border-t border-slate-200 bg-white/70">
      <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6 lg:px-8">
        <div className="grid grid-cols-2 gap-6 sm:grid-cols-3">
          <div>
            <h4 className="text-xs font-semibold uppercase tracking-wide dark:text-slate-500 text-slate-400">Product</h4>
            <ul className="mt-2 space-y-1.5 text-sm">
              <li><a href="#about" className="dark:text-slate-400 text-slate-600 hover:dark:text-white hover:text-slate-900">About Us</a></li>
              <li><a href="#tickets" className="dark:text-slate-400 text-slate-600 hover:dark:text-white hover:text-slate-900">Help &amp; Support</a></li>
            </ul>
          </div>
          <div>
            <h4 className="text-xs font-semibold uppercase tracking-wide dark:text-slate-500 text-slate-400">Company</h4>
            <ul className="mt-2 space-y-1.5 text-sm">
              <li><a href="#about" className="dark:text-slate-400 text-slate-600 hover:dark:text-white hover:text-slate-900">Contact Us</a></li>
              <li>
                <a href="mailto:info@domainpulses.com" className="inline-flex items-center gap-1 dark:text-slate-400 text-slate-600 hover:dark:text-white hover:text-slate-900">
                  <Mail className="h-3 w-3" /> info@domainpulses.com
                </a>
              </li>
            </ul>
          </div>
          <div className="col-span-2 sm:col-span-1">
            <h4 className="text-xs font-semibold uppercase tracking-wide dark:text-slate-500 text-slate-400">Legal</h4>
            <ul className="mt-2 space-y-1.5 text-sm">
              <li><a href="#privacy" className="dark:text-slate-400 text-slate-600 hover:dark:text-white hover:text-slate-900">Privacy Policy</a></li>
              <li><a href="#terms" className="dark:text-slate-400 text-slate-600 hover:dark:text-white hover:text-slate-900">Terms &amp; Conditions</a></li>
            </ul>
          </div>
        </div>
        <div className="mt-8 flex flex-col items-center justify-between gap-2 border-t dark:border-slate-800 border-slate-200 pt-4 text-xs dark:text-slate-500 text-slate-400 sm:flex-row">
          <span>&copy; {year} DomainPulses. All rights reserved.</span>
          <span className="inline-flex items-center gap-1">
            <Shield className="h-3 w-3" /> Monitoring the pulse of your domains
          </span>
        </div>
      </div>
    </footer>
  );
}
