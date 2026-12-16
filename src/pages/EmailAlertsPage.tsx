import { EmailAlertsDashboard } from '@/components/EmailAlertsDashboard';

export function EmailAlertsPage({ initialIncidentRef = null }: { initialIncidentRef?: string | null }) {
  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
      <EmailAlertsDashboard adminMode={false} initialIncidentRef={initialIncidentRef} />
    </div>
  );
}
