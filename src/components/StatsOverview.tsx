import { Activity, CheckCircle2, XCircle, Globe } from 'lucide-react';

interface StatsOverviewProps {
  total: number;
  up: number;
  down: number;
  unknown: number;
}

export function StatsOverview({ total, up, down, unknown }: StatsOverviewProps) {
  const stats = [
    {
      label: 'Total Domains',
      value: total,
      icon: Globe,
      color: 'text-primary-400',
      bg: 'bg-primary-500/10',
      ring: 'ring-primary-500/20',
    },
    {
      label: 'Reachable',
      value: up,
      icon: CheckCircle2,
      color: 'text-accent-400',
      bg: 'bg-accent-500/10',
      ring: 'ring-accent-500/20',
    },
    {
      label: 'Offline',
      value: down,
      icon: XCircle,
      color: 'text-error-400',
      bg: 'bg-error-500/10',
      ring: 'ring-error-500/20',
    },
    {
      label: 'Unknown',
      value: unknown,
      icon: Activity,
      color: 'text-warning-400',
      bg: 'bg-warning-500/10',
      ring: 'ring-warning-500/20',
    },
  ];

  return (
    <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
      {stats.map((stat) => {
        const Icon = stat.icon;
        return (
          <div
            key={stat.label}
            className={`relative overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/50 p-5 ring-1 ${stat.ring} backdrop-blur-sm transition-all hover:border-slate-700`}
          >
            <div className="flex items-center justify-between">
              <div className={`flex h-11 w-11 items-center justify-center rounded-xl ${stat.bg}`}>
                <Icon className={`h-5 w-5 ${stat.color}`} />
              </div>
              <span className="text-3xl font-bold text-white tabular-nums">{stat.value}</span>
            </div>
            <p className="mt-3 text-sm font-medium text-slate-400">{stat.label}</p>
          </div>
        );
      })}
    </div>
  );
}
