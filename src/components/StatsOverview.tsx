import { Activity, CheckCircle2, XCircle, Globe, Radar, PauseCircle } from 'lucide-react';

interface StatsOverviewProps {
  total: number;
  up: number;
  down: number;
  unknown: number;
  monitoring?: number;
  paused?: number;
}

export function StatsOverview({
  total,
  up,
  down,
  unknown,
  monitoring = 0,
  paused = 0,
}: StatsOverviewProps) {
  const stats = [
    {
      label: 'Total Domains',
      value: total,
      icon: Globe,
      color: 'text-primary-400',
      bg: 'bg-primary-500/10',
      ring: 'ring-primary-500/20',
      accent: 'from-primary-500/60',
      pulse: false,
    },
    {
      label: 'Reachable',
      value: up,
      icon: CheckCircle2,
      color: 'text-accent-400',
      bg: 'bg-accent-500/10',
      ring: 'ring-accent-500/20',
      accent: 'from-accent-500/60',
      pulse: false,
    },
    {
      label: 'Offline',
      value: down,
      icon: XCircle,
      color: 'text-error-400',
      bg: 'bg-error-500/10',
      ring: 'ring-error-500/20',
      accent: 'from-error-500/60',
      pulse: down > 0,
    },
    {
      label: 'Unknown',
      value: unknown,
      icon: Activity,
      color: 'text-warning-400',
      bg: 'bg-warning-500/10',
      ring: 'ring-warning-500/20',
      accent: 'from-warning-500/60',
      pulse: false,
    },
    {
      label: 'Monitoring',
      value: monitoring,
      icon: Radar,
      color: 'text-emerald-400',
      bg: 'bg-emerald-500/10',
      ring: 'ring-emerald-500/25',
      accent: 'from-emerald-400/70',
      pulse: monitoring > 0,
    },
    {
      label: 'Paused',
      value: paused,
      icon: PauseCircle,
      color: 'text-slate-300',
      bg: 'bg-slate-500/15',
      ring: 'ring-slate-500/25',
      accent: 'from-slate-400/50',
      pulse: false,
    },
  ];

  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
      {stats.map((stat) => {
        const Icon = stat.icon;
        return (
          <div
            key={stat.label}
            className={`group relative overflow-hidden rounded-2xl border border-slate-800/90 bg-slate-900/60 p-4 ring-1 ${stat.ring} backdrop-blur-md transition-all hover:-translate-y-0.5 hover:border-slate-700`}
          >
            <div className={`pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r ${stat.accent} to-transparent`} />
            <div className="flex items-center justify-between gap-2">
              <div className={`relative flex h-10 w-10 items-center justify-center rounded-xl ${stat.bg} ring-1 ${stat.ring}`}>
                <Icon className={`h-5 w-5 ${stat.color}`} />
                {stat.pulse && (
                  <span className={`absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full ${stat.color.replace('text-', 'bg-')} animate-pulse`} />
                )}
              </div>
              <span className="font-mono text-2xl font-bold text-white tabular-nums sm:text-3xl">
                {stat.value}
              </span>
            </div>
            <p className="mt-3 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              {stat.label}
            </p>
          </div>
        );
      })}
    </div>
  );
}
