import React from 'react';
import { Mail, ShieldAlert, AlertTriangle, AlertOctagon, TrendingUp, TrendingDown, ArrowRight } from 'lucide-react';

export type StatCardFilter = 'All' | 'Threats' | 'High Risk' | 'Critical';

interface StatCardsProps {
  analyzedCount?: number;
  mailboxCount?: number;
  manualUploadsCount?: number;
  threatsCount?: number;
  highRiskCount?: number;
  criticalCount?: number;
  suspiciousCount?: number;
  isRealtimeLive?: boolean;
  onCardClick?: (filter: StatCardFilter) => void;
}

export const StatCards: React.FC<StatCardsProps> = ({
  analyzedCount = 0,
  mailboxCount,
  manualUploadsCount,
  threatsCount = 0,
  highRiskCount = 0,
  criticalCount = 0,
  suspiciousCount,
  isRealtimeLive = false,
  onCardClick
}) => {
  const detectionRate = analyzedCount > 0 ? ((threatsCount / analyzedCount) * 100).toFixed(1) : '0.0';

  const cards: Array<{
    title: string;
    filter: StatCardFilter;
    value: number;
    subtext: string;
    trend: 'up' | 'down';
    icon: React.ComponentType<{ className?: string }>;
    iconBg: string;
    borderAccent: string;
    actionHint: string;
  }> = [
    {
      title: 'Emails Analyzed',
      filter: 'All',
      value: analyzedCount,
      subtext: mailboxCount !== undefined
        ? `${mailboxCount} Mailbox • ${manualUploadsCount ?? 0} Direct Uploads`
        : (isRealtimeLive ? 'Live database records' : 'Archived forensic cases'),
      trend: analyzedCount > 0 ? 'up' : 'down',
      icon: Mail,
      iconBg: 'bg-blue-50 text-blue-600 border-blue-200',
      borderAccent: 'border-l-4 border-l-blue-600 hover:border-l-blue-700',
      actionHint: 'View all investigations'
    },
    {
      title: 'Threats Detected',
      filter: 'Threats',
      value: threatsCount,
      subtext: suspiciousCount !== undefined
        ? `${detectionRate}% rate • ${suspiciousCount} in review`
        : `${detectionRate}% detection rate`,
      trend: threatsCount > 0 ? 'up' : 'down',
      icon: ShieldAlert,
      iconBg: 'bg-amber-50 text-amber-600 border-amber-200',
      borderAccent: 'border-l-4 border-l-amber-500 hover:border-l-amber-600',
      actionHint: 'View threat cases'
    },
    {
      title: 'High Risk',
      filter: 'High Risk',
      value: highRiskCount,
      subtext: highRiskCount > 0 ? 'Requires analyst triage' : 'No high risk backlog',
      trend: highRiskCount > 0 ? 'up' : 'down',
      icon: AlertTriangle,
      iconBg: 'bg-orange-50 text-orange-600 border-orange-200',
      borderAccent: 'border-l-4 border-l-orange-500 hover:border-l-orange-600',
      actionHint: 'Filter high risk'
    },
    {
      title: 'Critical',
      filter: 'Critical',
      value: criticalCount,
      subtext: criticalCount > 0 ? 'Immediate action triggered' : 'Zero active critical threats',
      trend: criticalCount > 0 ? 'up' : 'down',
      icon: AlertOctagon,
      iconBg: 'bg-red-50 text-red-600 border-red-200',
      borderAccent: 'border-l-4 border-l-red-600 hover:border-l-red-700',
      actionHint: 'Filter critical cases'
    },
  ];

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
      {cards.map((card, i) => {
        const Icon = card.icon;
        return (
          <div
            key={i}
            onClick={() => onCardClick && onCardClick(card.filter)}
            role={onCardClick ? 'button' : undefined}
            tabIndex={onCardClick ? 0 : undefined}
            onKeyDown={(e) => {
              if (onCardClick && (e.key === 'Enter' || e.key === ' ')) {
                e.preventDefault();
                onCardClick(card.filter);
              }
            }}
            aria-label={`${card.title}: ${card.value}. Click to filter.`}
            className={`rounded-xl border border-slate-200 bg-white p-5 shadow-xs transition-all hover:shadow-md cursor-pointer group ${card.borderAccent} focus:outline-none focus:ring-2 focus:ring-blue-500/20`}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider">{card.title}</span>
              <div className={`rounded-lg p-2 border ${card.iconBg} group-hover:scale-105 transition-transform`}>
                <Icon className="h-4 w-4" />
              </div>
            </div>

            <div className="mt-3 flex items-baseline justify-between gap-2">
              <span className="text-3xl font-extrabold text-slate-900 font-mono tracking-tight">{card.value}</span>
              {onCardClick && (
                <span className="text-[11px] font-semibold text-blue-600 opacity-0 group-hover:opacity-100 transition-opacity flex items-center gap-0.5">
                  {card.actionHint} <ArrowRight className="w-3 h-3" />
                </span>
              )}
            </div>

            <div className="mt-2 flex items-center gap-1.5 text-xs text-slate-500">
              {card.trend === 'up' && card.value > 0 ? (
                <TrendingUp className="h-3.5 w-3.5 text-red-500" />
              ) : (
                <TrendingDown className="h-3.5 w-3.5 text-emerald-500" />
              )}
              <span>{card.subtext}</span>
            </div>
          </div>
        );
      })}
    </div>
  );
};
