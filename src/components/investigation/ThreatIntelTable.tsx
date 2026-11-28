import React, { useState } from 'react';
import { ThreatIntelligenceIndicator } from '../../types/forensics';
import {
  Database,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  Info,
  HelpCircle,
  ExternalLink,
  Copy,
  Check,
  Shield,
  Clock
} from 'lucide-react';

interface ThreatIntelTableProps {
  indicators: ThreatIntelligenceIndicator[];
  onSelectCase?: (caseId: string) => void;
}

export const ThreatIntelTable: React.FC<ThreatIntelTableProps> = ({ indicators, onSelectCase }) => {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const getReputationBadge = (rep?: string) => {
    const r = (rep || 'Unknown').trim();
    if (r === 'Confirmed Malicious' || r === 'Malicious') {
      return (
        <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-rose-50 text-rose-700 border border-rose-200">
          <ShieldAlert className="w-3 h-3 text-rose-600" />
          Confirmed Malicious
        </span>
      );
    }
    if (r === 'Suspicious') {
      return (
        <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-amber-50 text-amber-700 border border-amber-200">
          <AlertTriangle className="w-3 h-3 text-amber-600" />
          Suspicious
        </span>
      );
    }
    if (r === 'Informational') {
      return (
        <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-sky-50 text-sky-700 border border-sky-200">
          <Info className="w-3 h-3 text-sky-600" />
          Informational
        </span>
      );
    }
    if (r === 'Benign Infrastructure' || r === 'Clean') {
      return (
        <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-emerald-50 text-emerald-700 border border-emerald-200">
          <CheckCircle2 className="w-3 h-3 text-emerald-600" />
          Benign Infrastructure
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-slate-100 text-slate-700 border border-slate-200">
        <HelpCircle className="w-3 h-3 text-slate-500" />
        Unknown
      </span>
    );
  };

  const getSeverityBadge = (sev?: string) => {
    const s = (sev || 'Medium').toLowerCase();
    if (s === 'critical') {
      return <span className="text-[10px] font-bold px-1.5 py-0.5 rounded bg-rose-100 text-rose-800 uppercase tracking-wider">Critical</span>;
    }
    if (s === 'high') {
      return <span className="text-[10px] font-bold px-1.5 py-0.5 rounded bg-orange-100 text-orange-800 uppercase tracking-wider">High</span>;
    }
    if (s === 'low') {
      return <span className="text-[10px] font-bold px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 uppercase tracking-wider">Low</span>;
    }
    return <span className="text-[10px] font-bold px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 uppercase tracking-wider">Medium</span>;
  };

  if (!indicators || indicators.length === 0) {
    return (
      <div className="rounded-2xl border border-slate-200 bg-white p-12 text-center shadow-xs">
        <Shield className="w-10 h-10 text-slate-300 mx-auto mb-3" />
        <h3 className="text-sm font-bold text-slate-900">No Indicators Found</h3>
        <p className="text-xs text-slate-500 mt-1">
          No threat intelligence indicators match the current filters or search query.
        </p>
      </div>
    );
  }

  return (
    <div className="rounded-2xl border border-slate-200 bg-white shadow-xs overflow-hidden space-y-0">
      <div className="p-4 sm:p-5 border-b border-slate-100 flex flex-col sm:flex-row sm:items-center justify-between gap-2 bg-slate-50/50">
        <div className="flex items-center gap-2.5">
          <div className="p-2 rounded-xl bg-blue-50 text-blue-600 border border-blue-100">
            <Database className="w-4 h-4" />
          </div>
          <div>
            <h2 className="text-sm font-bold text-slate-900">Active Threat Indicators ({indicators.length})</h2>
            <p className="text-[11px] text-slate-500">
              Correlated forensic telemetry and verified enterprise threat signals.
            </p>
          </div>
        </div>

        <span className="text-[11px] font-mono text-slate-400 bg-white px-2.5 py-1 rounded-lg border border-slate-200">
          Source: TRACE-X Intelligence Fabric
        </span>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50/80 text-[11px] font-bold uppercase tracking-wider text-slate-500 border-b border-slate-200/70">
            <tr>
              <th className="px-4 py-3.5">Indicator Value</th>
              <th className="px-4 py-3.5">Type</th>
              <th className="px-4 py-3.5">Reputation & Severity</th>
              <th className="px-4 py-3.5">Source & Case</th>
              <th className="px-4 py-3.5">Supporting Evidence</th>
              <th className="px-4 py-3.5">Observed</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 text-slate-700">
            {indicators.map((ind, idx) => {
              const rowKey = ind.id || `${ind.type}-${ind.indicator}-${idx}`;
              const isCopied = copiedId === rowKey;
              return (
                <tr key={rowKey} className="hover:bg-slate-50/70 transition-colors group">
                  {/* Indicator */}
                  <td className="px-4 py-3 font-mono font-medium text-slate-900 max-w-[240px]">
                    <div className="flex items-center gap-1.5">
                      <span className="truncate select-all" title={ind.indicator}>
                        {ind.indicator}
                      </span>
                      <button
                        onClick={() => handleCopy(ind.indicator, rowKey)}
                        className="opacity-0 group-hover:opacity-100 p-1 text-slate-400 hover:text-slate-600 transition-opacity"
                        title="Copy indicator"
                      >
                        {isCopied ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
                      </button>
                    </div>
                  </td>

                  {/* Type */}
                  <td className="px-4 py-3 whitespace-nowrap">
                    <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-800 font-mono text-[10px] font-bold border border-slate-200/60">
                      {ind.type}
                    </span>
                  </td>

                  {/* Reputation & Severity */}
                  <td className="px-4 py-3 whitespace-nowrap">
                    <div className="flex flex-col gap-1 items-start">
                      {getReputationBadge(ind.reputation)}
                      <div className="flex items-center gap-1.5 mt-0.5">
                        {getSeverityBadge(ind.severity)}
                        <span className="text-[10px] font-mono text-slate-400">
                          {ind.confidence ?? 85}% conf
                        </span>
                      </div>
                    </div>
                  </td>

                  {/* Source & Case Link */}
                  <td className="px-4 py-3 whitespace-nowrap">
                    <div className="flex flex-col gap-0.5">
                      <span className="text-[11px] font-medium text-slate-700 truncate max-w-[140px]" title={ind.source}>
                        {ind.source || 'Analyst Telemetry'}
                      </span>
                      {ind.caseId && ind.caseId !== 'MANUAL-TELEMETRY' ? (
                        <button
                          onClick={() => onSelectCase && onSelectCase(ind.caseId!)}
                          className="inline-flex items-center gap-1 text-[11px] font-mono font-bold text-blue-600 hover:text-blue-800 hover:underline cursor-pointer"
                        >
                          <span>{ind.caseId}</span>
                          <ExternalLink className="w-2.5 h-2.5" />
                        </button>
                      ) : (
                        <span className="text-[10px] font-mono text-slate-400">Global Intel</span>
                      )}
                    </div>
                  </td>

                  {/* Evidence / Details */}
                  <td className="px-4 py-3 max-w-[260px]">
                    <div className="text-[11px] text-slate-600 line-clamp-2" title={ind.evidence || ind.details}>
                      {ind.evidence || ind.details || <span className="text-slate-400 italic">No detailed notes recorded</span>}
                    </div>
                  </td>

                  {/* Observed Timestamps */}
                  <td className="px-4 py-3 whitespace-nowrap text-slate-500 font-mono text-[10px]">
                    <div className="flex items-center gap-1 text-slate-600">
                      <Clock className="w-3 h-3 text-slate-400" />
                      <span>{ind.lastObserved ? ind.lastObserved.split(' ')[0] : (ind.firstSeen || '2026-11-28')}</span>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
};
