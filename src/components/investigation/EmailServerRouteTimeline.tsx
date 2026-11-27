import React, { useState } from 'react';
import { InfrastructureHop, EmailServerRoute } from '../../types/forensics';
import {
  Server,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Info,
  MapPin,
  CheckCircle2,
  Copy,
  Check,
  ChevronDown,
  ChevronUp,
  Lock,
  Globe,
  Radio,
  Clock,
  ArrowRight,
  ExternalLink,
  Layers,
  Network
} from 'lucide-react';

interface EmailServerRouteTimelineProps {
  hops: InfrastructureHop[];
  serverRoute?: EmailServerRoute | null;
  activeHopIndex?: number;
  onSelectHop?: (index: number) => void;
}

export const EmailServerRouteTimeline: React.FC<EmailServerRouteTimelineProps> = ({
  hops,
  serverRoute,
  activeHopIndex,
  onSelectHop
}) => {
  const [expandedRawHopId, setExpandedRawHopId] = useState<number | null>(null);
  const [copiedIp, setCopiedIp] = useState<string | null>(null);
  const [copiedHeaderId, setCopiedHeaderId] = useState<number | null>(null);

  const handleCopyIp = (ip: string, e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard.writeText(ip);
    setCopiedIp(ip);
    setTimeout(() => setCopiedIp(null), 2000);
  };

  const handleCopyRawHeader = (text: string, id: number, e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard.writeText(text);
    setCopiedHeaderId(id);
    setTimeout(() => setCopiedHeaderId(null), 2000);
  };

  const totalHops = hops.length;
  const geolocatedCount = hops.filter((h) => h.coordinates && h.coordinates[0] !== 0).length;
  const privateCount = hops.filter((h) => h.isPrivate).length;

  const getRoleBadgeClasses = (category?: string) => {
    switch (category) {
      case 'origin_side':
        return 'bg-amber-50 text-amber-800 border-amber-300 ring-amber-200';
      case 'trusted_receiving':
        return 'bg-emerald-50 text-emerald-800 border-emerald-300 ring-emerald-200';
      case 'intermediate_relay':
      default:
        return 'bg-blue-50 text-blue-800 border-blue-300 ring-blue-200';
    }
  };

  const getRoleIcon = (category?: string) => {
    switch (category) {
      case 'origin_side':
        return <Radio className="w-3.5 h-3.5 text-amber-600" />;
      case 'trusted_receiving':
        return <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />;
      case 'intermediate_relay':
      default:
        return <Server className="w-3.5 h-3.5 text-blue-600" />;
    }
  };

  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm space-y-5">
      {/* Header & Metrics */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 pb-4">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Network className="w-4 h-4 text-blue-600" />
              <span>Email Delivery Server Route (Chronological Progression)</span>
            </h3>
            <span className="text-[11px] font-mono font-bold bg-blue-100 text-blue-700 px-2 py-0.5 rounded-full border border-blue-200">
              {totalHops} Chronological Hop{totalHops > 1 ? 's' : ''}
            </span>
          </div>
          <p className="text-xs text-slate-500 mt-0.5">
            Complete reconstructed transmission sequence from earliest sending-side server to final mailbox delivery.
          </p>
        </div>

        {/* Telemetry pill badges */}
        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-50 text-emerald-800 border border-emerald-200">
            <Globe className="w-3 h-3 text-emerald-600" />
            <span>{geolocatedCount} Geolocated</span>
          </span>
          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-100 text-slate-700 border border-slate-200">
            <Lock className="w-3 h-3 text-slate-500" />
            <span>{privateCount} Internal / Private</span>
          </span>
        </div>
      </div>

      {/* Explicit Route Disclaimer Callout */}
      <div className="rounded-xl bg-slate-50 border border-slate-200/80 p-3 text-xs text-slate-600 flex items-start gap-2.5">
        <Info className="w-4 h-4 text-blue-600 flex-shrink-0 mt-0.5" />
        <div className="space-y-0.5 leading-relaxed">
          <span className="font-semibold text-slate-800">Mail Transfer Protocol Progression Notice:</span>
          <p className="text-[11px] text-slate-600">
            {serverRoute?.routeDisclaimer ||
              'Connecting route lines visualize the reconstructed email delivery sequence between mail servers, NOT the physical path of network cables or underlying packet routing.'}
          </p>
        </div>
      </div>

      {/* Chronological Route Timeline Steps */}
      <div className="space-y-3 relative before:absolute before:inset-0 before:left-5 before:w-0.5 before:bg-slate-200 before:pointer-events-none">
        {hops.map((hop, idx) => {
          const hopNum = hop.hop_number ?? (idx + 1);
          const isSelected = activeHopIndex === idx;
          const isRawExpanded = expandedRawHopId === hopNum;
          const isGeolocated = Boolean(hop.coordinates && hop.coordinates[0] !== 0);
          const roleCategory = hop.role_category || (idx === 0 ? 'origin_side' : idx === totalHops - 1 ? 'trusted_receiving' : 'intermediate_relay');

          return (
            <div
              key={hop.id ?? `${hop.ip}-${idx}`}
              onClick={() => onSelectHop && onSelectHop(idx)}
              className={`relative ml-10 rounded-xl border transition-all cursor-pointer p-4 ${
                isSelected
                  ? 'border-blue-500 bg-blue-50/30 ring-2 ring-blue-100 shadow-sm'
                  : 'border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50/50'
              }`}
            >
              {/* Sequential Number Marker Icon on the line */}
              <div
                className={`absolute -left-10 top-4 -translate-x-1/2 w-7 h-7 rounded-full flex items-center justify-center font-mono font-bold text-xs shadow-xs border-2 ${
                  roleCategory === 'origin_side'
                    ? 'bg-amber-500 text-white border-white ring-2 ring-amber-200'
                    : roleCategory === 'trusted_receiving'
                    ? 'bg-emerald-500 text-white border-white ring-2 ring-emerald-200'
                    : 'bg-blue-600 text-white border-white ring-2 ring-blue-200'
                }`}
              >
                {hopNum}
              </div>

              {/* Hop Header: Step title, Trust Classification, Status Badge */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-100 pb-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-bold text-xs text-slate-900 flex items-center gap-1.5">
                    {getRoleIcon(roleCategory)}
                    <span>Hop #{hopNum}: {hop.step || `Relay Node ${hopNum}`}</span>
                  </span>

                  {/* Trust Classification Badge */}
                  <span
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-bold border ${getRoleBadgeClasses(
                      roleCategory
                    )}`}
                  >
                    <span>{hop.trust_classification || 'Mail Server Relay'}</span>
                  </span>

                  {/* Geolocated vs Private Badge */}
                  {isGeolocated ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-mono font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                      <MapPin className="w-3 h-3 text-emerald-600" />
                      <span>
                        {hop.city || hop.country} [{hop.coordinates![0].toFixed(2)}°, {hop.coordinates![1].toFixed(2)}°]
                      </span>
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-mono font-semibold bg-slate-100 text-slate-600 border border-slate-200">
                      <Lock className="w-3 h-3 text-slate-400" />
                      <span>{hop.geoip_status || (hop.isPrivate ? 'Non-Routable (Internal)' : 'Unresolved')}</span>
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <span
                    className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded-full ${
                      hop.status === 'malicious'
                        ? 'bg-red-100 text-red-700 border border-red-200'
                        : hop.status === 'suspicious'
                        ? 'bg-amber-100 text-amber-700 border border-amber-200'
                        : 'bg-emerald-100 text-emerald-700 border border-emerald-200'
                    }`}
                  >
                    {hop.status || 'Clean'}
                  </span>
                </div>
              </div>

              {/* Hop Details Grid */}
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 py-2.5 text-xs text-slate-600">
                {/* IP Address */}
                <div className="space-y-0.5">
                  <span className="text-[10px] uppercase font-bold text-slate-400 block">IP Address</span>
                  <div className="flex items-center gap-1.5">
                    <span className="font-mono font-bold text-slate-900 break-all">{hop.ip}</span>
                    <button
                      type="button"
                      onClick={(e) => handleCopyIp(hop.ip, e)}
                      title="Copy IP"
                      className="p-1 hover:bg-slate-100 rounded text-slate-400 hover:text-slate-600 transition-colors"
                    >
                      {copiedIp === hop.ip ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
                    </button>
                    {hop.ip_version && (
                      <span className="text-[9px] font-mono font-bold px-1.5 py-0.2 bg-slate-100 rounded border border-slate-200 text-slate-600">
                        {hop.ip_version}
                      </span>
                    )}
                  </div>
                </div>

                {/* Hostname / Server Name */}
                <div className="space-y-0.5">
                  <span className="text-[10px] uppercase font-bold text-slate-400 block">Server Hostname</span>
                  <span className="font-mono text-slate-800 block truncate" title={hop.hostname || hop.server_name || 'N/A'}>
                    {hop.hostname || hop.server_name || 'N/A'}
                  </span>
                </div>

                {/* Transport Protocol & Latency */}
                <div className="space-y-0.5">
                  <span className="text-[10px] uppercase font-bold text-slate-400 block">Protocol & Handoff</span>
                  <span className="font-mono text-slate-800">
                    {hop.protocol || 'SMTP'} • <span className="text-slate-500">{hop.latency || '+0ms'}</span>
                  </span>
                </div>

                {/* Timestamp */}
                <div className="space-y-0.5">
                  <span className="text-[10px] uppercase font-bold text-slate-400 block">Recorded Timestamp</span>
                  <span className="font-mono text-slate-700 text-[11px] block truncate" title={hop.timestamp || 'N/A'}>
                    {hop.timestamp || 'N/A'}
                  </span>
                </div>
              </div>

              {/* MTA Handoff Flow (from -> by) */}
              {(hop.mail_server_from || hop.mail_server_by) && (
                <div className="rounded-lg bg-slate-50 p-2 text-[11px] font-mono text-slate-700 flex flex-wrap items-center gap-2 border border-slate-200/60">
                  <span className="text-slate-400 font-bold uppercase text-[9px]">Handoff:</span>
                  <span className="text-slate-900 font-semibold">{hop.mail_server_from || 'Submission Client'}</span>
                  <ArrowRight className="w-3 h-3 text-slate-400" />
                  <span className="text-blue-700 font-semibold">{hop.mail_server_by || 'Receiving Relay'}</span>
                </div>
              )}

              {/* Role Explanation Narrative */}
              {hop.role_explanation && (
                <p className="text-[11px] text-slate-600 leading-relaxed pt-1 italic">
                  {hop.role_explanation}
                </p>
              )}

              {/* Expandable Raw Header Evidence */}
              {hop.raw_header && (
                <div className="pt-2 border-t border-slate-100">
                  <div className="flex items-center justify-between">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setExpandedRawHopId(isRawExpanded ? null : hopNum);
                      }}
                      className="inline-flex items-center gap-1 text-[11px] font-semibold text-blue-600 hover:text-blue-800 transition-colors"
                    >
                      {isRawExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      <span>{isRawExpanded ? 'Hide Raw Header Evidence' : 'Inspect Raw Received Header Evidence'}</span>
                    </button>

                    {isRawExpanded && (
                      <button
                        type="button"
                        onClick={(e) => handleCopyRawHeader(hop.raw_header!, hopNum, e)}
                        className="inline-flex items-center gap-1 text-[10px] font-semibold text-slate-500 hover:text-slate-800"
                      >
                        {copiedHeaderId === hopNum ? (
                          <>
                            <Check className="w-3 h-3 text-emerald-600" />
                            <span className="text-emerald-700">Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="w-3 h-3" />
                            <span>Copy Raw Header</span>
                          </>
                        )}
                      </button>
                    )}
                  </div>

                  {isRawExpanded && (
                    <div className="mt-2 rounded-lg bg-slate-900 p-3 text-[11px] font-mono text-slate-200 leading-relaxed overflow-x-auto whitespace-pre-wrap border border-slate-800 max-h-40 overflow-y-auto">
                      {hop.raw_header}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
