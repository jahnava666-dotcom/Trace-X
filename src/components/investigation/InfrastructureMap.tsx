import React, { useState, useMemo, useRef, useEffect } from 'react';
import { InfrastructureHop, IpGeolocationResult, EmailIpExtractionResponse } from '../../types/forensics';
import {
  Server,
  ShieldAlert,
  Info,
  MapPin,
  Network,
  Globe,
  Search,
  RefreshCw,
  CheckCircle2,
  ArrowLeft,
  X,
  AlertTriangle,
  Compass,
  Cpu,
  Layers,
  Lock
} from 'lucide-react';
import { LeafletMap, GeoLocationItem } from '../common/LeafletMap';
import { apiClient } from '../../api/client';
import { EmailIpExtractionSection } from './EmailIpExtractionSection';
import { EmailServerRouteTimeline } from './EmailServerRouteTimeline';
import { EmailServerRoute } from '../../types/forensics';

export interface InfrastructureMapProps {
  hops: InfrastructureHop[];
  primaryInfrastructure: {
    ip: string;
    country: string;
    region: string;
    city: string;
    asn: string;
    isp: string;
    hosting: string;
    reverseDns: string;
    coordinates?: [number, number] | null;
    confidence?: number;
    privacyProtected?: boolean;
    privacyMessage?: string;
  };
  serverRoute?: EmailServerRoute | null;
  initialExtractionResult?: EmailIpExtractionResponse | null;
  rawHeaders?: string;
}

/**
 * Validates strictly formatted IPv4 or IPv6 address.
 */
export const isValidIpAddress = (input: string): boolean => {
  const trimmed = input.trim();
  // IPv4 regex (strict 0-255 octets)
  const ipv4Regex = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  if (ipv4Regex.test(trimmed)) return true;

  // IPv6 regex
  const ipv6Regex = /^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$/;
  return ipv6Regex.test(trimmed);
};

export const InfrastructureMap: React.FC<InfrastructureMapProps> = ({
  hops,
  primaryInfrastructure,
  serverRoute,
  initialExtractionResult,
  rawHeaders
}) => {
  // Dynamic hops state: initialized from case hops, updateable via EmailIpExtractionSection
  const [currentHops, setCurrentHops] = useState<InfrastructureHop[]>(hops);

  useEffect(() => {
    setCurrentHops(hops);
  }, [hops]);

  // Map Operation Modes:
  // 'email_investigation': Display all hops in current email investigation
  // 'manual_lookup': Display solely the newly queried IP (hiding old investigation nodes)
  const [mapMode, setMapMode] = useState<'email_investigation' | 'manual_lookup'>('email_investigation');

  // Investigation Mode State
  const [activeHopIndex, setActiveHopIndex] = useState<number>(0);
  const [mapViewMode, setMapViewMode] = useState<'osm' | 'svg'>('osm');

  // Manual IP Query State
  const [customIpInput, setCustomIpInput] = useState<string>('');
  const [isQueryingIp, setIsQueryingIp] = useState<boolean>(false);
  const [manualLookupResult, setManualLookupResult] = useState<IpGeolocationResult | null>(null);
  const [queryError, setQueryError] = useState<string | null>(null);
  const [querySuccessMessage, setQuerySuccessMessage] = useState<string | null>(null);

  // Concurrency & Stale Response Guard (Prevents older async responses from overwriting newer searches)
  const searchSeqRef = useRef<number>(0);
  const abortControllerRef = useRef<AbortController | null>(null);

  // Selected Hop for Email Investigation Mode
  const selectedEmailHop = currentHops[activeHopIndex] || currentHops[0] || {
    id: 1,
    step: 'Node 1',
    label: 'Primary MTA',
    ip: primaryInfrastructure.ip,
    country: primaryInfrastructure.country,
    region: primaryInfrastructure.region,
    asn: primaryInfrastructure.asn,
    isp: primaryInfrastructure.isp,
    hostingType: primaryInfrastructure.hosting as any,
    status: 'suspicious',
    timestamp: '10:32:00 UTC',
    latency: '+0ms',
    coordinates: primaryInfrastructure.coordinates || null,
    confidence: primaryInfrastructure.confidence || 85
  };

  const isPrivacyProtected = useMemo(() => {
    return Boolean(
      primaryInfrastructure?.privacyProtected ||
      initialExtractionResult?.sender_privacy?.is_hidden ||
      primaryInfrastructure?.ip === 'Original sender IP unavailable'
    );
  }, [primaryInfrastructure, initialExtractionResult]);

  // Convert email investigation hops into normalized GeoLocationItem list
  const emailMapLocations: GeoLocationItem[] = useMemo(() => {
    return currentHops.map((h, idx) => ({
      id: h.id ?? idx,
      label: h.label,
      ip: h.ip,
      country: h.country,
      region: h.region,
      city: h.city || h.region,
      asn: h.asn,
      isp: h.isp,
      hostingType: h.hostingType,
      status: h.status,
      coordinates: h.coordinates,
      confidence: h.confidence || 85,
      timestamp: h.timestamp,
      latency: h.latency,
      step: h.step,
      isPrimary: !isPrivacyProtected && (h.ip === primaryInfrastructure.ip || idx === 0),
      isPrivate: h.isPrivate,
      hop_number: h.hop_number ?? (idx + 1),
      role_category: h.role_category,
      trust_classification: h.trust_classification,
      protocol: h.protocol,
      server_name: h.server_name,
      hostname: h.hostname,
      role_explanation: h.role_explanation,
      raw_header: h.raw_header
    }));
  }, [currentHops, primaryInfrastructure, isPrivacyProtected]);

  // Primary location for email investigation
  const primaryMapLocation: GeoLocationItem = useMemo(() => ({
    id: 'primary',
    label: isPrivacyProtected ? 'Original Sender IP Unavailable' : 'Primary Infrastructure Node',
    ip: primaryInfrastructure.ip,
    country: primaryInfrastructure.country,
    region: primaryInfrastructure.region,
    city: primaryInfrastructure.city,
    asn: primaryInfrastructure.asn,
    isp: primaryInfrastructure.isp,
    hostingType: primaryInfrastructure.hosting,
    status: isPrivacyProtected ? 'clean' : 'malicious',
    coordinates: isPrivacyProtected ? null : (primaryInfrastructure.coordinates || null),
    confidence: isPrivacyProtected ? 0 : (primaryInfrastructure.confidence || 88),
    isPrimary: !isPrivacyProtected
  }), [primaryInfrastructure, isPrivacyProtected]);

  // Normalized GeoLocationItem for Manual IP Lookup Mode
  const manualMapLocation: GeoLocationItem | null = useMemo(() => {
    if (!manualLookupResult) return null;
    return {
      id: `manual-${manualLookupResult.ip}`,
      label: `Lookup: ${manualLookupResult.ip}`,
      ip: manualLookupResult.ip,
      country: manualLookupResult.country,
      region: manualLookupResult.region,
      city: manualLookupResult.city,
      asn: manualLookupResult.asn || 'Unregistered ASN',
      isp: manualLookupResult.isp || 'Public IP Provider',
      hostingType: manualLookupResult.hostingType || 'ISP Infrastructure',
      status: manualLookupResult.status || (manualLookupResult.isPrivate ? 'clean' : 'suspicious'),
      coordinates: manualLookupResult.coordinates || null,
      confidence: manualLookupResult.confidence ?? (manualLookupResult.coordinates ? 92 : 0),
      timestamp: manualLookupResult.lookupTimestamp || 'Live Query',
      latency: '+0ms',
      step: 'Direct Query',
      isPrimary: true,
      isPrivate: manualLookupResult.isPrivate,
      note: manualLookupResult.note
    };
  }, [manualLookupResult]);

  // Active Locations for Leaflet Map
  const activeDisplayLocations: GeoLocationItem[] = useMemo(() => {
    if (mapMode === 'manual_lookup' && manualMapLocation) {
      return [manualMapLocation];
    }
    return emailMapLocations;
  }, [mapMode, manualMapLocation, emailMapLocations]);

  // Handler for querying any IP via FastAPI Backend
  const handleLookupIp = async (ipToLookup?: string) => {
    const rawTarget = (ipToLookup || customIpInput).trim();
    if (!rawTarget) {
      setQueryError('Please enter an IP address to query.');
      setQuerySuccessMessage(null);
      return;
    }

    if (!isValidIpAddress(rawTarget)) {
      setQueryError(`Invalid IP address format: "${rawTarget}". Please enter a valid IPv4 or IPv6 address (e.g. 8.8.8.8).`);
      setQuerySuccessMessage(null);
      return;
    }

    const currentSeq = ++searchSeqRef.current;
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }
    const abortCtrl = new AbortController();
    abortControllerRef.current = abortCtrl;

    setIsQueryingIp(true);
    setQueryError(null);
    setQuerySuccessMessage(null);
    // TASK 6: Clear previous manual lookup marker before starting new query
    setManualLookupResult(null);
    setMapMode('manual_lookup');

    try {
      const geoResult = await apiClient.getGeolocation(rawTarget, abortCtrl.signal);

      if (currentSeq !== searchSeqRef.current) {
        return;
      }

      setManualLookupResult(geoResult);
      setCustomIpInput(rawTarget);
      setMapMode('manual_lookup');

      if (geoResult.isPrivate) {
        setQuerySuccessMessage(
          `Identified as ${geoResult.country}. Non-routable address (no public geographical coordinates).`
        );
      } else if (geoResult.has_provider_disagreement) {
        setQuerySuccessMessage(
          `Geolocated ${geoResult.ip} with provider divergence. Check telemetry panel for registry details.`
        );
      } else {
        const providerName = geoResult.provider || 'FastAPI GeoIP Engine';
        setQuerySuccessMessage(
          `Successfully geolocated ${geoResult.ip} via ${providerName} (${geoResult.city}, ${geoResult.country}).`
        );
      }
    } catch (err: any) {
      if (err.name === 'AbortError') {
        return;
      }
      if (currentSeq !== searchSeqRef.current) {
        return;
      }
      console.error('[TRACE-X] Live IP Geolocation Error:', err);
      setQueryError(err?.message || `Failed to geolocate IP "${rawTarget}". Backend service unavailable.`);
    } finally {
      if (currentSeq === searchSeqRef.current) {
        setIsQueryingIp(false);
      }
    }
  };

  // Switch back to Email Investigation Mode
  const handleReturnToInvestigation = () => {
    setMapMode('email_investigation');
    setQuerySuccessMessage(null);
    setQueryError(null);
  };

  // Handler when newly extracted hops arrive from EmailIpExtractionSection
  const handleExtractedHops = (newHops: InfrastructureHop[], _originIp?: string) => {
    if (newHops && newHops.length > 0) {
      setCurrentHops(newHops);
      setActiveHopIndex(0);
      setMapMode('email_investigation');
    }
  };

  // Handler when analyst clicks "Plot on Map" from candidate list
  const handlePlotCandidateIp = (ip: string) => {
    const hopIdx = currentHops.findIndex((h) => h.ip === ip);
    if (hopIdx !== -1) {
      setMapMode('email_investigation');
      setActiveHopIndex(hopIdx);
    } else {
      handleLookupIp(ip);
    }
  };

  // Helper for SVG Schematic View
  const hopCount = currentHops.length;
  const getNodeX = (idx: number) => {
    if (hopCount <= 1) return 400;
    return Math.round(100 + (idx * (600 / (hopCount - 1))));
  };
  const getNodeY = (idx: number) => {
    const yVals = [120, 105, 95, 115, 110];
    return yVals[idx % yVals.length];
  };

  return (
    <div className="space-y-6">
      {/* Header with Title and Mode Switcher */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-base font-bold text-slate-900">Email Origin & Geolocation Intelligence</h2>
            {mapMode === 'manual_lookup' ? (
              <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-blue-100 text-blue-700 border border-blue-200 animate-pulse">
                <Compass className="w-3 h-3" />
                <span>Manual IP Lookup Mode</span>
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-slate-100 text-slate-700 border border-slate-200">
                <Network className="w-3 h-3 text-blue-600" />
                <span>Email Investigation Mode</span>
              </span>
            )}
          </div>
          <p className="text-xs text-slate-500 mt-0.5">
            {mapMode === 'manual_lookup'
              ? `Ad-hoc intelligence lookup for ${manualLookupResult?.ip || 'queried IP'}. Old investigation hops hidden.`
              : `Geographic geolocation and Autonomous System Network (ASN) tracing of ${currentHops.length} intermediate hops via OpenStreetMap.`}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {mapMode === 'manual_lookup' && (
            <button
              type="button"
              onClick={handleReturnToInvestigation}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold shadow-xs transition-all cursor-pointer"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Return to Email Investigation ({currentHops.length} Hops)</span>
            </button>
          )}

          {/* View Mode Toggle: Interactive Leaflet/OpenStreetMap vs SVG Transit Topology */}
          <div className="flex items-center bg-slate-100 p-0.5 rounded-xl border border-slate-200 text-xs">
            <button
              type="button"
              onClick={() => setMapViewMode('osm')}
              className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-lg font-semibold transition-all cursor-pointer ${
                mapViewMode === 'osm'
                  ? 'bg-white text-blue-700 shadow-xs border border-slate-200/60'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Globe className="w-3.5 h-3.5 text-blue-600" />
              <span>OpenStreetMap</span>
            </button>
            <button
              type="button"
              onClick={() => setMapViewMode('svg')}
              className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-lg font-semibold transition-all cursor-pointer ${
                mapViewMode === 'svg'
                  ? 'bg-white text-blue-700 shadow-xs border border-slate-200/60'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Network className="w-3.5 h-3.5 text-slate-500" />
              <span>Transit Topology</span>
            </button>
          </div>

          <div className="inline-flex items-center gap-1.5 text-[11px] font-mono font-medium text-slate-500 bg-white border border-slate-200 px-2.5 py-1 rounded-lg">
            <Network className="w-3.5 h-3.5 text-blue-600" />
            <span>{mapMode === 'manual_lookup' ? '1 Queried IP Active' : `${currentHops.length} Network Hops Recorded`}</span>
          </div>
        </div>
      </div>

      {/* Sender Webmail Privacy Banner */}
      {isPrivacyProtected && mapMode === 'email_investigation' && (
        <div className="rounded-xl border border-purple-200 bg-purple-50/95 p-3.5 text-xs text-purple-950 space-y-1.5 shadow-2xs">
          <div className="flex items-center gap-2 font-bold text-purple-900">
            <Lock className="w-4 h-4 text-purple-600 flex-shrink-0" />
            <span>Original sender IP unavailable — email provider privacy protection.</span>
          </div>
          <p className="text-[11px] text-purple-900/90 leading-relaxed">
            {primaryInfrastructure.privacyMessage ||
              "This email was sent via consumer/enterprise webmail (e.g. Gmail / Google Workspace). In compliance with user privacy protections, the originating client device IP address (such as a residential or mobile ISP in India) is deliberately omitted from headers. Intermediate hops displayed on the map represent multi-tenant cloud mail transfer agents (MTAs), not the author's physical device."}
          </p>
        </div>
      )}

      {/* Main Grid: Visual Map Panel + Hop Route + Side Infrastructure Specs */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Map & Route Visualization */}
        <div className="lg:col-span-8 space-y-4">
          {mapViewMode === 'osm' ? (
            /* Leaflet + OpenStreetMap View */
            <LeafletMap
              locations={activeDisplayLocations}
              primaryLocation={mapMode === 'manual_lookup' ? (manualMapLocation || undefined) : primaryMapLocation}
              selectedId={
                mapMode === 'manual_lookup'
                  ? manualMapLocation?.id
                  : (currentHops[activeHopIndex]?.id ?? activeHopIndex)
              }
              onSelectLocation={(_loc, idx) => {
                if (mapMode === 'email_investigation') {
                  setActiveHopIndex(idx);
                }
              }}
              height="380px"
              showRoutePolylines={mapMode === 'email_investigation'}
              initialTileProvider="osm"
              allowTileToggle={true}
              onFallbackToSvg={() => setMapViewMode('svg')}
              isLoading={mapMode === 'manual_lookup' && isQueryingIp}
              error={mapMode === 'manual_lookup' ? queryError : null}
            />
          ) : (
            /* Fallback SVG Transit Schematic Layout */
            <div className="relative rounded-2xl border border-slate-200 bg-slate-900 p-6 shadow-sm overflow-hidden text-white min-h-[380px] flex flex-col justify-between">
              <div className="absolute inset-0 opacity-10 pointer-events-none bg-[radial-gradient(#3b82f6_1px,transparent_1px)] [background-size:16px_16px]"></div>

              <div className="relative z-10 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="flex h-2.5 w-2.5 rounded-full bg-red-500 animate-ping"></span>
                  <span className="text-xs font-mono font-bold tracking-wider uppercase text-slate-300">
                    BGP Relay Topology (Schematic View)
                  </span>
                </div>
                <span className="text-[11px] font-mono text-slate-400">
                  {mapMode === 'manual_lookup' && manualLookupResult?.coordinates
                    ? `Lat: ${manualLookupResult.coordinates[0]}° N • Lon: ${manualLookupResult.coordinates[1]}° E`
                    : primaryInfrastructure.coordinates
                    ? `Lat: ${primaryInfrastructure.coordinates[0]}° N • Lon: ${primaryInfrastructure.coordinates[1]}° E`
                    : 'Private / Non-Routable Subnet'}
                </span>
              </div>

              {/* SVG Stylized Map Layout */}
              <div className="relative z-10 my-6 py-4 flex items-center justify-center">
                {mapMode === 'manual_lookup' ? (
                  <div className="text-center space-y-3 py-6">
                    <div className="mx-auto w-12 h-12 rounded-2xl bg-blue-500/10 border border-blue-500/20 flex items-center justify-center text-blue-400">
                      <Compass className="w-6 h-6" />
                    </div>
                    <h3 className="text-sm font-bold text-white font-mono">{manualLookupResult?.ip}</h3>
                    <p className="text-xs text-slate-300 max-w-sm mx-auto">
                      {manualLookupResult?.isPrivate
                        ? `${manualLookupResult.country}: Non-routable private address without multi-hop BGP transit.`
                        : `${manualLookupResult?.city}, ${manualLookupResult?.country} • ${manualLookupResult?.asn}`}
                    </p>
                  </div>
                ) : (
                  <svg className="w-full h-44 text-slate-700" viewBox="0 0 800 240" fill="none">
                    <path
                      d="M100 80 Q 150 40, 240 60 T 380 90 T 520 60 T 680 100"
                      stroke="#334155"
                      strokeWidth="1.5"
                      strokeDasharray="4 4"
                    />
                    <path
                      d="M80 140 Q 200 130, 320 160 T 500 140 T 720 150"
                      stroke="#1e293b"
                      strokeWidth="1.5"
                    />

                    {/* Animated Connection Beams between hops */}
                    {currentHops.map((hop, idx) => {
                      if (idx === currentHops.length - 1) return null;
                      const x1 = getNodeX(idx);
                      const y1 = getNodeY(idx);
                      const x2 = getNodeX(idx + 1);
                      const y2 = getNodeY(idx + 1);
                      const midX = (x1 + x2) / 2;
                      const midY = Math.min(y1, y2) - 30;
                      const isMalicious = hop.status === 'malicious' || currentHops[idx + 1]?.status === 'malicious';
                      const isSuspicious = hop.status === 'suspicious' || currentHops[idx + 1]?.status === 'suspicious';
                      const strokeColor = isMalicious ? '#ef4444' : isSuspicious ? '#f59e0b' : '#3b82f6';
                      return (
                        <path
                          key={`beam-${idx}`}
                          d={`M ${x1} ${y1} Q ${midX} ${midY} ${x2} ${y2}`}
                          stroke={strokeColor}
                          strokeWidth={isMalicious ? '3' : '2.5'}
                          strokeDasharray={isMalicious ? undefined : '6 4'}
                          className={isMalicious ? 'opacity-90' : 'opacity-70'}
                        />
                      );
                    })}

                    {/* Dynamic Hop Markers */}
                    {currentHops.map((hop, idx) => {
                      const cx = getNodeX(idx);
                      const cy = getNodeY(idx);
                      const isSelected = idx === activeHopIndex;
                      const isMalicious = hop.status === 'malicious';
                      const isSuspicious = hop.status === 'suspicious';
                      const fillColor = isMalicious ? '#dc2626' : isSuspicious ? '#f59e0b' : '#3b82f6';
                      const textColor = isMalicious ? '#f87171' : isSuspicious ? '#fbbf24' : '#94a3b8';
                      return (
                        <g key={hop.id || idx} className="cursor-pointer" onClick={() => setActiveHopIndex(idx)}>
                          {isMalicious && (
                            <circle cx={cx} cy={cy} r="14" fill="#ef4444" opacity="0.3" className="animate-ping-slow" />
                          )}
                          <circle
                            cx={cx}
                            cy={cy}
                            r={isSelected ? '9' : '7'}
                            fill={fillColor}
                            stroke={isSelected ? '#ffffff' : undefined}
                            strokeWidth={isSelected ? '2' : undefined}
                          />
                          <text
                            x={cx}
                            y={cy + (idx % 2 === 0 ? 24 : -14)}
                            textAnchor="middle"
                            fill={textColor}
                            fontWeight={isMalicious || isSelected ? 'bold' : 'normal'}
                            fontSize="11"
                            fontFamily="monospace"
                          >
                            {hop.label} {isMalicious ? '[Flagged]' : ''}
                          </text>
                        </g>
                      );
                    })}
                  </svg>
                )}
              </div>

              <div className="relative z-10 flex items-center justify-between text-[11px] text-slate-400 border-t border-slate-800 pt-3">
                <span>
                  {mapMode === 'manual_lookup'
                    ? 'Isolated manual IP query active. Old hops hidden.'
                    : 'Interactive Nodes: Click any point to view forensic node telemetry.'}
                </span>
                <span className="text-amber-400 font-mono">
                  Selected: {mapMode === 'manual_lookup' ? manualLookupResult?.ip : selectedEmailHop.label}
                </span>
              </div>
            </div>
          )}

          {/* Hop Chain Flow Badges OR Manual Mode Alert + Quick Query Bar */}
          <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm space-y-3">
            {mapMode === 'manual_lookup' ? (
              /* Manual Mode Status Bar */
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-2.5 rounded-lg bg-blue-50/80 border border-blue-200">
                <div className="flex items-center gap-2">
                  <div className="w-2 h-2 rounded-full bg-blue-600 animate-ping"></div>
                  <span className="text-xs font-semibold text-blue-900">
                    Inspecting Manual Query: <span className="font-mono font-bold">{manualLookupResult?.ip}</span>
                  </span>
                  <span className="text-[11px] text-blue-700">
                    ({manualLookupResult?.city}, {manualLookupResult?.country})
                  </span>
                </div>
                <button
                  type="button"
                  onClick={handleReturnToInvestigation}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-white text-blue-700 text-xs font-semibold border border-blue-200 hover:bg-blue-50 shadow-2xs transition-all cursor-pointer self-start sm:self-auto"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  <span>Restore Email Hop Chain</span>
                </button>
              </div>
            ) : (
              /* Investigation Hop Sequence */
              <>
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
                    Server Hop Chain Sequence
                  </div>
                  <span className="text-[11px] text-slate-500 font-medium">
                    Click any hop to center map & inspect details
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {currentHops.map((hop, idx) => {
                    const isSelected = idx === activeHopIndex;
                    const isMalicious = hop.status === 'malicious';
                    const isSuspicious = hop.status === 'suspicious';

                    return (
                      <React.Fragment key={hop.id ?? idx}>
                        <button
                          type="button"
                          onClick={() => setActiveHopIndex(idx)}
                          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                            isSelected
                              ? 'bg-blue-600 text-white shadow-sm ring-2 ring-blue-200'
                              : isMalicious
                              ? 'bg-red-50 text-red-700 border border-red-200 hover:bg-red-100'
                              : isSuspicious
                              ? 'bg-amber-50 text-amber-700 border border-amber-200 hover:bg-amber-100'
                              : 'bg-slate-50 text-slate-700 border border-slate-200 hover:bg-slate-100'
                          }`}
                        >
                          <Server className="w-3.5 h-3.5" />
                          <span>{hop.label}</span>
                        </button>

                        {idx < currentHops.length - 1 && (
                          <span className="text-slate-400 font-bold text-xs">↓</span>
                        )}
                      </React.Fragment>
                    );
                  })}
                </div>
              </>
            )}

            {/* Quick Live Geolocation Query Input */}
            <div className="pt-2 border-t border-slate-100 space-y-2">
              <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
                <div className="relative flex-1">
                  <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
                  <input
                    type="text"
                    placeholder="Enter any IPv4 or IPv6 address (e.g. 8.8.8.8, 1.1.1.1)..."
                    value={customIpInput}
                    onChange={(e) => {
                      setCustomIpInput(e.target.value);
                      if (queryError) setQueryError(null);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') handleLookupIp();
                    }}
                    className="w-full pl-8.5 pr-8 py-1.5 text-xs rounded-lg border border-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 font-mono"
                  />
                  {customIpInput && (
                    <button
                      type="button"
                      onClick={() => setCustomIpInput('')}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 p-0.5 text-slate-400 hover:text-slate-600 rounded"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleLookupIp()}
                    disabled={isQueryingIp || !customIpInput.trim()}
                    className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 text-white text-xs font-semibold hover:bg-slate-800 disabled:opacity-50 transition-all cursor-pointer"
                  >
                    {isQueryingIp ? (
                      <>
                        <RefreshCw className="w-3.5 h-3.5 animate-spin text-blue-400" />
                        <span>Querying...</span>
                      </>
                    ) : (
                      <>
                        <Globe className="w-3.5 h-3.5 text-blue-400" />
                        <span>Query Geolocation</span>
                      </>
                    )}
                  </button>

                  {mapMode === 'manual_lookup' && (
                    <button
                      type="button"
                      onClick={handleReturnToInvestigation}
                      className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 text-xs font-medium cursor-pointer"
                      title="Clear manual search and return to investigation hops"
                    >
                      Clear
                    </button>
                  )}
                </div>
              </div>

              {/* Feedback messages */}
              {querySuccessMessage && (
                <div className="flex items-center justify-between text-[11px] text-emerald-800 bg-emerald-50 p-2.5 rounded-lg border border-emerald-200">
                  <div className="flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 flex-shrink-0" />
                    <span>{querySuccessMessage}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setQuerySuccessMessage(null)}
                    className="text-emerald-700 hover:text-emerald-900 text-xs font-bold px-1"
                  >
                    ×
                  </button>
                </div>
              )}

              {queryError && (
                <div className="flex items-center justify-between text-[11px] text-red-700 bg-red-50 p-2.5 rounded-lg border border-red-200">
                  <div className="flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 text-red-600 flex-shrink-0" />
                    <span>{queryError}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setQueryError(null)}
                    className="text-red-700 hover:text-red-900 text-xs font-bold px-1"
                  >
                    ×
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Right: Side Infrastructure Details Panel (Node Telemetry) */}
        <div className="lg:col-span-4 space-y-4">
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <MapPin className="w-4 h-4 text-red-500" />
                <span>
                  {mapMode === 'manual_lookup' ? 'Manual IP Telemetry' : 'Node Telemetry'}
                </span>
              </h3>
              <span
                className={`text-[10px] font-bold px-2 py-0.5 rounded-full uppercase ${
                  mapMode === 'manual_lookup'
                    ? manualLookupResult?.isPrivate
                      ? 'bg-amber-100 text-amber-700 border border-amber-200'
                      : manualLookupResult?.status === 'malicious'
                      ? 'bg-red-100 text-red-700 border border-red-200'
                      : 'bg-emerald-100 text-emerald-700 border border-emerald-200'
                    : selectedEmailHop.status === 'malicious'
                    ? 'bg-red-100 text-red-700 border border-red-200'
                    : selectedEmailHop.status === 'suspicious'
                    ? 'bg-amber-100 text-amber-700 border border-amber-200'
                    : 'bg-emerald-100 text-emerald-700 border border-emerald-200'
                }`}
              >
                {mapMode === 'manual_lookup'
                  ? manualLookupResult?.isPrivate
                    ? 'Non-Routable'
                    : manualLookupResult?.status || 'Active'
                  : selectedEmailHop.status}
              </span>
            </div>

            {/* Telemetry Fields */}
            {mapMode === 'manual_lookup' && isQueryingIp ? (
              <div className="py-8 text-center space-y-3">
                <RefreshCw className="w-6 h-6 text-blue-600 animate-spin mx-auto" />
                <p className="text-xs font-semibold text-slate-700">
                  Resolving IP Geolocation & ASN Routing...
                </p>
                <p className="text-[11px] text-slate-400">
                  Querying primary (IPinfo) and secondary (ipapi) registries
                </p>
              </div>
            ) : mapMode === 'manual_lookup' && manualLookupResult ? (
              <div className="space-y-2.5 text-xs">
                {/* 1. Requested vs Resolved IP */}
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">Requested IP</span>
                  <span className="font-mono font-bold text-slate-900">
                    {manualLookupResult.requested_ip || manualLookupResult.ip}
                  </span>
                </div>

                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">Resolved IP</span>
                  <div className="flex items-center gap-1.5">
                    <span className="font-mono font-bold text-blue-700">
                      {manualLookupResult.resolved_ip || manualLookupResult.ip}
                    </span>
                    <button
                      type="button"
                      onClick={() => handleLookupIp(manualLookupResult.ip)}
                      disabled={isQueryingIp}
                      title="Re-query this IP"
                      className="p-1 rounded text-slate-400 hover:text-blue-600 hover:bg-slate-100 transition-colors"
                    >
                      <RefreshCw className={`w-3 h-3 ${isQueryingIp ? 'animate-spin' : ''}`} />
                    </button>
                  </div>
                </div>

                {/* 2. Country & Country Code */}
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">Country</span>
                  <span className="font-bold text-slate-800">
                    {manualLookupResult.country}{' '}
                    {manualLookupResult.country_code ? (
                      <span className="font-mono text-slate-500 font-normal">
                        [{manualLookupResult.country_code}]
                      </span>
                    ) : null}
                  </span>
                </div>

                {/* 3. Estimated City & Region */}
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">City & Region</span>
                  <span className="font-medium text-slate-800 text-right max-w-[190px] truncate">
                    {[manualLookupResult.city, manualLookupResult.region].filter(Boolean).join(', ') || 'Unresolved'}
                  </span>
                </div>

                {/* 4. ISP & Organization */}
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">ISP / Organization</span>
                  <span className="font-medium text-slate-800 text-right max-w-[170px] truncate">
                    {manualLookupResult.isp || 'N/A'}
                  </span>
                </div>

                {/* 5. ASN */}
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">ASN</span>
                  <span className="font-mono font-medium text-slate-800 text-right max-w-[170px] truncate">
                    {manualLookupResult.asn || 'N/A'}
                  </span>
                </div>

                {/* 6. Coordinates */}
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">Coordinates</span>
                  <span className="font-mono text-slate-800 font-semibold">
                    {manualLookupResult.coordinates
                      ? `${manualLookupResult.coordinates[0].toFixed(4)}° N, ${manualLookupResult.coordinates[1].toFixed(4)}° E`
                      : 'None (Private / Non-Routable)'}
                  </span>
                </div>

                {/* 7. Result Source & Provenance */}
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">Result Source</span>
                  <span
                    className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                      manualLookupResult.provenance?.provenance_type === 'live_provider'
                        ? 'bg-emerald-100 text-emerald-800 border border-emerald-200'
                        : manualLookupResult.provenance?.provenance_type === 'cache'
                        ? 'bg-indigo-100 text-indigo-800 border border-indigo-200'
                        : manualLookupResult.provenance?.provenance_type === 'curated_database'
                        ? 'bg-amber-100 text-amber-800 border border-amber-200'
                        : 'bg-slate-100 text-slate-700 border border-slate-200'
                    }`}
                  >
                    {manualLookupResult.provenance?.provenance_type === 'live_provider'
                      ? 'Live Provider'
                      : manualLookupResult.provenance?.provenance_type === 'cache'
                      ? 'In-Memory Cache (TTL Active)'
                      : manualLookupResult.provenance?.provenance_type === 'curated_database'
                      ? 'Curated Offline DB'
                      : manualLookupResult.isPrivate
                      ? 'RFC Non-Routable'
                      : 'Unresolved'}
                  </span>
                </div>

                {/* 8. Provider Name */}
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">Upstream Provider</span>
                  <span className="font-mono text-[11px] text-slate-600 text-right max-w-[170px] truncate">
                    {manualLookupResult.provider || 'FastAPI GeoIP Engine'}
                  </span>
                </div>

                {/* 9. Lookup Timestamp */}
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">Lookup Timestamp</span>
                  <span className="font-mono text-slate-500 text-[11px]">
                    {manualLookupResult.lookupTimestamp || 'Just now'}
                  </span>
                </div>

                {/* 10. Geo Confidence */}
                <div className="flex justify-between py-1">
                  <span className="text-slate-400">Confidence</span>
                  <span className="font-mono font-bold text-slate-800">
                    {manualLookupResult.confidence ?? 0}%
                    {manualLookupResult.has_provider_disagreement && (
                      <span className="text-amber-600 font-sans text-[10px] ml-1 font-semibold">
                        (Reduced due to provider divergence)
                      </span>
                    )}
                  </span>
                </div>
              </div>
            ) : (
              <div className="space-y-2.5 text-xs">
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">Node Identifier</span>
                  <span className="font-semibold text-slate-800">{selectedEmailHop.label}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">IP Address</span>
                  <div className="flex items-center gap-1.5">
                    <span className="font-mono font-bold text-slate-900">{selectedEmailHop.ip}</span>
                    <button
                      type="button"
                      onClick={() => handleLookupIp(selectedEmailHop.ip)}
                      title="Query this IP in Manual Mode"
                      className="p-1 rounded text-slate-400 hover:text-blue-600 hover:bg-slate-100 transition-colors"
                    >
                      <RefreshCw className="w-3 h-3" />
                    </button>
                  </div>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">Estimated City</span>
                  <span className="font-medium text-slate-800">{selectedEmailHop.city || selectedEmailHop.region}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">Region & Country</span>
                  <span className="font-medium text-slate-800">
                    {[selectedEmailHop.region, selectedEmailHop.country].filter(Boolean).join(', ')}
                  </span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">ISP / Organization</span>
                  <span className="font-medium text-slate-800 text-right max-w-[170px] truncate">{selectedEmailHop.isp}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">ASN</span>
                  <span className="font-mono font-medium text-slate-800 text-right max-w-[170px] truncate">{selectedEmailHop.asn}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">Hosting Type</span>
                  <span className="font-medium text-slate-800">{selectedEmailHop.hostingType}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">Geo Confidence</span>
                  <span className="font-mono text-slate-700 font-semibold">{selectedEmailHop.confidence ?? 85}%</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-50">
                  <span className="text-slate-400">Handoff Latency</span>
                  <span className="font-mono text-slate-600">{selectedEmailHop.latency}</span>
                </div>
                <div className="flex justify-between py-1">
                  <span className="text-slate-400">Coordinates</span>
                  <span className="font-mono text-slate-800">
                    {selectedEmailHop.coordinates
                      ? `${selectedEmailHop.coordinates[0].toFixed(4)}°, ${selectedEmailHop.coordinates[1].toFixed(4)}°`
                      : 'None (Private / Unmapped)'}
                  </span>
                </div>
              </div>
            )}

            {/* Context Callout & Provider Disagreement Alert */}
            {mapMode === 'manual_lookup' ? (
              manualLookupResult?.isPrivate ? (
                <div className="rounded-xl bg-amber-50 p-3 border border-amber-200 text-xs text-amber-900 space-y-1">
                  <div className="font-bold flex items-center gap-1.5">
                    <ShieldAlert className="w-3.5 h-3.5 text-amber-600" />
                    <span>Non-Routable Address Space</span>
                  </div>
                  <p className="text-[11px] text-amber-800/90 leading-relaxed">
                    {manualLookupResult.note ||
                      `${manualLookupResult.country}: This IP address cannot be geolocated on public maps. Zero fake coordinates displayed.`}
                  </p>
                </div>
              ) : manualLookupResult?.has_provider_disagreement && manualLookupResult.disagreement_details ? (
                /* TASK 5: Provider Disagreement Warning Card */
                <div className="rounded-xl bg-amber-50/90 p-3.5 border border-amber-300 text-xs text-amber-950 space-y-2.5 shadow-2xs">
                  <div className="flex items-center gap-1.5 font-bold text-amber-900">
                    <AlertTriangle className="w-4 h-4 text-amber-600 flex-shrink-0" />
                    <span>GeoIP Registry Disagreement Detected</span>
                  </div>
                  <p className="text-[11px] text-amber-900 leading-relaxed">
                    {manualLookupResult.disagreement_details.explanation}
                  </p>
                  <div className="grid grid-cols-2 gap-2 text-[10px] font-mono pt-1">
                    <div className="bg-white/90 p-2 rounded-lg border border-amber-200">
                      <span className="text-slate-500 font-bold block truncate">
                        {manualLookupResult.disagreement_details.primary_result?.provider || 'Primary'}
                      </span>
                      <span className="font-bold text-slate-800 block mt-0.5">
                        {manualLookupResult.disagreement_details.primary_result?.city},{' '}
                        {manualLookupResult.disagreement_details.primary_result?.country}
                      </span>
                      <span className="text-slate-500 block truncate">
                        {manualLookupResult.disagreement_details.primary_result?.asn || 'N/A'}
                      </span>
                    </div>
                    <div className="bg-white/90 p-2 rounded-lg border border-amber-200">
                      <span className="text-slate-500 font-bold block truncate">
                        {manualLookupResult.disagreement_details.secondary_result?.provider || 'Secondary'}
                      </span>
                      <span className="font-bold text-slate-800 block mt-0.5">
                        {manualLookupResult.disagreement_details.secondary_result?.city},{' '}
                        {manualLookupResult.disagreement_details.secondary_result?.country}
                      </span>
                      <span className="text-slate-500 block truncate">
                        {manualLookupResult.disagreement_details.secondary_result?.asn || 'N/A'}
                      </span>
                    </div>
                  </div>
                  <p className="text-[10px] text-amber-800/90 italic">
                    Location marked as uncertain. TRACE-X never averages discordant coordinates from different cities or countries.
                  </p>
                </div>
              ) : (
                <div className="rounded-xl bg-blue-50 p-3 border border-blue-100 text-xs text-blue-900 space-y-1">
                  <div className="font-bold flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-blue-600" />
                    <span>Public Routable IP Geolocation</span>
                  </div>
                  <p className="text-[11px] text-blue-800/90 leading-relaxed">
                    Coordinates reflect Autonomous System (ASN) edge network routing for{' '}
                    <span className="font-mono font-bold">{manualLookupResult?.ip}</span>.
                  </p>
                </div>
              )
            ) : selectedEmailHop.ip === '209.85.220.41' || (isPrivacyProtected && (selectedEmailHop.step.includes('Cloud Mail Relay') || activeHopIndex === 0)) ? (
              <div className="rounded-xl bg-purple-50 p-3 border border-purple-200 text-xs text-purple-900 space-y-1">
                <div className="font-bold flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-purple-600" />
                  <span>Intermediate Cloud Mail Relay</span>
                </div>
                <p className="text-[11px] text-purple-800/90 leading-relaxed">
                  IP {selectedEmailHop.ip} ({selectedEmailHop.isp || selectedEmailHop.asn}) is a multi-tenant cloud mail transfer agent (MTA) operated by Google LLC in Hamina, FI. It forwards authenticated webmail traffic and does not represent the author's physical device or residential location.
                </p>
              </div>
            ) : selectedEmailHop.status === 'malicious' ? (
              <div className="rounded-xl bg-red-50 p-3 border border-red-200 text-xs text-red-900 space-y-1">
                <div className="font-bold flex items-center gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5 text-red-600" />
                  <span>Flagged High-Risk Relay</span>
                </div>
                <p className="text-[11px] text-red-800/90 leading-relaxed">
                  IP {selectedEmailHop.ip} ({selectedEmailHop.asn || selectedEmailHop.isp}) flagged with high-threat reputation telemetry or known bulletproof/anonymizing transit.
                </p>
              </div>
            ) : selectedEmailHop.status === 'suspicious' ? (
              <div className="rounded-xl bg-amber-50 p-3 border border-amber-200 text-xs text-amber-900 space-y-1">
                <div className="font-bold flex items-center gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-600" />
                  <span>Pre-Ingress / Intermediate Hop</span>
                </div>
                <p className="text-[11px] text-amber-800/90 leading-relaxed">
                  IP {selectedEmailHop.ip} ({selectedEmailHop.isp}) observed as an unauthenticated or pre-ingress relay prior to corporate MX boundary.
                </p>
              </div>
            ) : (
              <div className="rounded-xl bg-emerald-50 p-3 border border-emerald-200 text-xs text-emerald-900 space-y-1">
                <div className="font-bold flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                  <span>Verified Mail Infrastructure</span>
                </div>
                <p className="text-[11px] text-emerald-800/90 leading-relaxed">
                  IP {selectedEmailHop.ip} ({selectedEmailHop.isp}) evaluated as standard mail transit infrastructure. No active malicious reputation records associated.
                </p>
              </div>
            )}
          </div>

          {/* OpenStreetMap & Forensic Disclaimer */}
          <div className="rounded-xl border border-slate-200 bg-slate-50/80 p-3.5 text-[11px] text-slate-600 space-y-2">
            <div className="flex items-start gap-2">
              <Info className="w-4 h-4 text-slate-400 flex-shrink-0 mt-0.5" />
              <p className="leading-relaxed">
                <strong className="text-slate-700">Forensic Disclaimer:</strong> IP geolocation represents network infrastructure routing and does not prove the physical identity or personal device of an individual.
              </p>
            </div>
            <div className="text-[10px] text-slate-400 border-t border-slate-200/60 pt-2 flex items-center justify-between">
              <span>
                Map data &copy;{' '}
                <a
                  href="https://www.openstreetmap.org/copyright"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-blue-600 underline"
                >
                  OpenStreetMap
                </a>{' '}
                contributors
              </span>
              <span className="font-mono text-slate-500">FastAPI GeoIP Engine</span>
            </div>
          </div>
        </div>
      </div>

      {/* Email Server Route Timeline (Chronological Progression) */}
      <EmailServerRouteTimeline
        hops={currentHops}
        serverRoute={serverRoute}
        activeHopIndex={activeHopIndex}
        onSelectHop={(idx) => {
          setActiveHopIndex(idx);
          setMapMode('email_investigation');
        }}
      />

      {/* Embedded Email-to-IP Extraction Engine Panel */}
      <EmailIpExtractionSection
        initialResult={initialExtractionResult}
        onExtractedHopsChange={handleExtractedHops}
        onSelectCandidateIp={handlePlotCandidateIp}
      />
    </div>
  );
};
