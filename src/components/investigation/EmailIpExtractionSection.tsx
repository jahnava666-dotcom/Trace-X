import React, { useState, useRef } from 'react';
import {
  ExtractedIpCandidate,
  OriginIpAssessment,
  EmailIpExtractionResponse,
  InfrastructureHop,
  OriginIntelligenceReport
} from '../../types/forensics';
import {
  UploadCloud,
  FileText,
  ShieldAlert,
  CheckCircle2,
  AlertTriangle,
  Info,
  Server,
  MapPin,
  RefreshCw,
  Search,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Filter,
  Copy,
  Check,
  Globe,
  Lock,
  Eye,
  FileCode,
  ShieldCheck,
  Layers,
  Network,
  Radio,
  Compass,
  FileCheck,
  Printer,
  HelpCircle
} from 'lucide-react';
import { apiClient } from '../../api/client';
import { isValidCoordinate } from '../common/LeafletMap';

interface EmailIpExtractionSectionProps {
  initialResult?: EmailIpExtractionResponse | null;
  onExtractedHopsChange?: (hops: InfrastructureHop[], originIp?: string) => void;
  onSelectCandidateIp?: (ip: string) => void;
}

export const EmailIpExtractionSection: React.FC<EmailIpExtractionSectionProps> = ({
  initialResult,
  onExtractedHopsChange,
  onSelectCandidateIp
}) => {
  const [activeTab, setActiveTab] = useState<'upload' | 'paste'>('paste');
  const [rawText, setRawText] = useState<string>('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isExtracting, setIsExtracting] = useState<boolean>(false);
  const [extractionResult, setExtractionResult] = useState<EmailIpExtractionResponse | null>(
    initialResult || null
  );
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [filterType, setFilterType] = useState<'all' | 'public' | 'private'>('all');
  const [copiedIp, setCopiedIp] = useState<string | null>(null);
  const [isCollapsed, setIsCollapsed] = useState<boolean>(false);
  const [resultsSubTab, setResultsSubTab] = useState<'overview' | 'candidates' | 'report'>('overview');
  const [expandedCandidateId, setExpandedCandidateId] = useState<string | null>(null);
  const [copiedReport, setCopiedReport] = useState<boolean>(false);

  const handleCopyReport = () => {
    if (!extractionResult?.intelligence_report) return;
    const text = JSON.stringify(extractionResult.intelligence_report, null, 2);
    navigator.clipboard.writeText(text);
    setCopiedReport(true);
    setTimeout(() => setCopiedReport(false), 2000);
  };

  const handlePrintReport = () => {
    window.print();
  };

  const fileInputRef = useRef<HTMLInputElement>(null);

  // Sample Email Payloads for Instant Testing
  const handleLoadSample = (sampleType: 'multihop' | 'spoofed' | 'webmail') => {
    setErrorMsg(null);
    if (sampleType === 'multihop') {
      setRawText(
`Received: from mail-relay.target-corp.com (mail-relay.target-corp.com [198.51.100.25])
    by mx.destination.corp (Border Gateway) with ESMTPS id 849X
    for <security@target-corp.com>; Sun, 22 Nov 2026 12:45:10 +0000
Received: from anonymizer-node.vps-bulletproof.net (anonymizer-node.vps-bulletproof.net [185.220.101.42])
    by mail-relay.target-corp.com with ESMTP id 581A;
    Sun, 22 Nov 2026 12:44:55 +0000
Received: from outbound-mta.evil-relay.org (outbound-mta.evil-relay.org [194.26.29.112])
    by anonymizer-node.vps-bulletproof.net with ESMTP id 992Z;
    Sun, 22 Nov 2026 12:44:30 +0000
Received: from workstation-fin.lan (workstation-fin.lan [192.168.1.105])
    by outbound-mta.evil-relay.org with ESMTP;
    Sun, 22 Nov 2026 12:44:00 +0000
X-Originating-IP: [109.201.133.15]
From: "Urgent Wire Transfer" <accounts@evil-spoofed.com>
To: <security@target-corp.com>
Subject: Action Required: Executive Payment Authorization
Date: Sun, 22 Nov 2026 12:43:50 +0000
Message-ID: <20261122124350.9942@evil-relay.org>
Authentication-Results: mx.destination.corp; spf=fail client-ip=185.220.101.42;

Please review the attached invoice authorization immediately.`
      );
      setActiveTab('paste');
    } else if (sampleType === 'webmail') {
      setRawText(
`Received: by mail-lf1-f41.google.com with SMTP id x41so9921lf;
    Sun, 22 Nov 2026 09:15:20 -0800 (PST)
Received: from 10.200.4.15 by mail-lf1-f41.google.com with HTTP;
    Sun, 22 Nov 2026 09:15:19 -0800 (PST)
From: legitimate.sender@gmail.com
To: user@example.com
Subject: Meeting Follow-up Notes
Date: Sun, 22 Nov 2026 09:15:18 -0800
Message-ID: <CA+9921_abc@mail.gmail.com>

Here are the notes from our discussion yesterday.`
      );
      setActiveTab('paste');
    } else {
      setRawText(
`Received: from mail.attacker-infra.ro (mail.attacker-infra.ro [109.201.133.15])
    by border-filter.enterprise.net with ESMTPS;
    Sun, 22 Nov 2026 11:20:00 +0000
X-Sender-IP: 203.0.113.10
From: "Security Alert" <alert@attacker-infra.ro>
Subject: Password Expiry Notification
Date: Sun, 22 Nov 2026 11:19:40 +0000
Message-ID: <sec-8841@attacker-infra.ro>

Your password expires in 2 hours.`
      );
      setActiveTab('paste');
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      setSelectedFile(e.target.files[0]);
      setErrorMsg(null);
    }
  };

  const handleCopyIp = (ip: string) => {
    navigator.clipboard.writeText(ip);
    setCopiedIp(ip);
    setTimeout(() => setCopiedIp(null), 2000);
  };

  // Perform Email-to-IP Extraction via FastAPI backend
  const handleExtractIps = async () => {
    if (activeTab === 'upload' && !selectedFile) {
      setErrorMsg('Please select an .eml or email text file to parse.');
      return;
    }
    if (activeTab === 'paste' && !rawText.trim()) {
      setErrorMsg('Please paste raw email headers or an RFC-822 message body.');
      return;
    }

    setIsExtracting(true);
    setErrorMsg(null);

    try {
      const response = await apiClient.extractEmailIps({
        file: activeTab === 'upload' ? selectedFile || undefined : undefined,
        rawText: activeTab === 'paste' ? rawText : undefined
      });

      setExtractionResult(response);

      // If callback provided, propagate new hops to update the Leaflet map in Email Investigation Mode
      if (onExtractedHopsChange) {
        let hopsToMap = response.intermediate_hops;
        if ((!hopsToMap || hopsToMap.length === 0) && response.candidates && response.candidates.length > 0) {
          const validCandidates = response.candidates.filter(c => c.is_public || isValidCoordinate(c.geolocation?.coordinates));
          if (validCandidates.length > 0) {
            hopsToMap = validCandidates.map((c, i) => ({
              hop_number: i + 1,
              ip: c.ip,
              mail_server_from: c.mail_server_from || c.source_header,
              mail_server_by: c.mail_server_by || 'Destination',
              timestamp: c.timestamp,
              city: c.geolocation?.city || 'Unresolved',
              country: c.geolocation?.country || c.classification,
              coordinates: c.geolocation?.coordinates || null,
              asn: c.geolocation?.asn || 'Unknown',
              isp: c.geolocation?.isp || 'Unknown',
              is_public: c.is_public,
              role: c.role
            }));
          }
        }

        if (hopsToMap && hopsToMap.length > 0) {
          const mappedHops: InfrastructureHop[] = hopsToMap.map((hop, idx) => ({
            id: idx + 1,
            step: `Hop ${hop.hop_number}: ${hop.mail_server_from || 'MTA Relay'}`,
            label: hop.city || `Node-${idx + 1}`,
            ip: hop.ip,
            country: hop.country || 'Unknown',
            region: hop.city || hop.country || 'Unknown',
            asn: hop.asn || 'Unregistered ASN',
            isp: hop.isp || 'Network Provider',
            hostingType: hop.is_public ? 'MTA' : 'Internal Relay',
            status:
              idx === 0 && response.origin_assessment.is_identified
                ? 'suspicious'
                : 'clean',
            timestamp: hop.timestamp || 'Recorded Hop',
            latency: `+${(idx * 1.2).toFixed(1)}s`,
            coordinates: hop.coordinates || null,
            confidence: hop.coordinates ? 88 : 0,
            isPrivate: !hop.is_public
          }));

          onExtractedHopsChange(mappedHops, response.origin_assessment.origin_ip || undefined);
        }
      }
    } catch (err: any) {
      console.error('[TRACE-X] Email IP extraction failed:', err);
      setErrorMsg(err?.message || 'Failed connecting to backend /api/extract-email-ips');
    } finally {
      setIsExtracting(false);
    }
  };

  // Filtered candidate list
  const filteredCandidates = (extractionResult?.candidates || []).filter((cand) => {
    if (filterType === 'public') return cand.is_public;
    if (filterType === 'private') return cand.is_private;
    return true;
  });

  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm space-y-5">
      {/* Header and Toggle */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 pb-4">
        <div>
          <div className="flex items-center gap-2">
            <div className="h-8 w-8 rounded-xl bg-blue-50 text-blue-600 flex items-center justify-center border border-blue-100 shadow-2xs">
              <Server className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-900">Email-to-IP Extraction Engine</h3>
              <p className="text-xs text-slate-500">
                Extract candidate transmission IPs from Received, X-Originating-IP, and Authentication headers.
              </p>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setIsCollapsed(!isCollapsed)}
            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-semibold text-slate-600 hover:text-slate-900 bg-slate-100 rounded-lg hover:bg-slate-200 transition-colors"
          >
            {isCollapsed ? (
              <>
                <span>Expand Engine</span>
                <ChevronDown className="w-3.5 h-3.5" />
              </>
            ) : (
              <>
                <span>Collapse</span>
                <ChevronUp className="w-3.5 h-3.5" />
              </>
            )}
          </button>
        </div>
      </div>

      {!isCollapsed && (
        <>
          {/* Email Ingestion Tabs: File Upload vs Raw Paste */}
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex p-1 bg-slate-100 rounded-xl border border-slate-200 text-xs font-semibold">
                <button
                  type="button"
                  onClick={() => setActiveTab('paste')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg transition-all ${
                    activeTab === 'paste'
                      ? 'bg-white text-blue-700 shadow-2xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span>Paste Raw Headers / EML</span>
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTab('upload')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg transition-all ${
                    activeTab === 'upload'
                      ? 'bg-white text-blue-700 shadow-2xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  <UploadCloud className="w-3.5 h-3.5" />
                  <span>Upload .EML / .TXT</span>
                </button>
              </div>

              {/* Instant Test Preset Buttons */}
              <div className="flex items-center gap-1.5 text-xs">
                <span className="text-slate-400 text-[11px] font-medium mr-1">Load Sample:</span>
                <button
                  type="button"
                  onClick={() => handleLoadSample('multihop')}
                  className="px-2 py-1 rounded-md bg-slate-100 hover:bg-slate-200 text-slate-700 text-[11px] font-medium transition-colors"
                >
                  Multi-Hop Transit
                </button>
                <button
                  type="button"
                  onClick={() => handleLoadSample('spoofed')}
                  className="px-2 py-1 rounded-md bg-slate-100 hover:bg-slate-200 text-slate-700 text-[11px] font-medium transition-colors"
                >
                  X-Sender-IP
                </button>
                <button
                  type="button"
                  onClick={() => handleLoadSample('webmail')}
                  className="px-2 py-1 rounded-md bg-slate-100 hover:bg-slate-200 text-slate-700 text-[11px] font-medium transition-colors"
                >
                  Webmail (Hidden)
                </button>
              </div>
            </div>

            {/* Input Panels */}
            {activeTab === 'paste' ? (
              <div className="space-y-2">
                <textarea
                  rows={5}
                  value={rawText}
                  onChange={(e) => setRawText(e.target.value)}
                  placeholder="Paste RFC-822 email headers or full message text here (e.g. Received: from ... by ...)..."
                  className="w-full p-3 text-xs font-mono rounded-xl border border-slate-200 bg-slate-50/50 focus:bg-white focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 text-slate-800 leading-relaxed resize-y"
                />
              </div>
            ) : (
              <div
                onClick={() => fileInputRef.current?.click()}
                className="border-2 border-dashed border-slate-200 hover:border-blue-400 bg-slate-50/50 hover:bg-blue-50/30 rounded-xl p-6 text-center cursor-pointer transition-colors"
              >
                <input
                  type="file"
                  ref={fileInputRef}
                  onChange={handleFileChange}
                  accept=".eml,.msg,.txt,.rfc822"
                  className="hidden"
                />
                <div className="flex flex-col items-center justify-center space-y-2">
                  <div className="w-10 h-10 rounded-xl bg-blue-100 text-blue-600 flex items-center justify-center">
                    <UploadCloud className="w-5 h-5" />
                  </div>
                  {selectedFile ? (
                    <div>
                      <p className="text-xs font-bold text-slate-800">{selectedFile.name}</p>
                      <p className="text-[11px] text-slate-400">
                        {(selectedFile.size / 1024).toFixed(1)} KB • Ready for extraction
                      </p>
                    </div>
                  ) : (
                    <div>
                      <p className="text-xs font-bold text-slate-700">
                        Click to select an email file (.eml, .msg, .txt)
                      </p>
                      <p className="text-[11px] text-slate-400">
                        Standard RFC-822 transmission headers will be parsed
                      </p>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* Action Button & Loading Feedback */}
            <div className="flex items-center justify-between">
              <span className="text-[11px] text-slate-500 font-medium">
                Engine parses Received hops bottom-up, evaluates X-Originating-IP, and checks webmail privacy boundaries.
              </span>
              <button
                type="button"
                onClick={handleExtractIps}
                disabled={isExtracting || (activeTab === 'paste' ? !rawText.trim() : !selectedFile)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-700 text-white text-xs font-bold shadow-xs hover:shadow-sm disabled:opacity-50 transition-all cursor-pointer"
              >
                {isExtracting ? (
                  <>
                    <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                    <span>Extracting & Geolocating...</span>
                  </>
                ) : (
                  <>
                    <Search className="w-3.5 h-3.5" />
                    <span>Extract & Trace Email IPs</span>
                  </>
                )}
              </button>
            </div>

            {errorMsg && (
              <div className="flex items-center gap-2 p-3 rounded-xl bg-red-50 border border-red-200 text-red-700 text-xs">
                <AlertTriangle className="w-4 h-4 flex-shrink-0" />
                <span>{errorMsg}</span>
              </div>
            )}
          </div>

          {/* Results Display */}
          {extractionResult && (
            <div className="space-y-4 pt-3 border-t border-slate-100">
              {/* Navigation Sub-Tabs */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2.5">
                <div className="flex items-center gap-1.5 bg-slate-100 p-1 rounded-xl">
                  <button
                    type="button"
                    onClick={() => setResultsSubTab('overview')}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-bold transition-all cursor-pointer ${
                      resultsSubTab === 'overview'
                        ? 'bg-white text-blue-700 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    <ShieldCheck className="w-3.5 h-3.5 text-blue-600" />
                    <span>Forensic Overview</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setResultsSubTab('candidates')}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-bold transition-all cursor-pointer ${
                      resultsSubTab === 'candidates'
                        ? 'bg-white text-blue-700 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    <Network className="w-3.5 h-3.5 text-blue-600" />
                    <span>IP Candidates ({extractionResult.candidates.length})</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setResultsSubTab('report')}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-bold transition-all cursor-pointer ${
                      resultsSubTab === 'report'
                        ? 'bg-white text-blue-700 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    <FileCheck className="w-3.5 h-3.5 text-blue-600" />
                    <span>Intelligence Report</span>
                  </button>
                </div>

                <div className="text-[11px] font-mono text-slate-500">
                  <span>Inspected {extractionResult.total_headers_inspected} headers</span>
                </div>
              </div>

              {/* TAB 1: FORENSIC OVERVIEW */}
              {resultsSubTab === 'overview' && (
                <div className="space-y-4">
                  {/* 1. Extraction Telemetry Stats Bar */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                    <div className="p-3 rounded-xl bg-slate-50 border border-slate-200/80">
                      <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">
                        IPs Discovered
                      </span>
                      <span className="text-lg font-extrabold text-slate-900 font-mono">
                        {extractionResult.total_candidates_found}
                      </span>
                    </div>
                    <div className="p-3 rounded-xl bg-emerald-50/60 border border-emerald-200/70">
                      <span className="text-[10px] font-bold text-emerald-600 uppercase tracking-wider block">
                        Public Routable
                      </span>
                      <span className="text-lg font-extrabold text-emerald-700 font-mono">
                        {extractionResult.public_candidates_count}
                      </span>
                    </div>
                    <div className="p-3 rounded-xl bg-indigo-50/60 border border-indigo-200/70">
                      <span className="text-[10px] font-bold text-indigo-600 uppercase tracking-wider block">
                        Ingress Boundary Hop
                      </span>
                      <span className="text-lg font-extrabold text-indigo-700 font-mono">
                        {extractionResult.trust_boundary?.boundary_hop_number !== null &&
                        extractionResult.trust_boundary?.boundary_hop_number !== undefined
                          ? `Hop #${extractionResult.trust_boundary.boundary_hop_number}`
                          : 'Direct'}
                      </span>
                    </div>
                    <div className="p-3 rounded-xl bg-amber-50/60 border border-amber-200/70">
                      <span className="text-[10px] font-bold text-amber-600 uppercase tracking-wider block">
                        Inconsistencies
                      </span>
                      <span className="text-lg font-extrabold text-amber-700 font-mono">
                        {extractionResult.trust_boundary?.inconsistencies?.length || 0}
                      </span>
                    </div>
                  </div>

                  {/* 2. Forensic Origin-IP Assessment Card */}
                  <div
                    className={`rounded-2xl border p-4.5 space-y-3.5 ${
                      extractionResult.origin_assessment.is_identified
                        ? 'border-emerald-200 bg-emerald-50/30 text-emerald-950'
                        : 'border-amber-200 bg-amber-50/30 text-amber-950'
                    }`}
                  >
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-200/60 pb-3">
                      <div className="flex items-center gap-2">
                        {extractionResult.origin_assessment.is_identified ? (
                          <CheckCircle2 className="w-5 h-5 text-emerald-600 flex-shrink-0" />
                        ) : (
                          <ShieldAlert className="w-5 h-5 text-amber-600 flex-shrink-0" />
                        )}
                        <div>
                          <span className="text-xs font-bold uppercase tracking-wider text-slate-800 block">
                            Assessed Origin IP: {extractionResult.origin_assessment.candidate_type}
                          </span>
                          <span className="text-[11px] text-slate-500">
                            Based on chronological Received headers and trust boundary demarcation
                          </span>
                        </div>
                      </div>

                      <div className="flex items-center gap-2">
                        {/* Explainable Confidence Level Badge */}
                        <span
                          className={`text-xs font-bold px-2.5 py-0.5 rounded-full border ${
                            extractionResult.origin_assessment.confidence_level === 'High'
                              ? 'bg-emerald-100 text-emerald-800 border-emerald-300'
                              : extractionResult.origin_assessment.confidence_level === 'Moderate'
                              ? 'bg-amber-100 text-amber-800 border-amber-300'
                              : 'bg-slate-100 text-slate-800 border-slate-300'
                          }`}
                        >
                          Confidence: {extractionResult.origin_assessment.confidence_level || 'Moderate'}
                        </span>

                        {extractionResult.origin_assessment.origin_ip && (
                          <div className="flex items-center gap-1 bg-blue-600 text-white px-3 py-1 rounded-full font-mono text-xs font-extrabold shadow-xs">
                            <span>{extractionResult.origin_assessment.origin_ip}</span>
                            <button
                              type="button"
                              onClick={() => handleCopyIp(extractionResult.origin_assessment.origin_ip!)}
                              title="Copy IP"
                              className="text-blue-200 hover:text-white p-0.5"
                            >
                              {copiedIp === extractionResult.origin_assessment.origin_ip ? (
                                <Check className="w-3 h-3 text-emerald-300" />
                              ) : (
                                <Copy className="w-3 h-3" />
                              )}
                            </button>
                          </div>
                        )}
                      </div>
                    </div>

                    <p className="text-xs leading-relaxed text-slate-700 font-medium">
                      {extractionResult.origin_assessment.explanation}
                    </p>

                    {/* Supporting & Contradicting Evidence Breakdown */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                      {extractionResult.origin_assessment.supporting_evidence &&
                        extractionResult.origin_assessment.supporting_evidence.length > 0 && (
                          <div className="p-3 rounded-xl bg-white/90 border border-emerald-200/80 shadow-2xs">
                            <span className="text-[11px] font-bold text-emerald-800 uppercase tracking-wider block mb-1.5 flex items-center gap-1">
                              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                              <span>Supporting Evidence</span>
                            </span>
                            <ul className="list-disc pl-4 text-[11px] text-slate-700 space-y-1">
                              {extractionResult.origin_assessment.supporting_evidence.map((ev, i) => (
                                <li key={i}>{ev}</li>
                              ))}
                            </ul>
                          </div>
                        )}

                      {extractionResult.origin_assessment.contradicting_evidence &&
                        extractionResult.origin_assessment.contradicting_evidence.length > 0 && (
                          <div className="p-3 rounded-xl bg-white/90 border border-amber-200/80 shadow-2xs">
                            <span className="text-[11px] font-bold text-amber-800 uppercase tracking-wider block mb-1.5 flex items-center gap-1">
                              <AlertTriangle className="w-3.5 h-3.5 text-amber-600" />
                              <span>Contradicting / Risk Factors</span>
                            </span>
                            <ul className="list-disc pl-4 text-[11px] text-slate-700 space-y-1">
                              {extractionResult.origin_assessment.contradicting_evidence.map((ev, i) => (
                                <li key={i}>{ev}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                    </div>

                    {/* ASN Edge Network Routing Disclaimer */}
                    <div className="flex items-start gap-2 p-2.5 rounded-xl bg-slate-100/90 border border-slate-200 text-[11px] text-slate-600">
                      <Compass className="w-4 h-4 text-blue-600 flex-shrink-0 mt-0.5" />
                      <div>
                        <span className="font-bold text-slate-700">Autonomous System (ASN) Edge Notice: </span>
                        <span>
                          {extractionResult.origin_assessment.provenance?.accuracy_nature ||
                            'IP geolocation reflects Autonomous System (ASN) edge network routing, NOT physical GPS coordinates of an individual device.'}
                        </span>
                      </div>
                    </div>
                  </div>

                  {/* 3. Trust-Boundary Architecture Card */}
                  {extractionResult.trust_boundary && (
                    <div className="rounded-2xl border border-slate-200 bg-white p-4 space-y-3 shadow-2xs">
                      <div className="flex items-center justify-between border-b border-slate-100 pb-2.5">
                        <div className="flex items-center gap-2">
                          <Layers className="w-4 h-4 text-indigo-600" />
                          <span className="text-xs font-bold uppercase tracking-wider text-slate-800">
                            Mail Infrastructure Trust Boundary Demarcation
                          </span>
                        </div>
                        <span className="text-[11px] font-mono text-slate-500">
                          {Math.max(0, (extractionResult.trust_boundary.total_hops || 0) - (extractionResult.trust_boundary.untrusted_pre_ingress_count || 0))} Internal Hops ·{' '}
                          {extractionResult.trust_boundary.untrusted_pre_ingress_count} Untrusted Pre-Ingress
                        </span>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
                        <div className="p-2.5 rounded-xl bg-indigo-50/70 border border-indigo-100">
                          <span className="text-[10px] font-bold text-indigo-700 uppercase tracking-wider block">
                            Authenticated Ingress Point
                          </span>
                          <span className="font-mono font-bold text-slate-900 block mt-0.5">
                            {extractionResult.trust_boundary.boundary_ingress_ip
                              ? `${extractionResult.trust_boundary.boundary_ingress_ip} (Hop #${extractionResult.trust_boundary.boundary_hop_number})`
                              : 'Direct / None'}
                          </span>
                          <span className="text-[10px] text-slate-500 block mt-0.5">
                            Receiving server's verified network boundary
                          </span>
                        </div>

                        <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                          <span className="text-[10px] font-bold text-slate-600 uppercase tracking-wider block">
                            Internal MX Relay Count
                          </span>
                          <span className="font-mono font-bold text-slate-900 block mt-0.5">
                            {Math.max(0, (extractionResult.trust_boundary.total_hops || 0) - (extractionResult.trust_boundary.untrusted_pre_ingress_count || 0))} Recipient Relays
                          </span>
                          <span className="text-[10px] text-slate-500 block mt-0.5">
                            {extractionResult.trust_boundary.trusted_recipient_server || 'Downstream of ingress boundary'}
                          </span>
                        </div>

                        <div className="p-2.5 rounded-xl bg-amber-50/70 border border-amber-100">
                          <span className="text-[10px] font-bold text-amber-700 uppercase tracking-wider block">
                            Untrusted Pre-Ingress Hops
                          </span>
                          <span className="font-mono font-bold text-slate-900 block mt-0.5">
                            {extractionResult.trust_boundary.untrusted_pre_ingress_count} Upstream Hops
                          </span>
                          <span className="text-[10px] text-slate-500 block mt-0.5">
                            Claimed by external relays (unverified)
                          </span>
                        </div>
                      </div>

                      {/* Inconsistencies / Anomalies if detected */}
                      {extractionResult.trust_boundary.inconsistencies &&
                        extractionResult.trust_boundary.inconsistencies.length > 0 && (
                          <div className="p-3 rounded-xl bg-red-50 border border-red-200 text-red-800 text-xs space-y-1">
                            <div className="flex items-center gap-1.5 font-bold">
                              <AlertTriangle className="w-3.5 h-3.5 text-red-600" />
                              <span>Detected Header Inconsistencies & Anomalies:</span>
                            </div>
                            <ul className="list-disc pl-4 text-[11px] space-y-0.5">
                              {extractionResult.trust_boundary.inconsistencies.map((inc, idx) => (
                                <li key={idx}>{inc}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                    </div>
                  )}

                  {/* 4. Sender Privacy & Provider Architecture Card */}
                  {extractionResult.sender_privacy && (
                    <div className="rounded-2xl border border-slate-200 bg-white p-4 space-y-3 shadow-2xs">
                      <div className="flex items-center justify-between border-b border-slate-100 pb-2.5">
                        <div className="flex items-center gap-2">
                          <Lock className="w-4 h-4 text-purple-600" />
                          <span className="text-xs font-bold uppercase tracking-wider text-slate-800">
                            Sender Privacy & Intermediary Mail Infrastructure
                          </span>
                        </div>
                        <span
                          className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                            extractionResult.sender_privacy.is_hidden
                              ? 'bg-purple-100 text-purple-800 border border-purple-200'
                              : 'bg-slate-100 text-slate-700 border border-slate-200'
                          }`}
                        >
                          {extractionResult.sender_privacy.is_hidden
                            ? `Privacy Protected (${extractionResult.sender_privacy.provider || 'Webmail'})`
                            : 'Direct Client Disclosed'}
                        </span>
                      </div>

                      <p className="text-xs text-slate-700 leading-relaxed">
                        {extractionResult.sender_privacy.explanation}
                      </p>

                      {/* Segregated Infrastructure Roles */}
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 text-xs">
                        <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                          <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider block">
                            Sender Client IP
                          </span>
                          <span className="font-mono text-[11px] font-bold text-slate-800 block truncate mt-0.5">
                            {extractionResult.sender_privacy.sender_client_ip || 'Withheld by Provider'}
                          </span>
                        </div>
                        <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                          <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider block">
                            Public Egress Gateway
                          </span>
                          <span className="font-mono text-[11px] font-bold text-slate-800 block truncate mt-0.5">
                            {extractionResult.sender_privacy.public_egress_ip || 'Not Identified'}
                          </span>
                        </div>
                        <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                          <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider block">
                            Intermediate Relays
                          </span>
                          <span className="font-mono text-[11px] font-bold text-slate-800 block truncate mt-0.5">
                            {extractionResult.sender_privacy.intermediate_relays?.length || 0} Relays
                          </span>
                        </div>
                        <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                          <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider block">
                            Destination MX IP
                          </span>
                          <span className="font-mono text-[11px] font-bold text-slate-800 block truncate mt-0.5">
                            {extractionResult.sender_privacy.destination_mx_ip || 'Recipient Ingress'}
                          </span>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* TAB 2: IP CANDIDATES & EVIDENCE */}
              {resultsSubTab === 'candidates' && (
                <div className="space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div className="text-xs font-bold text-slate-800 flex items-center gap-2">
                      <Globe className="w-3.5 h-3.5 text-blue-600" />
                      <span>Extracted IP Candidates & Evidence Correlation</span>
                    </div>

                    {/* Filter Pills */}
                    <div className="flex items-center gap-1 bg-slate-100 p-0.5 rounded-lg border border-slate-200 text-xs">
                      <button
                        type="button"
                        onClick={() => setFilterType('all')}
                        className={`px-2.5 py-0.5 rounded-md font-semibold transition-all cursor-pointer ${
                          filterType === 'all'
                            ? 'bg-white text-slate-900 shadow-2xs'
                            : 'text-slate-600 hover:text-slate-900'
                        }`}
                      >
                        All ({extractionResult.candidates.length})
                      </button>
                      <button
                        type="button"
                        onClick={() => setFilterType('public')}
                        className={`px-2.5 py-0.5 rounded-md font-semibold transition-all cursor-pointer ${
                          filterType === 'public'
                            ? 'bg-white text-emerald-700 shadow-2xs'
                            : 'text-slate-600 hover:text-slate-900'
                        }`}
                      >
                        Public Only ({extractionResult.public_candidates_count})
                      </button>
                      <button
                        type="button"
                        onClick={() => setFilterType('private')}
                        className={`px-2.5 py-0.5 rounded-md font-semibold transition-all cursor-pointer ${
                          filterType === 'private'
                            ? 'bg-white text-amber-700 shadow-2xs'
                            : 'text-slate-600 hover:text-slate-900'
                        }`}
                      >
                        Private ({extractionResult.private_candidates_count})
                      </button>
                    </div>
                  </div>

                  {/* Candidates Table */}
                  <div className="overflow-x-auto rounded-xl border border-slate-200 shadow-2xs">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-50 border-b border-slate-200 text-slate-600 font-semibold">
                        <tr>
                          <th className="py-2.5 px-3">Position</th>
                          <th className="py-2.5 px-3">Header Source</th>
                          <th className="py-2.5 px-3">Candidate IP</th>
                          <th className="py-2.5 px-3">Trust Demarcation</th>
                          <th className="py-2.5 px-3">Confidence</th>
                          <th className="py-2.5 px-3">Mail Server / MTA</th>
                          <th className="py-2.5 px-3">Geo Location</th>
                          <th className="py-2.5 px-3 text-right">Actions</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {filteredCandidates.map((cand) => {
                          const isOrigin = cand.is_origin_candidate;
                          const geo = cand.geolocation;
                          const hasCoords = geo?.coordinates && Array.isArray(geo.coordinates);
                          const isExpanded = expandedCandidateId === cand.id;

                          return (
                            <React.Fragment key={cand.id}>
                              <tr
                                className={`hover:bg-slate-50/70 transition-colors ${
                                  isOrigin ? 'bg-blue-50/40' : ''
                                }`}
                              >
                                {/* Position */}
                                <td className="py-2.5 px-3 font-mono text-slate-500 whitespace-nowrap">
                                  {cand.source_header === 'Received' ? (
                                    <span className="inline-flex items-center gap-1 font-semibold text-slate-700">
                                      Hop #{cand.header_position}
                                    </span>
                                  ) : (
                                    <span className="text-slate-400">Direct</span>
                                  )}
                                </td>

                                {/* Source Header */}
                                <td className="py-2.5 px-3 font-semibold text-slate-700 whitespace-nowrap">
                                  <span className="font-mono bg-slate-100 px-1.5 py-0.5 rounded text-[11px] text-slate-800">
                                    {cand.source_header}
                                  </span>
                                </td>

                                {/* IP */}
                                <td className="py-2.5 px-3 whitespace-nowrap">
                                  <div className="flex items-center gap-1.5 font-mono font-bold text-slate-900">
                                    <span>{cand.ip}</span>
                                    <button
                                      type="button"
                                      onClick={() => handleCopyIp(cand.ip)}
                                      title="Copy IP"
                                      className="text-slate-400 hover:text-slate-600 p-0.5 cursor-pointer"
                                    >
                                      {copiedIp === cand.ip ? (
                                        <Check className="w-3 h-3 text-emerald-600" />
                                      ) : (
                                        <Copy className="w-3 h-3" />
                                      )}
                                    </button>
                                    {isOrigin && (
                                      <span className="bg-blue-100 text-blue-700 text-[10px] px-1.5 py-0.2 rounded font-bold uppercase">
                                        Origin
                                      </span>
                                    )}
                                  </div>
                                  <span className="text-[10px] text-slate-500 font-mono block">
                                    {cand.ip_version} · {cand.tier_classification || cand.classification}
                                  </span>
                                </td>

                                {/* Trust Demarcation */}
                                <td className="py-2.5 px-3 whitespace-nowrap">
                                  <span
                                    className={`text-[10px] font-semibold px-2 py-0.5 rounded-full ${
                                      cand.trust_status === 'authenticated_ingress_boundary'
                                        ? 'bg-emerald-100 text-emerald-800 border border-emerald-200'
                                        : cand.trust_status === 'trusted_recipient_mx'
                                        ? 'bg-blue-100 text-blue-800 border border-blue-200'
                                        : cand.trust_status === 'untrusted_pre_ingress'
                                        ? 'bg-amber-100 text-amber-800 border border-amber-200'
                                        : cand.trust_status === 'suspicious_inconsistent'
                                        ? 'bg-red-100 text-red-800 border border-red-200'
                                        : 'bg-slate-100 text-slate-700 border border-slate-200'
                                    }`}
                                  >
                                    {cand.trust_status ? cand.trust_status.replace(/_/g, ' ') : 'unclassified'}
                                  </span>
                                </td>

                                {/* Explainable Confidence Level */}
                                <td className="py-2.5 px-3 whitespace-nowrap font-mono text-[11px]">
                                  <span
                                    className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                                      cand.confidence_level === 'High'
                                        ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                                        : cand.confidence_level === 'Moderate'
                                        ? 'bg-amber-50 text-amber-700 border border-amber-200'
                                        : 'bg-slate-50 text-slate-600 border border-slate-200'
                                    }`}
                                  >
                                    {cand.confidence_level || 'Moderate'}
                                  </span>
                                </td>

                                {/* Mail Server */}
                                <td className="py-2.5 px-3 max-w-[150px] truncate text-slate-600">
                                  {cand.mail_server_from ? (
                                    <span title={cand.mail_server_from} className="font-mono text-[11px]">
                                      {cand.mail_server_from}
                                    </span>
                                  ) : (
                                    <span className="text-slate-400 text-[11px]">N/A</span>
                                  )}
                                </td>

                                {/* Geo Location */}
                                <td className="py-2.5 px-3 whitespace-nowrap">
                                  {hasCoords ? (
                                    <div className="text-[11px]">
                                      <span className="font-medium text-slate-800">
                                        {[geo?.city, geo?.country].filter(Boolean).join(', ')}
                                      </span>
                                      <span className="text-[10px] text-slate-400 block font-mono">
                                        [{geo?.coordinates![0].toFixed(2)}, {geo?.coordinates![1].toFixed(2)}]
                                      </span>
                                    </div>
                                  ) : (
                                    <span className="text-slate-400 text-[11px] italic">
                                      {cand.is_private ? 'Non-Routable RFC' : 'Unresolved'}
                                    </span>
                                  )}
                                </td>

                                {/* Actions */}
                                <td className="py-2.5 px-3 text-right whitespace-nowrap space-x-1">
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setExpandedCandidateId(isExpanded ? null : cand.id)
                                    }
                                    className="inline-flex items-center gap-0.5 px-2 py-1 rounded bg-slate-100 hover:bg-slate-200 text-slate-700 text-[11px] font-semibold transition-colors cursor-pointer"
                                    title="View evidence & selection rationale"
                                  >
                                    <span>Evidence</span>
                                    {isExpanded ? (
                                      <ChevronUp className="w-3 h-3" />
                                    ) : (
                                      <ChevronDown className="w-3 h-3" />
                                    )}
                                  </button>

                                  {(hasCoords || cand.is_public) && onSelectCandidateIp && (
                                    <button
                                      type="button"
                                      onClick={() => onSelectCandidateIp(cand.ip)}
                                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-blue-50 text-blue-700 hover:bg-blue-100 text-[11px] font-semibold transition-colors cursor-pointer"
                                      title={
                                        hasCoords
                                          ? 'Highlight this marker on the Leaflet map'
                                          : 'Geolocate and plot on map'
                                      }
                                    >
                                      <MapPin className="w-3 h-3 text-blue-600" />
                                      <span>Map</span>
                                    </button>
                                  )}
                                </td>
                              </tr>

                              {/* Expandable Evidence Drawer */}
                              {isExpanded && (
                                <tr className="bg-slate-50/90 border-b border-slate-200">
                                  <td colSpan={8} className="p-3">
                                    <div className="space-y-2 text-xs">
                                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2">
                                        <div className="flex items-center gap-2">
                                          <span className="font-bold text-slate-800">
                                            Evidence Audit for {cand.ip}
                                          </span>
                                          <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-white border border-slate-200 text-slate-600">
                                            Status: {cand.selection_status || 'analyzed'}
                                          </span>
                                        </div>
                                        {cand.geo_provenance && (
                                          <span className="text-[10px] font-mono text-slate-500">
                                            Geo Provenance: {cand.geo_provenance.provenance_type} ({cand.geo_provenance.provider_name})
                                          </span>
                                        )}
                                      </div>

                                      {/* Canonical Tier & Exclusion Rationale */}
                                      {cand.tier_classification && (
                                        <div className="flex items-center gap-2 text-[11px] bg-slate-100 p-2 rounded-lg border border-slate-200">
                                          <span className="font-bold text-slate-800">7-Tier Forensic Demarcation:</span>
                                          <span className="font-semibold text-blue-700 bg-white px-2 py-0.5 rounded border border-blue-200">
                                            {cand.tier_classification}
                                          </span>
                                        </div>
                                      )}

                                      {cand.exclusion_explanation && (
                                        <div className="text-[11px] text-amber-900 bg-amber-50 p-2 rounded-lg border border-amber-200">
                                          <span className="font-bold text-amber-950">Exclusion Rationale: </span>
                                          <span>{cand.exclusion_explanation}</span>
                                        </div>
                                      )}

                                      {/* Selection Reason */}
                                      {cand.selection_reason && (
                                        <div className="text-[11px] text-slate-700 bg-white p-2 rounded-lg border border-slate-200">
                                          <span className="font-bold text-slate-800">Selection / Assessment Reason: </span>
                                          <span>{cand.selection_reason}</span>
                                        </div>
                                      )}

                                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
                                        {/* Supporting Evidence */}
                                        <div className="p-2 rounded-lg bg-emerald-50/50 border border-emerald-100">
                                          <span className="font-bold text-emerald-800 block mb-1">
                                            Supporting Evidence:
                                          </span>
                                          {cand.supporting_evidence && cand.supporting_evidence.length > 0 ? (
                                            <ul className="list-disc pl-4 space-y-0.5 text-slate-700">
                                              {cand.supporting_evidence.map((ev, idx) => (
                                                <li key={idx}>{ev}</li>
                                              ))}
                                            </ul>
                                          ) : (
                                            <span className="text-slate-400 italic">No positive supporting evidence recorded.</span>
                                          )}
                                        </div>

                                        {/* Contradicting Evidence */}
                                        <div className="p-2 rounded-lg bg-amber-50/50 border border-amber-100">
                                          <span className="font-bold text-amber-800 block mb-1">
                                            Contradicting / Risk Factors:
                                          </span>
                                          {cand.contradicting_evidence && cand.contradicting_evidence.length > 0 ? (
                                            <ul className="list-disc pl-4 space-y-0.5 text-slate-700">
                                              {cand.contradicting_evidence.map((ev, idx) => (
                                                <li key={idx}>{ev}</li>
                                              ))}
                                            </ul>
                                          ) : (
                                            <span className="text-slate-400 italic">No contradicting evidence identified.</span>
                                          )}
                                        </div>
                                      </div>

                                      {/* Raw Header Value */}
                                      {cand.original_header_value && (
                                        <div className="text-[10px] font-mono bg-slate-900 text-slate-200 p-2 rounded-lg overflow-x-auto">
                                          <span className="text-slate-400 block mb-0.5 font-sans font-bold">
                                            Raw Header Telemetry:
                                          </span>
                                          <code>{cand.original_header_value}</code>
                                        </div>
                                      )}
                                    </div>
                                  </td>
                                </tr>
                              )}
                            </React.Fragment>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* TAB 3: INTELLIGENCE REPORT */}
              {resultsSubTab === 'report' && extractionResult.intelligence_report && (
                <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-2xs">
                  {/* Report Header Actions */}
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <FileCheck className="w-5 h-5 text-blue-600" />
                        <h4 className="text-sm font-bold text-slate-900 uppercase tracking-wide">
                          Forensic Email Origin Intelligence Report
                        </h4>
                      </div>
                      <span className="text-[11px] font-mono text-slate-500">
                        Generated: {extractionResult.intelligence_report.generated_at}
                      </span>
                    </div>

                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={handleCopyReport}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-semibold transition-colors cursor-pointer"
                      >
                        {copiedReport ? (
                          <>
                            <Check className="w-3.5 h-3.5 text-emerald-600" />
                            <span>Copied JSON</span>
                          </>
                        ) : (
                          <>
                            <Copy className="w-3.5 h-3.5" />
                            <span>Copy Report Data</span>
                          </>
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={handlePrintReport}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-bold transition-colors cursor-pointer shadow-2xs"
                      >
                        <Printer className="w-3.5 h-3.5" />
                        <span>Print Report</span>
                      </button>
                    </div>
                  </div>

                  {/* Legal / Provenance Accuracy Disclaimer */}
                  <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 text-xs text-slate-600 space-y-1">
                    <div className="flex items-center gap-1.5 font-bold text-slate-700">
                      <Compass className="w-4 h-4 text-blue-600" />
                      <span>GeoIP Provenance & Non-GPS Notice</span>
                    </div>
                    <p className="text-[11px] leading-relaxed">
                      {extractionResult.intelligence_report.geographical_assessment?.accuracy_disclaimer ||
                        extractionResult.forensic_disclaimer}
                    </p>
                  </div>

                  {/* Section 1: Sender Identity & Crypto Authentication Profile */}
                  <div className="space-y-2 text-xs">
                    <span className="font-bold text-slate-800 uppercase tracking-wider text-[11px] block border-b border-slate-100 pb-1">
                      1. Sender Identity & Authentication Verification
                    </span>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                      <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                        <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">
                          Claimed From
                        </span>
                        <span className="font-mono text-slate-800 font-bold block truncate mt-0.5">
                          {extractionResult.intelligence_report.sender_identity?.from_address || 'Not specified'}
                        </span>
                      </div>
                      <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                        <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">
                          Return-Path
                        </span>
                        <span className="font-mono text-slate-800 font-bold block truncate mt-0.5">
                          {extractionResult.intelligence_report.sender_identity?.return_path || 'Not specified'}
                        </span>
                      </div>
                      <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                        <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">
                          Reply-To
                        </span>
                        <span className="font-mono text-slate-800 font-bold block truncate mt-0.5">
                          {extractionResult.intelligence_report.sender_identity?.reply_to || 'None (matches From)'}
                        </span>
                      </div>
                    </div>

                    {/* Auth Results */}
                    <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 text-slate-700 space-y-1.5">
                      <span className="text-[11px] font-bold text-slate-700 block">
                        Cryptographic Verification Findings (SPF / DKIM / DMARC):
                      </span>
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                        <div className="p-2 rounded-lg bg-white border border-slate-200">
                          <span className="text-[10px] font-bold text-slate-500 uppercase block">SPF</span>
                          <span className="font-mono text-[11px] font-bold text-slate-800">
                            {extractionResult.intelligence_report.auth_findings?.spf?.status || 'NOT EVALUATED'}
                          </span>
                          <p className="text-[10px] text-slate-500 mt-0.5">
                            {extractionResult.intelligence_report.auth_findings?.spf?.summary || 'No SPF record verified'}
                          </p>
                        </div>
                        <div className="p-2 rounded-lg bg-white border border-slate-200">
                          <span className="text-[10px] font-bold text-slate-500 uppercase block">DKIM</span>
                          <span className="font-mono text-[11px] font-bold text-slate-800">
                            {extractionResult.intelligence_report.auth_findings?.dkim?.status || 'NOT EVALUATED'}
                          </span>
                          <p className="text-[10px] text-slate-500 mt-0.5">
                            {extractionResult.intelligence_report.auth_findings?.dkim?.summary || 'No signature verified'}
                          </p>
                        </div>
                        <div className="p-2 rounded-lg bg-white border border-slate-200">
                          <span className="text-[10px] font-bold text-slate-500 uppercase block">DMARC</span>
                          <span className="font-mono text-[11px] font-bold text-slate-800">
                            {extractionResult.intelligence_report.auth_findings?.dmarc?.status || 'NOT EVALUATED'}
                          </span>
                          <p className="text-[10px] text-slate-500 mt-0.5">
                            {extractionResult.intelligence_report.auth_findings?.dmarc?.summary || 'No policy enforced'}
                          </p>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Section 2: Origin Assessment & Trust Boundary Audit */}
                  <div className="space-y-2 text-xs">
                    <span className="font-bold text-slate-800 uppercase tracking-wider text-[11px] block border-b border-slate-100 pb-1">
                      2. Origin Assessment & Trust Boundary Audit
                    </span>
                    <div className="p-3 rounded-xl bg-indigo-50/50 border border-indigo-100 text-slate-700 space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-slate-900">
                          Assessed Origin IP: {extractionResult.intelligence_report.origin_ip_candidate || 'None'}
                        </span>
                        <span className="px-2 py-0.5 rounded font-mono font-bold bg-white text-indigo-700 border border-indigo-200 text-[10px]">
                          Confidence: {extractionResult.intelligence_report.confidence_level}
                        </span>
                      </div>
                      <p className="text-[11px] leading-relaxed">
                        {extractionResult.intelligence_report.assessment_summary ||
                          extractionResult.intelligence_report.trust_boundary_analysis?.boundary_explanation}
                      </p>
                      {extractionResult.intelligence_report.evidence_supporting &&
                        extractionResult.intelligence_report.evidence_supporting.length > 0 && (
                          <div className="pt-1">
                            <span className="text-[10px] font-bold uppercase tracking-wider text-indigo-900 block mb-0.5">
                              Corroborating Evidence:
                            </span>
                            <ul className="list-disc pl-4 text-[10px] space-y-0.5 text-slate-600">
                              {extractionResult.intelligence_report.evidence_supporting.map((ev: string, idx: number) => (
                                <li key={idx}>{ev}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                    </div>
                  </div>

                  {/* Section 3: Sender Privacy Architecture */}
                  <div className="space-y-2 text-xs">
                    <span className="font-bold text-slate-800 uppercase tracking-wider text-[11px] block border-b border-slate-100 pb-1">
                      3. Sender Privacy & Client IP Withholding
                    </span>
                    <div className="p-3 rounded-xl bg-purple-50/50 border border-purple-100 text-slate-700 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-purple-900">
                          Provider: {extractionResult.intelligence_report.sender_privacy?.provider || 'Standard Mail Gateway'}
                        </span>
                        <span className="text-[10px] font-semibold px-2 py-0.5 rounded bg-white text-purple-700 border border-purple-200">
                          {extractionResult.intelligence_report.sender_privacy?.is_hidden
                            ? 'Client IP Withheld'
                            : 'Client Disclosed'}
                        </span>
                      </div>
                      <p className="text-[11px] leading-relaxed">
                        {extractionResult.intelligence_report.sender_privacy?.explanation}
                      </p>
                    </div>
                  </div>

                  {/* Section 4: Geographic & ASN Edge Network Assessment */}
                  <div className="space-y-2 text-xs">
                    <span className="font-bold text-slate-800 uppercase tracking-wider text-[11px] block border-b border-slate-100 pb-1">
                      4. Geographic & Autonomous System Network Assessment
                    </span>
                    <div className="p-3 rounded-xl bg-emerald-50/50 border border-emerald-100 text-slate-700 space-y-1">
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                        <div className="p-2 rounded-lg bg-white border border-emerald-200">
                          <span className="text-[10px] font-bold text-slate-400 uppercase block">Location</span>
                          <span className="font-bold text-slate-800 text-[11px] block mt-0.5">
                            {[
                              extractionResult.intelligence_report.geographical_assessment?.city,
                              extractionResult.intelligence_report.geographical_assessment?.region,
                              extractionResult.intelligence_report.geographical_assessment?.country
                            ]
                              .filter(Boolean)
                              .join(', ') || 'Unresolved'}
                          </span>
                        </div>
                        <div className="p-2 rounded-lg bg-white border border-emerald-200">
                          <span className="text-[10px] font-bold text-slate-400 uppercase block">ASN & Network</span>
                          <span className="font-mono text-slate-800 text-[11px] font-bold block mt-0.5">
                            {extractionResult.intelligence_report.isp_and_asn_info?.asn || 'N/A'}
                          </span>
                          <span className="text-[10px] text-slate-500 block truncate">
                            {extractionResult.intelligence_report.isp_and_asn_info?.isp || 'Unknown ISP'}
                          </span>
                        </div>
                        <div className="p-2 rounded-lg bg-white border border-emerald-200">
                          <span className="text-[10px] font-bold text-slate-400 uppercase block">Network Presence</span>
                          <span className="text-[11px] text-slate-800 block mt-0.5">
                            {extractionResult.intelligence_report.geographical_assessment?.network_presence ||
                              'Autonomous System edge node'}
                          </span>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Section 5: Transit Hops Audit */}
                  <div className="space-y-2 text-xs">
                    <span className="font-bold text-slate-800 uppercase tracking-wider text-[11px] block border-b border-slate-100 pb-1">
                      5. Chronological Transit Chain Audit
                    </span>
                    {extractionResult.intelligence_report.mail_infrastructure_chain &&
                    extractionResult.intelligence_report.mail_infrastructure_chain.length > 0 ? (
                      <div className="overflow-x-auto rounded-xl border border-slate-200 shadow-2xs">
                        <table className="w-full text-left text-xs">
                          <thead className="bg-slate-50 border-b border-slate-200 text-slate-600 font-semibold">
                            <tr>
                              <th className="py-2 px-3">Step</th>
                              <th className="py-2 px-3">Role</th>
                              <th className="py-2 px-3">IP Address</th>
                              <th className="py-2 px-3">From MTA</th>
                              <th className="py-2 px-3">By MTA</th>
                              <th className="py-2 px-3">Location / ASN</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100">
                            {extractionResult.intelligence_report.mail_infrastructure_chain.map(
                              (hop: any, idx: number) => (
                                <tr key={idx} className="hover:bg-slate-50">
                                  <td className="py-2 px-3 font-mono font-semibold text-slate-700">
                                    {hop.step}
                                  </td>
                                  <td className="py-2 px-3">
                                    <span className="font-mono text-[10px] bg-slate-100 px-1.5 py-0.5 rounded text-slate-700">
                                      {hop.role}
                                    </span>
                                  </td>
                                  <td className="py-2 px-3 font-mono font-bold text-slate-900">
                                    {hop.ip}
                                  </td>
                                  <td className="py-2 px-3 font-mono text-[10px] text-slate-600 max-w-[120px] truncate">
                                    {hop.hostname_from || 'N/A'}
                                  </td>
                                  <td className="py-2 px-3 font-mono text-[10px] text-slate-600 max-w-[120px] truncate">
                                    {hop.hostname_by || 'N/A'}
                                  </td>
                                  <td className="py-2 px-3 text-[11px] text-slate-600">
                                    {hop.location} {hop.asn ? `(${hop.asn})` : ''}
                                  </td>
                                </tr>
                              )
                            )}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 text-slate-500 text-[11px]">
                        No intermediate transit hops identified.
                      </div>
                    )}
                  </div>

                  {/* Section 6: Limitations */}
                  {extractionResult.intelligence_report.limitations_and_uncertainties &&
                    extractionResult.intelligence_report.limitations_and_uncertainties.length > 0 && (
                      <div className="space-y-1.5 text-xs pt-1">
                        <span className="font-bold text-slate-700 text-[11px] block">
                          6. Forensic Limitations & Analytical Constraints:
                        </span>
                        <ul className="list-disc pl-4 text-[11px] text-slate-600 space-y-0.5">
                          {extractionResult.intelligence_report.limitations_and_uncertainties.map(
                            (lim: string, i: number) => (
                              <li key={i}>{lim}</li>
                            )
                          )}
                        </ul>
                      </div>
                    )}
                </div>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
};
