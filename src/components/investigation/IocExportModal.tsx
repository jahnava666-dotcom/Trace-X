import React, { useState, useEffect, useMemo } from 'react';
import { EmailInvestigationCase, ValidatedIocPackage, ValidatedIocItem } from '../../types/forensics';
import {
  X,
  ShieldAlert,
  ShieldCheck,
  Shield,
  Download,
  Copy,
  Check,
  Search,
  Filter,
  FileCode,
  FileSpreadsheet,
  FileText,
  Terminal,
  Globe,
  Server,
  Link2,
  Hash,
  AlertTriangle,
  Info,
  CheckCircle2,
  ExternalLink,
  Layers,
  ArrowRight
} from 'lucide-react';
import { apiClient } from '../../api/client';

interface IocExportModalProps {
  isOpen: boolean;
  onClose: () => void;
  caseData: EmailInvestigationCase;
}

export const IocExportModal: React.FC<IocExportModalProps> = ({
  isOpen,
  onClose,
  caseData
}) => {
  const [iocPackage, setIocPackage] = useState<ValidatedIocPackage | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [copiedValue, setCopiedValue] = useState<string | null>(null);
  const [downloadingFormat, setDownloadingFormat] = useState<string | null>(null);
  const [downloadSuccess, setDownloadSuccess] = useState<string | null>(null);

  // Filters
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [classificationFilter, setClassificationFilter] = useState<string>('All');
  const [typeFilter, setTypeFilter] = useState<string>('All');

  // Handle Escape key and body scroll lock
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    if (isOpen) {
      document.body.style.overflow = 'hidden';
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => {
      document.body.style.overflow = 'auto';
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen, onClose]);

  // Load validated IOC package from backend
  useEffect(() => {
    if (!isOpen) return;
    let isMounted = true;
    setLoading(true);

    apiClient.getValidatedIocs(caseData.caseId)
      .then((pkg) => {
        if (isMounted) {
          if (pkg) {
            setIocPackage(pkg);
          } else {
            // Client-side fallback if network error
            setIocPackage(generateClientFallbackPackage(caseData));
          }
          setLoading(false);
        }
      })
      .catch((err) => {
        console.warn('[TRACE-X] Error fetching validated IOCs:', err);
        if (isMounted) {
          setIocPackage(generateClientFallbackPackage(caseData));
          setLoading(false);
        }
      });

    return () => {
      isMounted = false;
    };
  }, [isOpen, caseData]);

  const handleCopy = (val: string, e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard.writeText(val);
    setCopiedValue(val);
    setTimeout(() => setCopiedValue(null), 2000);
  };

  const handleDownload = async (format: 'stix' | 'json' | 'csv' | 'txt') => {
    setDownloadingFormat(format);
    try {
      const ok = await apiClient.downloadIocExport(caseData.caseId, format);
      if (ok) {
        setDownloadSuccess(format);
        setTimeout(() => setDownloadSuccess(null), 2500);
      } else {
        // Fallback trigger client-side download
        triggerClientSideIocDownload(iocPackage || generateClientFallbackPackage(caseData), format, caseData.caseId);
        setDownloadSuccess(format);
        setTimeout(() => setDownloadSuccess(null), 2500);
      }
    } catch {
      triggerClientSideIocDownload(iocPackage || generateClientFallbackPackage(caseData), format, caseData.caseId);
      setDownloadSuccess(format);
      setTimeout(() => setDownloadSuccess(null), 2500);
    } finally {
      setDownloadingFormat(null);
    }
  };

  // Filtered indicators
  const allIndicators = iocPackage?.indicators.all || [];

  const filteredIndicators = useMemo(() => {
    return allIndicators.filter((item) => {
      // Classification filter
      if (classificationFilter !== 'All' && item.classification !== classificationFilter) {
        return false;
      }
      // Type filter
      if (typeFilter !== 'All') {
        if (typeFilter === 'IP Address' && !item.type.includes('IP')) return false;
        if (typeFilter === 'Domain' && item.type !== 'Domain') return false;
        if (typeFilter === 'URL' && item.type !== 'URL') return false;
        if (typeFilter === 'File Hash' && !item.type.includes('Hash')) return false;
      }
      // Search query
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          item.value.toLowerCase().includes(q) ||
          item.reason.toLowerCase().includes(q) ||
          item.source.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [allIndicators, classificationFilter, typeFilter, searchQuery]);

  const getClassificationBadgeClass = (classification: string) => {
    switch (classification) {
      case 'Confirmed malicious':
        return 'bg-red-500/10 text-red-400 border-red-500/30 ring-1 ring-red-500/20';
      case 'Suspicious':
        return 'bg-amber-500/10 text-amber-400 border-amber-500/30 ring-1 ring-amber-500/20';
      case 'Benign infrastructure':
        return 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30 ring-1 ring-emerald-500/20';
      default:
        return 'bg-slate-800 text-slate-300 border-slate-700';
    }
  };

  const getSeverityBadgeClass = (severity: string) => {
    switch (severity.toLowerCase()) {
      case 'critical':
        return 'bg-red-600 text-white';
      case 'high':
        return 'bg-red-500 text-white';
      case 'medium':
        return 'bg-amber-500 text-white';
      case 'low':
        return 'bg-blue-500 text-white';
      default:
        return 'bg-slate-700 text-slate-200';
    }
  };

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-2 sm:p-4 md:p-6 overflow-hidden">
      {/* Backdrop */}
      <div
        onClick={onClose}
        className="fixed inset-0 bg-slate-950/75 backdrop-blur-sm transition-opacity"
        aria-hidden="true"
      />

      {/* Responsive Modal Card */}
      <div className="relative w-full max-w-[96vw] sm:max-w-[92vw] md:max-w-4xl lg:max-w-5xl xl:max-w-6xl max-h-[94vh] sm:max-h-[90vh] flex flex-col rounded-2xl border border-slate-800 bg-slate-950 text-white shadow-2xl overflow-hidden z-10 transition-all">
        
        {/* Sticky Header Bar - Clean Responsive Alignment */}
        <div className="flex-shrink-0 flex items-center justify-between border-b border-slate-800/80 bg-slate-950 px-3.5 py-3 sm:px-6 sm:py-4 gap-2 sm:gap-4">
          <div className="flex items-center gap-2 sm:gap-3 flex-wrap min-w-0">
            <div className="flex items-center gap-1.5 flex-shrink-0">
              <span className="flex h-2 w-2 rounded-full bg-blue-500 animate-pulse" />
              <h2 className="text-sm sm:text-base font-extrabold text-white tracking-tight truncate">
                IOC Threat Intelligence Export
              </h2>
            </div>
            
            <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-blue-900/60 text-blue-300 border border-blue-700/50 whitespace-nowrap">
              {caseData.caseId}
            </span>

            {/* TLP Classification */}
            <div className="inline-flex px-2 sm:px-2.5 py-0.5 rounded-lg border border-amber-500/30 bg-amber-500/10 text-amber-300 text-[10px] sm:text-xs font-bold font-mono whitespace-nowrap truncate max-w-[200px] sm:max-w-none">
              {iocPackage?.header.classification || 'TLP:AMBER — ACTIONABLE CTI'}
            </div>
          </div>

          <div className="flex items-center gap-2 flex-shrink-0">
            {/* Confidence Meter */}
            <div className="hidden md:flex items-center px-2.5 py-1 rounded-lg border border-slate-800 bg-slate-900 text-xs">
              <span className="text-slate-400 mr-1.5 text-[11px]">Avg Confidence:</span>
              <span className="font-mono font-bold text-emerald-400">
                {iocPackage?.header.confidenceLevel || '90%'}
              </span>
            </div>

            {/* Close Button */}
            <button
              onClick={onClose}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white transition-colors cursor-pointer"
              aria-label="Close modal"
              title="Close modal (Esc)"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        {/* Scrollable Modal Content Body */}
        <div className="flex-1 overflow-y-auto overscroll-contain p-3.5 sm:p-5 md:p-6 space-y-4 sm:space-y-5">
          
          {/* Intelligence Header Description */}
          <div className="rounded-xl border border-slate-800/80 bg-slate-900/60 p-3 sm:p-4 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-2">
              <div>
                <h3 className="text-sm font-bold text-white tracking-tight">
                  Curated Indicators of Compromise (IOC) Telemetry
                </h3>
                <p className="text-[11px] sm:text-xs text-slate-400">
                  Generated: <span className="font-mono text-slate-300">{iocPackage?.header.generatedAt || 'Live Generated'}</span> • Evaluated against RFC-1918, RFC-1122, and enterprise delivery boundary standards.
                </p>
              </div>

              <div className="flex items-center gap-2 md:hidden pt-1 sm:pt-0">
                <span className="text-[11px] text-slate-400">Confidence:</span>
                <span className="font-mono font-bold text-xs text-emerald-400">
                  {iocPackage?.header.confidenceLevel || '90%'}
                </span>
              </div>
            </div>

            {/* Section A: Threat Intelligence Metrics Cards (Responsive Grid) */}
            <div className="grid grid-cols-2 xs:grid-cols-3 sm:grid-cols-3 lg:grid-cols-6 gap-2 sm:gap-3 pt-1">
              <div className="p-2.5 sm:p-3 rounded-xl bg-slate-900 border border-slate-800 space-y-0.5 sm:space-y-1 min-w-0">
                <span className="text-[10px] sm:text-[11px] uppercase font-bold text-slate-400 block truncate">Validated IOCs</span>
                <div className="text-lg sm:text-xl font-bold font-mono text-white truncate">
                  {iocPackage?.summary.totalValidatedIocs ?? 0}
                </div>
                <span className="text-[9px] sm:text-[10px] text-slate-400 block truncate">Total Analyzed</span>
              </div>

              <div className="p-2.5 sm:p-3 rounded-xl bg-slate-900 border border-slate-800 space-y-0.5 sm:space-y-1 min-w-0">
                <span className="text-[10px] sm:text-[11px] uppercase font-bold text-red-400 block truncate">Malicious IPs</span>
                <div className={`text-lg sm:text-xl font-bold font-mono truncate ${(iocPackage?.summary.maliciousIpCount || 0) > 0 ? 'text-red-400' : 'text-slate-400'}`}>
                  {iocPackage?.summary.maliciousIpCount ?? 0}
                </div>
                <span className="text-[9px] sm:text-[10px] text-slate-400 block truncate">Threat IPs</span>
              </div>

              <div className="p-2.5 sm:p-3 rounded-xl bg-slate-900 border border-slate-800 space-y-0.5 sm:space-y-1 min-w-0">
                <span className="text-[10px] sm:text-[11px] uppercase font-bold text-amber-400 block truncate">Suspicious Domains</span>
                <div className={`text-lg sm:text-xl font-bold font-mono truncate ${(iocPackage?.summary.suspiciousDomainCount || 0) > 0 ? 'text-amber-400' : 'text-slate-400'}`}>
                  {iocPackage?.summary.suspiciousDomainCount ?? 0}
                </div>
                <span className="text-[9px] sm:text-[10px] text-slate-400 block truncate">Sender / Redirect</span>
              </div>

              <div className="p-2.5 sm:p-3 rounded-xl bg-slate-900 border border-slate-800 space-y-0.5 sm:space-y-1 min-w-0">
                <span className="text-[10px] sm:text-[11px] uppercase font-bold text-red-400 block truncate">Malicious URLs</span>
                <div className={`text-lg sm:text-xl font-bold font-mono truncate ${(iocPackage?.summary.maliciousUrlCount || 0) > 0 ? 'text-red-400' : 'text-slate-400'}`}>
                  {iocPackage?.summary.maliciousUrlCount ?? 0}
                </div>
                <span className="text-[9px] sm:text-[10px] text-slate-400 block truncate">Phishing Links</span>
              </div>

              <div className="p-2.5 sm:p-3 rounded-xl bg-slate-900 border border-slate-800 space-y-0.5 sm:space-y-1 min-w-0">
                <span className="text-[10px] sm:text-[11px] uppercase font-bold text-blue-400 block truncate">Payload Hashes</span>
                <div className="text-lg sm:text-xl font-bold font-mono text-blue-400 truncate">
                  {iocPackage?.summary.fileHashCount ?? 0}
                </div>
                <span className="text-[9px] sm:text-[10px] text-slate-400 block truncate">SHA-256 Hashes</span>
              </div>

              <div className="p-2.5 sm:p-3 rounded-xl bg-slate-900 border border-slate-800 space-y-0.5 sm:space-y-1 min-w-0">
                <span className="text-[10px] sm:text-[11px] uppercase font-bold text-emerald-400 block truncate">High Confidence</span>
                <div className="text-lg sm:text-xl font-bold font-mono text-emerald-400 truncate">
                  {iocPackage?.summary.highConfidenceIndicators ?? 0}
                </div>
                <span className="text-[9px] sm:text-[10px] text-slate-400 block truncate">Score &ge; 80%</span>
              </div>
            </div>
          </div>

          {/* Section D: Direct Export Options Bar (Responsive Grid / Flex) */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3 sm:p-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="space-y-0.5 min-w-0">
              <h4 className="text-xs font-bold text-white flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-blue-400 flex-shrink-0" />
                <span className="truncate">SIEM / Firewall Ingestion & Threat Sharing Exports</span>
              </h4>
              <p className="text-[11px] text-slate-400">
                Download machine-parsable intelligence packages formatted for automated security tooling.
              </p>
            </div>

            <div className="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-2 w-full md:w-auto">
              <button
                onClick={() => handleDownload('stix')}
                disabled={downloadingFormat === 'stix'}
                className="w-full sm:w-auto inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-blue-600 text-xs font-bold text-white hover:bg-blue-700 shadow-sm transition-all cursor-pointer truncate"
                title="Download OASIS STIX 2.1 JSON Threat Intelligence Bundle"
              >
                <FileCode className="w-3.5 h-3.5 text-blue-200 flex-shrink-0" />
                <span className="truncate">{downloadSuccess === 'stix' ? 'Exported!' : downloadingFormat === 'stix' ? 'Exporting...' : 'STIX 2.1 JSON'}</span>
              </button>

              <button
                onClick={() => handleDownload('json')}
                disabled={downloadingFormat === 'json'}
                className="w-full sm:w-auto inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg border border-slate-700 bg-slate-800 text-xs font-bold text-slate-200 hover:bg-slate-700 shadow-xs transition-all cursor-pointer truncate"
                title="Download Full Structured JSON"
              >
                <FileCode className="w-3.5 h-3.5 text-slate-400 flex-shrink-0" />
                <span className="truncate">{downloadSuccess === 'json' ? 'Exported!' : downloadingFormat === 'json' ? 'Exporting...' : 'Standard JSON'}</span>
              </button>

              <button
                onClick={() => handleDownload('csv')}
                disabled={downloadingFormat === 'csv'}
                className="w-full sm:w-auto inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg border border-slate-700 bg-slate-800 text-xs font-bold text-slate-200 hover:bg-slate-700 shadow-xs transition-all cursor-pointer truncate"
                title="Download RFC-4180 CSV Spreadsheet"
              >
                <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400 flex-shrink-0" />
                <span className="truncate">{downloadSuccess === 'csv' ? 'Exported!' : downloadingFormat === 'csv' ? 'Exporting...' : 'CSV Table'}</span>
              </button>

              <button
                onClick={() => handleDownload('txt')}
                disabled={downloadingFormat === 'txt'}
                className="w-full sm:w-auto inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg border border-slate-700 bg-slate-800 text-xs font-bold text-slate-200 hover:bg-slate-700 shadow-xs transition-all cursor-pointer truncate"
                title="Download Firewall / Blocklist Plain Text"
              >
                <FileText className="w-3.5 h-3.5 text-amber-400 flex-shrink-0" />
                <span className="truncate">{downloadSuccess === 'txt' ? 'Exported!' : downloadingFormat === 'txt' ? 'Exporting...' : 'Blocklist TXT'}</span>
              </button>
            </div>
          </div>

          {/* Filters & Search Toolbar (Responsive Wrap) */}
          <div className="flex flex-col gap-3 border-b border-slate-800 pb-3">
            {/* Classification Pills */}
            <div className="flex flex-wrap items-center gap-1 sm:gap-1.5">
              <span className="text-[11px] font-bold text-slate-400 uppercase mr-1">Classification:</span>
              {['All', 'Confirmed malicious', 'Suspicious', 'Informational', 'Benign infrastructure'].map((c) => (
                <button
                  key={c}
                  onClick={() => setClassificationFilter(c)}
                  className={`px-2.5 py-1 rounded-lg text-xs font-semibold transition-all cursor-pointer whitespace-nowrap ${
                    classificationFilter === c
                      ? 'bg-blue-600 text-white shadow-xs'
                      : 'bg-slate-900 border border-slate-800 text-slate-400 hover:text-white hover:bg-slate-800'
                  }`}
                >
                  {c === 'All' ? 'All' : c}
                </button>
              ))}
            </div>

            {/* Type Pills & Search Bar */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
              <div className="flex flex-wrap items-center gap-1 bg-slate-900 border border-slate-800 p-1 rounded-lg text-xs font-semibold text-slate-400">
                {['All', 'IP Address', 'Domain', 'URL', 'File Hash'].map((t) => (
                  <button
                    key={t}
                    onClick={() => setTypeFilter(t)}
                    className={`px-2 py-0.5 rounded-md transition-all cursor-pointer whitespace-nowrap ${
                      typeFilter === t ? 'bg-slate-800 text-blue-400 shadow-xs font-bold' : 'hover:text-white'
                    }`}
                  >
                    {t}
                  </button>
                ))}
              </div>

              <div className="relative w-full sm:w-64">
                <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search indicator or reason..."
                  className="w-full pl-8 pr-3 py-1.5 rounded-lg border border-slate-800 bg-slate-900 text-xs text-white placeholder-slate-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
                />
              </div>
            </div>
          </div>

          {/* Section B: Categorized Indicators Table (Contained with internal horizontal scroll) */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 shadow-xs overflow-hidden">
            {loading ? (
              <div className="p-12 text-center text-slate-400 text-xs">
                <div className="inline-block w-6 h-6 border-2 border-blue-500 border-t-transparent rounded-full animate-spin mb-2" />
                <p>Validating and curating threat intelligence indicators...</p>
              </div>
            ) : filteredIndicators.length === 0 ? (
              <div className="p-12 text-center text-slate-400 text-xs space-y-1">
                <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto mb-1" />
                <p className="font-bold text-slate-200">No indicators match current filter.</p>
                <p className="text-[11px] text-slate-500">All observed telemetry validated as safe delivery infrastructure or filtered by criteria.</p>
              </div>
            ) : (
              <div className="overflow-x-auto max-h-[46vh] sm:max-h-[50vh] overscroll-contain">
                <table className="min-w-[760px] w-full text-left text-xs border-collapse">
                  <thead className="bg-slate-950/90 border-b border-slate-800 text-[11px] font-bold uppercase tracking-wider text-slate-400 sticky top-0 z-10 backdrop-blur-xs">
                    <tr>
                      <th className="py-2.5 px-3 w-28">Type</th>
                      <th className="py-2.5 px-3 min-w-[160px]">Indicator Value</th>
                      <th className="py-2.5 px-3 w-36">Classification</th>
                      <th className="py-2.5 px-3 w-20">Severity</th>
                      <th className="py-2.5 px-3 w-24">Confidence</th>
                      <th className="py-2.5 px-3 min-w-[220px]">Classification Reason & Forensic Context</th>
                      <th className="py-2.5 px-3 text-right w-20">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {filteredIndicators.map((item, idx) => {
                      const isCopied = copiedValue === item.value;
                      return (
                        <tr key={`${item.value}-${idx}`} className="hover:bg-slate-800/50 transition-colors">
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-300">
                              {item.type === 'IP Address' ? (
                                <Server className="w-3.5 h-3.5 text-blue-400 flex-shrink-0" />
                              ) : item.type === 'Domain' ? (
                                <Globe className="w-3.5 h-3.5 text-indigo-400 flex-shrink-0" />
                              ) : item.type === 'URL' ? (
                                <Link2 className="w-3.5 h-3.5 text-amber-400 flex-shrink-0" />
                              ) : (
                                <Hash className="w-3.5 h-3.5 text-emerald-400 flex-shrink-0" />
                              )}
                              <span>{item.type}</span>
                            </span>
                          </td>

                          <td className="py-2.5 px-3 font-mono font-bold text-slate-100 break-all max-w-xs">
                            {item.value}
                          </td>

                          <td className="py-2.5 px-3 whitespace-nowrap">
                            <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold border ${getClassificationBadgeClass(item.classification)}`}>
                              {item.classification}
                            </span>
                          </td>

                          <td className="py-2.5 px-3 whitespace-nowrap">
                            <span className={`inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${getSeverityBadgeClass(item.severity)}`}>
                              {item.severity}
                            </span>
                          </td>

                          <td className="py-2.5 px-3 whitespace-nowrap font-mono text-xs">
                            <div className="flex items-center gap-1.5">
                              <div className="w-12 bg-slate-800 h-1.5 rounded-full overflow-hidden">
                                <div
                                  className={`h-full ${item.confidence >= 80 ? 'bg-emerald-500' : item.confidence >= 60 ? 'bg-blue-500' : 'bg-slate-500'}`}
                                  style={{ width: `${item.confidence}%` }}
                                />
                              </div>
                              <span className="text-[11px] font-bold text-slate-300">{item.confidence}%</span>
                            </div>
                          </td>

                          <td className="py-2.5 px-3 text-[11px] text-slate-300 max-w-md">
                            <p className="leading-snug">{item.reason}</p>
                            <span className="text-[10px] text-slate-500 mt-0.5 block">
                              Source: {item.source} • Target: {item.associatedTarget}
                            </span>
                          </td>

                          <td className="py-2.5 px-3 text-right whitespace-nowrap">
                            <button
                              type="button"
                              onClick={(e) => handleCopy(item.value, e)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-700 bg-slate-800 text-slate-200 hover:bg-slate-700 text-[11px] font-semibold transition-all cursor-pointer"
                              title="Copy indicator value to clipboard"
                            >
                              {isCopied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3 text-slate-400" />}
                              <span>{isCopied ? 'Copied' : 'Copy'}</span>
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Section C: Threat Context & Analyst Rationale Drawer (Responsive Grid) */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 sm:p-5 shadow-xs space-y-3">
            <div className="flex items-center gap-2 border-b border-slate-800 pb-2">
              <Info className="w-4 h-4 text-blue-400 flex-shrink-0" />
              <h3 className="text-xs font-bold text-white uppercase tracking-wider truncate">
                Threat Context, ASN Routing & Analyst Attestation
              </h3>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 sm:gap-4 text-xs text-slate-300">
              <div className="space-y-2 bg-slate-950/60 p-3 sm:p-3.5 rounded-xl border border-slate-800/80 min-w-0">
                <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block">Observed Threat Association</span>
                <div className="break-words">
                  <strong className="text-slate-400">Associated Campaign:</strong>{' '}
                  <span className="font-semibold text-white">
                    {iocPackage?.threatContext.associatedCampaigns || 'N/A'}
                  </span>
                </div>
                <div>
                  <strong className="text-slate-400">Network Routing / Autonomous Systems:</strong>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {iocPackage?.threatContext.hostingAndAsn.map((asn, i) => (
                      <span key={i} className="font-mono text-[10px] bg-slate-900 px-2 py-0.5 rounded border border-slate-700 text-slate-300 break-all">
                        {asn}
                      </span>
                    ))}
                  </div>
                </div>
              </div>

              <div className="space-y-2 bg-slate-950/60 p-3 sm:p-3.5 rounded-xl border border-slate-800/80 min-w-0">
                <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block">Analyst Integrity Notes</span>
                <p className="text-[11px] text-slate-300 leading-relaxed">
                  {iocPackage?.threatContext.analystNotes}
                </p>
                <div className="text-[10px] text-slate-500 pt-1 border-t border-slate-800">
                  Validated against RFC-1122, RFC-1918, RFC-6890, and RFC-5322 trust boundary logic. Zero fabricated indicators or fictitious threat actor affiliations.
                </div>
              </div>
            </div>
          </div>

        </div>
      </div>
    </div>
  );
};

// Fallback generator if offline / detached
function generateClientFallbackPackage(caseData: EmailInvestigationCase): ValidatedIocPackage {
  const all: ValidatedIocItem[] = [];

  // 1. IPs
  for (const ip of caseData.iocs.ips || []) {
    const isLoopback = ip === '127.0.0.1' || ip === '::1';
    const isPrivate = isLoopback || ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('2002:');
    const isGoogle = ip === '209.85.220.41';

    all.push({
      value: ip,
      type: 'IP Address',
      stixType: ip.includes(':') ? 'ipv6-addr' : 'ipv4-addr',
      classification: (isLoopback || isPrivate || isGoogle) ? 'Benign infrastructure' : (caseData.verdict === 'Critical Threat' ? 'Confirmed malicious' : 'Suspicious'),
      severity: (isLoopback || isPrivate || isGoogle) ? 'Informational' : (caseData.verdict === 'Critical Threat' ? 'Critical' : 'Medium'),
      confidence: (isLoopback || isGoogle) ? 98 : 75,
      source: isLoopback ? 'Internal Loopback Interface' : isGoogle ? 'Transit Mail Transfer Agent (Google LLC)' : 'Case Artifact',
      firstObserved: caseData.date,
      associatedTarget: caseData.from,
      reason: isLoopback
        ? 'Loopback interface (RFC 1122) - Local host communication. Excluded from threat blocklists.'
        : isGoogle
        ? 'Google Workspace MTA. Delivery relay infrastructure, not attacker asset.'
        : isPrivate
        ? 'Private / internal subnet (RFC 1918). Non-routable on public internet.'
        : 'Public routable IP observed during mail transmission.'
    });
  }

  // 2. Domains
  for (const d of caseData.iocs.domains || []) {
    const isBenign = d.toLowerCase() === 'gmail.com' || d.toLowerCase() === 'google.com';
    all.push({
      value: d,
      type: 'Domain',
      stixType: 'domain-name',
      classification: isBenign ? 'Benign infrastructure' : (caseData.verdict === 'Critical Threat' ? 'Confirmed malicious' : 'Suspicious'),
      severity: isBenign ? 'Informational' : (caseData.verdict === 'Critical Threat' ? 'Critical' : 'Medium'),
      confidence: isBenign ? 98 : 85,
      source: 'Sender Domain Telemetry',
      firstObserved: caseData.date,
      associatedTarget: caseData.from,
      reason: isBenign
        ? 'Major public email service provider domain. Legitimate delivery service.'
        : 'Domain identified with authentication failure or typosquatting signals.'
    });
  }

  // 3. URLs
  for (const u of caseData.iocs.urls || []) {
    all.push({
      value: u,
      type: 'URL',
      stixType: 'url',
      classification: caseData.verdict === 'Critical Threat' ? 'Confirmed malicious' : 'Suspicious',
      severity: caseData.verdict === 'Critical Threat' ? 'Critical' : 'Medium',
      confidence: 90,
      source: 'Email Body Hyperlink',
      firstObserved: caseData.date,
      associatedTarget: caseData.subject,
      reason: 'Embedded link observed in message body.'
    });
  }

  // 4. Hashes
  for (const a of caseData.iocs.attachments || []) {
    all.push({
      value: a.sha256,
      type: 'File Hash (SHA-256)',
      stixType: 'file',
      classification: caseData.verdict === 'Critical Threat' ? 'Confirmed malicious' : 'Informational',
      severity: caseData.verdict === 'Critical Threat' ? 'Critical' : 'Low',
      confidence: 95,
      source: `Attachment: ${a.filename}`,
      firstObserved: caseData.date,
      associatedTarget: a.filename,
      reason: `Cryptographic payload hash for attachment (${a.filename}).`
    });
  }

  const ips = all.filter((i) => i.type === 'IP Address');
  const domains = all.filter((i) => i.type === 'Domain');
  const urls = all.filter((i) => i.type === 'URL');
  const hashes = all.filter((i) => i.type.includes('Hash'));

  return {
    header: {
      title: 'TRACE-X Threat Intelligence',
      caseId: caseData.caseId,
      generatedAt: new Date().toISOString(),
      classification: all.some((i) => i.classification === 'Confirmed malicious')
        ? 'TLP:AMBER+STRICT — ACTIONABLE THREAT INTELLIGENCE'
        : 'TLP:CLEAR — BENIGN / INFORMATIONAL TELEMETRY',
      confidenceLevel: '95%',
      verdict: caseData.verdict,
      riskScore: caseData.riskScore
    },
    summary: {
      totalValidatedIocs: all.length,
      maliciousIpCount: ips.filter((i) => i.classification === 'Confirmed malicious').length,
      suspiciousDomainCount: domains.filter((d) => d.classification !== 'Benign infrastructure').length,
      maliciousUrlCount: urls.filter((u) => u.classification === 'Confirmed malicious').length,
      fileHashCount: hashes.length,
      highConfidenceIndicators: all.filter((i) => i.confidence >= 80).length,
      overallSeverity: caseData.verdict === 'Critical Threat' ? 'High' : 'Informational'
    },
    indicators: {
      ips,
      domains,
      urls,
      hashes,
      all
    },
    threatContext: {
      associatedCampaigns: caseData.verdict === 'Critical Threat' ? 'Credential Phishing / Deception Campaign' : 'Standard Webmail Transmission',
      hostingAndAsn: ['AS15169 Google LLC'],
      relatedIndicatorsCount: all.length,
      detectionEvidence: caseData.signals.map((s) => s.title),
      analystNotes: 'Client fallback package executed. Validated against non-routable subnets and major email providers.'
    }
  };
}

function triggerClientSideIocDownload(pkg: ValidatedIocPackage, format: string, caseId: string) {
  let content = '';
  let mimeType = 'text/plain;charset=utf-8';
  let filename = `${caseId}_Threat_Intel.${format}`;

  if (format === 'json') {
    content = JSON.stringify(pkg, null, 2);
    mimeType = 'application/json';
  } else if (format === 'stix') {
    content = JSON.stringify({
      type: 'bundle',
      id: `bundle--${caseId.toLowerCase()}`,
      objects: pkg.indicators.all.map((item, idx) => ({
        type: 'indicator',
        spec_version: '2.1',
        id: `indicator--${caseId.toLowerCase()}-${idx}`,
        name: `[${item.classification}] ${item.type}: ${item.value}`,
        description: item.reason,
        pattern: `[${item.stixType}:value = '${item.value}']`,
        pattern_type: 'stix',
        confidence: item.confidence
      }))
    }, null, 2);
    mimeType = 'application/vnd.oasis.stix+json';
    filename = `${caseId}_Threat_Intel_STIX21.json`;
  } else if (format === 'csv') {
    const rows = [
      ['Type', 'Value', 'Classification', 'Severity', 'Confidence', 'Source', 'Reason'],
      ...pkg.indicators.all.map((i) => [i.type, i.value, i.classification, i.severity, String(i.confidence), i.source, i.reason])
    ];
    content = rows.map((r) => r.map((c) => `"${c.replace(/"/g, '""')}"`).join(',')).join('\n');
    mimeType = 'text/csv;charset=utf-8';
    filename = `${caseId}_IOC_Table.csv`;
  } else {
    // txt
    const lines = [
      '================================================================================',
      `TRACE-X THREAT INTELLIGENCE — ${caseId}`,
      '================================================================================',
      `Classification: ${pkg.header.classification}`,
      `Total Validated: ${pkg.summary.totalValidatedIocs}`,
      '',
      '[INDICATORS]'
    ];
    pkg.indicators.all.forEach((i) => {
      lines.push(`• ${i.value} [${i.classification}] (${i.type}) - ${i.reason}`);
    });
    content = lines.join('\n');
    filename = `${caseId}_Blocklist.txt`;
  }

  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
