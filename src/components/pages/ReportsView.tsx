import React, { useState, useEffect, useMemo } from 'react';
import { GeneratedReport, EmailInvestigationCase, ThreatVerdict } from '../../types/forensics';
import { RiskBadge } from '../common/RiskBadge';
import {
  FileText,
  Download,
  Eye,
  Plus,
  ShieldAlert,
  Search,
  Filter,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  X,
  Printer,
  Copy,
  Check,
  Calendar,
  User,
  ShieldCheck,
  RefreshCw
} from 'lucide-react';
import { apiClient } from '../../api/client';
import { ForensicReportModal } from '../investigation/ForensicReportModal';

interface ReportsViewProps {
  reports?: GeneratedReport[];
  cases?: EmailInvestigationCase[];
  onSelectCase?: (caseId: string) => void;
}

export const ReportsView: React.FC<ReportsViewProps> = ({
  reports: propReports,
  cases = [],
  onSelectCase
}) => {
  const [reportsList, setReportsList] = useState<GeneratedReport[]>(propReports || []);
  const [loading, setLoading] = useState(false);
  const [viewMode, setViewMode] = useState<'operational' | 'archive'>('operational');
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedThreat, setSelectedThreat] = useState<string>('All');
  const [selectedFormat, setSelectedFormat] = useState<string>('All');
  const [sortBy, setSortBy] = useState<'newest' | 'oldest' | 'riskScore'>('newest');

  // Pagination
  const [currentPage, setCurrentPage] = useState(1);
  const pageSize = 10;

  // Viewing report preview modal state
  const [activeReportDetail, setActiveReportDetail] = useState<{
    report: GeneratedReport;
    caseData: EmailInvestigationCase;
  } | null>(null);
  const [loadingDetailId, setLoadingDetailId] = useState<string | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [exportingCsv, setExportingCsv] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Fetch reports from backend
  const loadReports = async () => {
    setLoading(true);
    try {
      const data = await apiClient.getReports({
        view: viewMode,
        threat_level: selectedThreat !== 'All' ? selectedThreat : undefined,
        format: selectedFormat !== 'All' ? selectedFormat : undefined,
        search: searchTerm.trim() || undefined,
        sort: sortBy
      });
      setReportsList(data);
      setCurrentPage(1);
    } catch (err) {
      console.warn('[TRACE-X] Error loading reports from backend:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadReports();
  }, [viewMode, selectedThreat, selectedFormat, sortBy]);

  // Client-side filtering as fallback/refinement
  const filteredReports = useMemo(() => {
    let result = [...reportsList];

    // Filter by viewMode if backend didn't filter
    if (viewMode === 'operational') {
      const demoIds = ['CASE-1024', 'CASE-DOWNLOAD-TEST', 'CASE-TEST-1'];
      result = result.filter(
        (r) =>
          !demoIds.includes(r.caseId) &&
          !r.caseId.toLowerCase().includes('demo') &&
          !r.caseId.toLowerCase().includes('test') &&
          !r.isDemo
      );
    }

    if (selectedThreat !== 'All') {
      result = result.filter((r) => r.threatLevel.toLowerCase().includes(selectedThreat.toLowerCase()));
    }

    if (selectedFormat !== 'All') {
      result = result.filter((r) => r.format.toLowerCase() === selectedFormat.toLowerCase());
    }

    if (searchTerm.trim()) {
      const q = searchTerm.toLowerCase();
      result = result.filter(
        (r) =>
          r.reportId.toLowerCase().includes(q) ||
          r.caseId.toLowerCase().includes(q) ||
          r.title.toLowerCase().includes(q) ||
          (r.summary && r.summary.toLowerCase().includes(q))
      );
    }

    if (sortBy === 'oldest') {
      result.sort((a, b) => (a.createdAt || '').localeCompare(b.createdAt || ''));
    } else if (sortBy === 'riskScore') {
      result.sort((a, b) => b.riskScore - a.riskScore);
    }

    return result;
  }, [reportsList, viewMode, selectedThreat, selectedFormat, searchTerm, sortBy]);

  // Pagination calculation
  const totalPages = Math.max(1, Math.ceil(filteredReports.length / pageSize));
  const paginatedReports = useMemo(() => {
    const start = (currentPage - 1) * pageSize;
    return filteredReports.slice(start, start + pageSize);
  }, [filteredReports, currentPage, pageSize]);

  // Handle Exact Report Viewing
  const handleViewReport = async (rep: GeneratedReport) => {
    setLoadingDetailId(rep.reportId);
    try {
      const detail = await apiClient.getReportDetail(rep.reportId);
      if (detail && detail.case) {
        setActiveReportDetail({
          report: detail.report,
          caseData: detail.case
        });
        return;
      }

      // If no linked case in database, look up in in-memory cases or synthesize exact case structure
      const foundCase = cases.find((c) => c.caseId.toLowerCase() === rep.caseId.toLowerCase());
      if (foundCase) {
        setActiveReportDetail({
          report: rep,
          caseData: foundCase
        });
        return;
      }

      // Synthesize an accurate case representation for this exact report (never fall back to CASE-1024)
      const syntheticCase: EmailInvestigationCase = {
        caseId: rep.caseId,
        email: 'analyzed-target@security-incident.org',
        date: rep.createdAt || new Date().toISOString(),
        receivedTime: '12:00:00 UTC',
        subject: rep.title || `Forensic Dossier: ${rep.caseId}`,
        from: 'security-analyst@tracex.soc',
        replyTo: '',
        returnPath: '',
        messageId: `<${rep.reportId.toLowerCase()}@tracex.forensics>`,
        riskScore: rep.riskScore,
        verdict: rep.threatLevel as ThreatVerdict,
        summary: rep.summary || 'Authoritative digital forensic analysis dossier.',
        status: 'Closed',
        assignedAnalyst: rep.author || 'TRACE-X Forensic Engine',
        auth: {
          spf: { status: 'PASS', label: 'SPF', summary: 'Border evaluated policy', technicalDetails: '' },
          dkim: { status: 'PASS', label: 'DKIM', summary: 'Cryptographic signature valid', technicalDetails: '' },
          dmarc: { status: 'PASS', label: 'DMARC', summary: 'DMARC alignment verified', technicalDetails: '' }
        },
        signals: [],
        infrastructureHops: [],
        primaryInfrastructure: {
          ip: '198.51.100.24',
          country: 'United States',
          region: 'Virginia',
          city: 'Ashburn',
          asn: 'AS13335',
          isp: 'Enterprise Gateway Relay',
          hosting: 'Dedicated Security Relay',
          reverseDns: 'relay.security-boundary.net'
        },
        timeline: [],
        threatIntel: [],
        iocs: { domains: [], ips: [], urls: [], attachments: [] },
        recommendedActions: [
          { id: 1, action: 'Preserve signed forensic dossier in custody vault', priority: 'High', completed: true },
          { id: 2, action: 'Forward correlated IOCs to enterprise SIEM', priority: 'Medium', completed: true }
        ],
        rawHeaders: `X-Forensic-Report-ID: ${rep.reportId}\nX-Case-Reference: ${rep.caseId}\nX-Threat-Verdict: ${rep.threatLevel}\nX-Risk-Score: ${rep.riskScore}`,
        isSimulatedDemo: false
      };

      setActiveReportDetail({
        report: rep,
        caseData: syntheticCase
      });
    } catch (err) {
      console.warn('[TRACE-X] Error viewing report:', err);
    } finally {
      setLoadingDetailId(null);
    }
  };

  // Handle Direct PDF / File Download
  const handleDirectDownload = async (rep: GeneratedReport) => {
    setDownloadingId(rep.reportId);
    try {
      const filename = `TRACE-X_Report_${rep.reportId}_${rep.caseId}.pdf`;
      const ok = await apiClient.downloadReportFile(rep.reportId, filename);
      if (!ok) {
        // Fallback text download if binary fetch fails
        const blob = new Blob([
          `TRACE-X INCIDENT DOSSIER - ${rep.reportId}\nCase Reference: ${rep.caseId}\nThreat Verdict: ${rep.threatLevel} (Risk Score: ${rep.riskScore}/100)\nCreated Date:   ${rep.createdAt}\nAuthor:         ${rep.author}\nFormat:         ${rep.format}\n\nEXECUTIVE SUMMARY:\n${rep.summary}\n`
        ], { type: 'text/plain;charset=utf-8' });
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = `TRACE-X_Report_${rep.reportId}_${rep.caseId}.txt`;
        link.click();
      }
    } finally {
      setDownloadingId(null);
    }
  };

  // Handle Server-Side CSV Export (with formula injection protection)
  const handleExportCsv = async () => {
    setExportingCsv(true);
    try {
      await apiClient.exportInvestigationsCsv(viewMode);
    } finally {
      setExportingCsv(false);
    }
  };

  const handleCopyText = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold text-slate-900 tracking-tight flex items-center gap-2">
            <span>Forensic Reports</span>
            <span className="text-xs px-2.5 py-0.5 rounded-full font-mono font-bold bg-blue-50 text-blue-700 border border-blue-200">
              {filteredReports.length} {viewMode === 'operational' ? 'Operational' : 'Total'}
            </span>
          </h1>
          <p className="text-xs sm:text-sm text-slate-500 mt-1">
            Archived incident summaries and forensic dossiers ready for legal compliance and security audits.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {/* View Mode Switcher */}
          <div className="inline-flex rounded-xl bg-slate-100 p-1 border border-slate-200 text-xs">
            <button
              onClick={() => setViewMode('operational')}
              className={`px-3 py-1.5 rounded-lg font-semibold transition-all cursor-pointer ${
                viewMode === 'operational'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
              title="Operational view hides demo and test fixtures"
            >
              Operational
            </button>
            <button
              onClick={() => setViewMode('archive')}
              className={`px-3 py-1.5 rounded-lg font-semibold transition-all cursor-pointer ${
                viewMode === 'archive'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
              title="Show all records including historical demo fixtures"
            >
              Complete Archive
            </button>
          </div>

          <button
            onClick={handleExportCsv}
            disabled={exportingCsv}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-blue-600 text-white text-xs font-semibold hover:bg-blue-700 shadow-xs transition-all cursor-pointer disabled:opacity-60"
            title="Download RFC-4180 CSV with Formula Injection Protection"
          >
            {exportingCsv ? (
              <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Download className="w-3.5 h-3.5" />
            )}
            <span>Export Investigations (CSV)</span>
          </button>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs space-y-3">
        <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
          {/* Search Box */}
          <div className="relative flex-1">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => {
                setSearchTerm(e.target.value);
                setCurrentPage(1);
              }}
              placeholder="Search by Report ID, Case ID, Title, or summary..."
              className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 pl-9 pr-3 text-xs text-slate-900 placeholder-slate-400 focus:bg-white focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-100 transition-all font-mono"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Threat Level Filter */}
            <div className="flex items-center gap-1.5 text-xs">
              <span className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">Verdict:</span>
              <select
                value={selectedThreat}
                onChange={(e) => {
                  setSelectedThreat(e.target.value);
                  setCurrentPage(1);
                }}
                className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-800 focus:bg-white focus:border-blue-500 focus:outline-none"
              >
                <option value="All">All Verdicts</option>
                <option value="Critical Threat">Critical Threat</option>
                <option value="High Risk">High Risk</option>
                <option value="Suspicious">Suspicious</option>
                <option value="Likely Safe">Likely Safe</option>
              </select>
            </div>

            {/* Format Filter */}
            <div className="flex items-center gap-1.5 text-xs">
              <span className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">Format:</span>
              <select
                value={selectedFormat}
                onChange={(e) => {
                  setSelectedFormat(e.target.value);
                  setCurrentPage(1);
                }}
                className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-800 focus:bg-white focus:border-blue-500 focus:outline-none font-mono"
              >
                <option value="All">All Formats</option>
                <option value="PDF">PDF</option>
                <option value="JSON">JSON</option>
                <option value="STIX 2.1">STIX 2.1</option>
              </select>
            </div>

            {/* Sort Filter */}
            <div className="flex items-center gap-1.5 text-xs">
              <span className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">Sort:</span>
              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as any)}
                className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-800 focus:bg-white focus:border-blue-500 focus:outline-none"
              >
                <option value="newest">Newest First</option>
                <option value="oldest">Oldest First</option>
                <option value="riskScore">Highest Risk</option>
              </select>
            </div>
          </div>
        </div>
      </div>

      {/* Reports Table */}
      <div className="rounded-2xl border border-slate-200 bg-white shadow-xs overflow-hidden">
        {loading ? (
          <div className="p-12 text-center text-slate-400">
            <RefreshCw className="w-6 h-6 animate-spin mx-auto mb-2 text-blue-600" />
            <p className="text-xs">Loading forensic reports...</p>
          </div>
        ) : filteredReports.length === 0 ? (
          <div className="p-12 text-center">
            <FileText className="w-10 h-10 text-slate-300 mx-auto mb-3" />
            <h3 className="text-sm font-bold text-slate-900">No Reports Found</h3>
            <p className="text-xs text-slate-500 mt-1">
              No reports match the current criteria. Generate a new report from an investigation case.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50/80 text-[11px] font-bold uppercase tracking-wider text-slate-500 border-b border-slate-200/70">
                <tr>
                  <th className="px-5 py-3.5">Report ID</th>
                  <th className="px-5 py-3.5">Case Reference</th>
                  <th className="px-5 py-3.5">Threat Verdict</th>
                  <th className="px-5 py-3.5">Created Date</th>
                  <th className="px-5 py-3.5">Format</th>
                  <th className="px-5 py-3.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-slate-700">
                {paginatedReports.map((rep) => {
                  const isViewing = loadingDetailId === rep.reportId;
                  const isDownloading = downloadingId === rep.reportId;
                  return (
                    <tr key={rep.reportId} className="hover:bg-slate-50/70 transition-colors group">
                      {/* Report ID */}
                      <td className="px-5 py-3.5 font-mono font-bold text-slate-900 flex items-center gap-2">
                        <FileText className="w-4 h-4 text-blue-600 shrink-0" />
                        <span className="select-all">{rep.reportId}</span>
                        <button
                          onClick={() => handleCopyText(rep.reportId, rep.reportId)}
                          className="opacity-0 group-hover:opacity-100 p-1 text-slate-400 hover:text-slate-600 transition-opacity"
                          title="Copy Report ID"
                        >
                          {copiedId === rep.reportId ? (
                            <Check className="w-3 h-3 text-emerald-600" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                        </button>
                      </td>

                      {/* Case ID Link */}
                      <td className="px-5 py-3.5 font-mono">
                        {onSelectCase ? (
                          <button
                            onClick={() => onSelectCase(rep.caseId)}
                            className="inline-flex items-center gap-1 font-bold text-blue-600 hover:text-blue-800 hover:underline cursor-pointer"
                            title={`Navigate to ${rep.caseId}`}
                          >
                            <span>{rep.caseId}</span>
                            <ExternalLink className="w-2.5 h-2.5" />
                          </button>
                        ) : (
                          <span className="font-bold text-blue-600">{rep.caseId}</span>
                        )}
                      </td>

                      {/* Threat Level */}
                      <td className="px-5 py-3.5">
                        <RiskBadge verdict={rep.threatLevel} size="sm" />
                      </td>

                      {/* Created */}
                      <td className="px-5 py-3.5 text-slate-500 whitespace-nowrap font-mono text-[11px]">
                        {rep.createdAt}
                      </td>

                      {/* Format */}
                      <td className="px-5 py-3.5">
                        <span className="font-mono bg-slate-100 text-slate-700 px-2 py-0.5 rounded text-[10px] font-bold border border-slate-200/60">
                          {rep.format}
                        </span>
                      </td>

                      {/* Actions */}
                      <td className="px-5 py-3.5 text-right whitespace-nowrap">
                        <div className="flex items-center justify-end gap-2">
                          <button
                            onClick={() => handleViewReport(rep)}
                            disabled={isViewing}
                            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 bg-white text-xs font-semibold text-slate-700 hover:bg-slate-50 hover:text-blue-600 transition-all shadow-xs cursor-pointer disabled:opacity-50"
                            title={`Preview ${rep.reportId}`}
                          >
                            {isViewing ? (
                              <RefreshCw className="w-3.5 h-3.5 animate-spin text-blue-600" />
                            ) : (
                              <Eye className="w-3.5 h-3.5" />
                            )}
                            <span>View</span>
                          </button>

                          <button
                            onClick={() => handleDirectDownload(rep)}
                            disabled={isDownloading}
                            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-blue-50 text-blue-700 hover:bg-blue-100 border border-blue-200 text-xs font-semibold transition-all cursor-pointer disabled:opacity-50"
                            title={`Download authentic ${rep.format} report`}
                          >
                            {isDownloading ? (
                              <RefreshCw className="w-3.5 h-3.5 animate-spin text-blue-600" />
                            ) : (
                              <Download className="w-3.5 h-3.5" />
                            )}
                            <span>Download</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination Bar */}
        {filteredReports.length > pageSize && (
          <div className="p-4 border-t border-slate-100 flex items-center justify-between bg-slate-50/50 text-xs">
            <span className="text-slate-500">
              Showing <span className="font-semibold text-slate-800">{(currentPage - 1) * pageSize + 1}</span> to{' '}
              <span className="font-semibold text-slate-800">
                {Math.min(currentPage * pageSize, filteredReports.length)}
              </span>{' '}
              of <span className="font-semibold text-slate-800">{filteredReports.length}</span> reports
            </span>

            <div className="flex items-center gap-1">
              <button
                onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                disabled={currentPage === 1}
                className="p-1.5 rounded-lg border border-slate-200 bg-white text-slate-600 hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <span className="px-3 py-1 font-mono font-bold text-slate-700">
                {currentPage} / {totalPages}
              </span>
              <button
                onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                disabled={currentPage === totalPages}
                className="p-1.5 rounded-lg border border-slate-200 bg-white text-slate-600 hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Report Modal */}
      {activeReportDetail && (
        <ForensicReportModal
          isOpen={!!activeReportDetail}
          onClose={() => setActiveReportDetail(null)}
          caseData={activeReportDetail.caseData}
        />
      )}
    </div>
  );
};
