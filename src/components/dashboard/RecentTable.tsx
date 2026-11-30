import React, { useState, useMemo } from 'react';
import { EmailInvestigationCase } from '../../types/forensics';
import { RiskBadge } from '../common/RiskBadge';
import { Eye, Search, Filter, ArrowUpDown, ChevronLeft, ChevronRight, Mail, ShieldAlert, Sparkles } from 'lucide-react';

interface RecentTableProps {
  cases: EmailInvestigationCase[];
  onViewCase: (caseItem: EmailInvestigationCase) => void;
  onNavigateToAnalyze?: () => void;
}

export const RecentTable: React.FC<RecentTableProps> = ({
  cases,
  onViewCase,
  onNavigateToAnalyze
}) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<string>('All');
  const [sortBy, setSortBy] = useState<'date' | 'riskScore'>('date');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 6;

  // Filter and sort cases
  const processedCases = useMemo(() => {
    let result = [...cases];

    // Filter by verdict
    if (verdictFilter !== 'All') {
      if (verdictFilter === 'Safe') {
        result = result.filter((c) => c.verdict === 'Likely Safe');
      } else if (verdictFilter === 'Threats') {
        result = result.filter((c) => c.verdict !== 'Likely Safe');
      } else if (verdictFilter === 'Critical') {
        result = result.filter((c) => c.verdict === 'Critical Threat');
      } else {
        result = result.filter((c) => c.verdict === verdictFilter);
      }
    }

    // Filter by search term
    if (searchTerm.trim()) {
      const q = searchTerm.toLowerCase().trim();
      result = result.filter((c) => {
        const idMatch = c.caseId.toLowerCase().includes(q);
        const emailMatch = (c.email || c.from || '').toLowerCase().includes(q);
        const subjectMatch = (c.subject || '').toLowerCase().includes(q);
        const verdictMatch = (c.verdict || '').toLowerCase().includes(q);
        return idMatch || emailMatch || subjectMatch || verdictMatch;
      });
    }

    // Sorting
    result.sort((a, b) => {
      if (sortBy === 'riskScore') {
        return sortOrder === 'desc' ? b.riskScore - a.riskScore : a.riskScore - b.riskScore;
      }
      // Sort by date/caseId
      return sortOrder === 'desc'
        ? b.caseId.localeCompare(a.caseId)
        : a.caseId.localeCompare(b.caseId);
    });

    return result;
  }, [cases, verdictFilter, searchTerm, sortBy, sortOrder]);

  // Pagination calculation
  const totalPages = Math.max(1, Math.ceil(processedCases.length / itemsPerPage));
  const activePage = Math.min(currentPage, totalPages);
  const paginatedCases = processedCases.slice(
    (activePage - 1) * itemsPerPage,
    activePage * itemsPerPage
  );

  const toggleSort = (field: 'date' | 'riskScore') => {
    if (sortBy === field) {
      setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortBy(field);
      setSortOrder('desc');
    }
  };

  return (
    <div className="rounded-xl border border-slate-200 bg-white shadow-xs overflow-hidden">
      {/* Table Header Controls */}
      <div className="flex flex-col gap-4 p-5 border-b border-slate-100">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-base font-bold text-slate-900">Recent Investigations</h2>
              <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-semibold text-slate-600 font-mono">
                {cases.length} records
              </span>
            </div>
            <p className="text-xs text-slate-500 mt-0.5">
              Real-time forensic telemetry, risk scores, and case audit log from corporate mail gateways.
            </p>
          </div>

          {onNavigateToAnalyze && (
            <button
              onClick={onNavigateToAnalyze}
              className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700 shadow-sm transition-all cursor-pointer"
            >
              <Mail className="h-3.5 w-3.5" />
              <span>Analyze New Email</span>
            </button>
          )}
        </div>

        {/* Filter & Search Bar */}
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 pt-2 border-t border-slate-100">
          <div className="relative flex-1 max-w-sm">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => {
                setSearchTerm(e.target.value);
                setCurrentPage(1);
              }}
              placeholder="Filter by Case ID, Sender, Subject..."
              className="w-full rounded-lg border border-slate-200 bg-slate-50 py-1.5 pl-8 pr-3 text-xs text-slate-800 placeholder-slate-400 focus:bg-white focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-100 transition-all"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Verdict Filter */}
            <div className="flex items-center gap-1.5">
              <Filter className="h-3.5 w-3.5 text-slate-400 hidden sm:block" />
              <select
                value={verdictFilter}
                onChange={(e) => {
                  setVerdictFilter(e.target.value);
                  setCurrentPage(1);
                }}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-100 cursor-pointer"
              >
                <option value="All">All Verdicts</option>
                <option value="Critical">Critical Threat</option>
                <option value="High Risk">High Risk</option>
                <option value="Suspicious">Suspicious</option>
                <option value="Safe">Likely Safe</option>
              </select>
            </div>

            {/* Sort Toggle */}
            <button
              onClick={() => toggleSort('riskScore')}
              className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${
                sortBy === 'riskScore'
                  ? 'border-blue-300 bg-blue-50 text-blue-700 font-semibold'
                  : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
              }`}
              title="Sort by Risk Score"
            >
              <ArrowUpDown className="h-3 w-3" />
              <span>Risk {sortBy === 'riskScore' ? (sortOrder === 'desc' ? '↓' : '↑') : ''}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 text-[11px] font-bold uppercase tracking-wider text-slate-500 border-b border-slate-100">
            <tr>
              <th className="px-5 py-3">Case ID</th>
              <th className="px-5 py-3">Sender Email</th>
              <th className="px-5 py-3">Email Subject</th>
              <th
                className="px-5 py-3 cursor-pointer hover:text-slate-800 transition-colors"
                onClick={() => toggleSort('riskScore')}
              >
                <div className="flex items-center gap-1">
                  <span>Risk Score</span>
                  <ArrowUpDown className="h-3 w-3" />
                </div>
              </th>
              <th className="px-5 py-3">Verdict</th>
              <th
                className="px-5 py-3 cursor-pointer hover:text-slate-800 transition-colors"
                onClick={() => toggleSort('date')}
              >
                <div className="flex items-center gap-1">
                  <span>Date</span>
                  <ArrowUpDown className="h-3 w-3" />
                </div>
              </th>
              <th className="px-5 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 text-slate-700">
            {paginatedCases.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-5 py-12 text-center text-slate-400">
                  <div className="flex flex-col items-center justify-center max-w-sm mx-auto">
                    <ShieldAlert className="w-8 h-8 text-slate-300 mb-2" />
                    <p className="text-sm font-semibold text-slate-700">No investigations matching criteria</p>
                    <p className="text-xs text-slate-500 mt-1">
                      {searchTerm || verdictFilter !== 'All'
                        ? 'Try clearing the search query or changing the verdict filter.'
                        : 'No investigation records exist in the database yet. Click below to analyze your first email.'}
                    </p>
                    {onNavigateToAnalyze && (
                      <button
                        onClick={onNavigateToAnalyze}
                        className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-700 transition-all cursor-pointer"
                      >
                        <Mail className="h-3.5 w-3.5" />
                        <span>Analyze First Email</span>
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ) : (
              paginatedCases.map((c) => {
                const isCritical = c.riskScore >= 80;
                const isHigh = c.riskScore >= 60 && c.riskScore < 80;

                return (
                  <tr
                    key={c.caseId}
                    className="hover:bg-slate-50/80 transition-colors group cursor-pointer"
                    onClick={() => onViewCase(c)}
                  >
                    {/* Case ID */}
                    <td className="px-5 py-3.5 font-mono font-bold text-slate-900">
                      <div className="flex items-center gap-2">
                        <span className="w-2 h-2 rounded-full bg-blue-600"></span>
                        <span>{c.caseId}</span>
                        {c.source === 'direct_upload' ? (
                          <span className="text-[9px] bg-purple-50 text-purple-700 font-semibold px-1 py-0.5 rounded border border-purple-200" title="Manually uploaded EML forensic artifact">
                            UPLOAD
                          </span>
                        ) : (
                          <span className="text-[9px] bg-blue-50 text-blue-700 font-semibold px-1 py-0.5 rounded border border-blue-200" title="Synchronized from connected Gmail mailbox">
                            GMAIL
                          </span>
                        )}
                      </div>
                    </td>

                    {/* Sender Email */}
                    <td className="px-5 py-3.5">
                      <div className="font-medium text-slate-800 truncate max-w-[200px]" title={c.email || c.from}>
                        {c.email || c.from}
                      </div>
                    </td>

                    {/* Email Subject */}
                    <td className="px-5 py-3.5">
                      <div className="text-slate-700 truncate max-w-[260px] font-medium" title={c.subject}>
                        {c.subject}
                      </div>
                    </td>

                    {/* Risk Score */}
                    <td className="px-5 py-3.5">
                      <div className="flex items-center gap-2">
                        <span
                          className={`font-mono font-bold ${
                            isCritical ? 'text-red-600' : isHigh ? 'text-orange-600' : 'text-emerald-600'
                          }`}
                        >
                          {c.riskScore}/100
                        </span>
                        <div className="w-14 h-1.5 bg-slate-100 rounded-full overflow-hidden hidden sm:block">
                          <div
                            className={`h-full rounded-full ${
                              isCritical ? 'bg-red-500' : isHigh ? 'bg-orange-500' : 'bg-emerald-500'
                            }`}
                            style={{ width: `${Math.min(100, Math.max(0, c.riskScore))}%` }}
                          />
                        </div>
                      </div>
                    </td>

                    {/* Verdict */}
                    <td className="px-5 py-3.5">
                      <RiskBadge verdict={c.verdict} size="sm" />
                    </td>

                    {/* Date */}
                    <td className="px-5 py-3.5 text-slate-500 whitespace-nowrap">
                      {c.date.split(',')[0]}
                    </td>

                    {/* Action */}
                    <td className="px-5 py-3.5 text-right">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          onViewCase(c);
                        }}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 bg-white text-xs font-semibold text-slate-700 hover:bg-slate-50 hover:text-blue-600 hover:border-blue-200 shadow-xs transition-all cursor-pointer"
                        aria-label={`View case ${c.caseId}`}
                      >
                        <Eye className="w-3.5 h-3.5 text-slate-400 group-hover:text-blue-600" />
                        <span>View</span>
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      {processedCases.length > itemsPerPage && (
        <div className="flex items-center justify-between px-5 py-3 border-t border-slate-100 bg-slate-50/50 text-xs text-slate-500">
          <div>
            Showing <span className="font-semibold text-slate-700">{(activePage - 1) * itemsPerPage + 1}</span> to{' '}
            <span className="font-semibold text-slate-700">
              {Math.min(activePage * itemsPerPage, processedCases.length)}
            </span>{' '}
            of <span className="font-semibold text-slate-700">{processedCases.length}</span> investigations
          </div>

          <div className="flex items-center gap-1.5">
            <button
              onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
              disabled={activePage === 1}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-200 bg-white font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer transition-all"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
              <span>Previous</span>
            </button>
            <span className="px-2 text-slate-600 font-semibold">
              {activePage} / {totalPages}
            </span>
            <button
              onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
              disabled={activePage === totalPages}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-200 bg-white font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer transition-all"
            >
              <span>Next</span>
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
