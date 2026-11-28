import React, { useState, useEffect, useCallback } from 'react';
import { ThreatIntelligenceIndicator } from '../../types/forensics';
import { ThreatIntelTable } from '../investigation/ThreatIntelTable';
import {
  Database,
  Search,
  ShieldCheck,
  ExternalLink,
  RefreshCw,
  Plus,
  X,
  ShieldAlert,
  AlertTriangle,
  Info,
  Archive,
  Layers,
  HelpCircle,
  KeyRound,
  CheckCircle2
} from 'lucide-react';
import { apiClient } from '../../api/client';

interface ThreatIntelViewProps {
  indicators?: ThreatIntelligenceIndicator[];
  onRefresh?: () => Promise<void>;
  onSelectCase?: (caseId: string) => void;
}

export const ThreatIntelView: React.FC<ThreatIntelViewProps> = ({
  indicators: propIndicators,
  onRefresh,
  onSelectCase
}) => {
  const [indicators, setIndicators] = useState<ThreatIntelligenceIndicator[]>(propIndicators || []);
  const [loading, setLoading] = useState(false);
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedType, setSelectedType] = useState<string>('All');
  const [selectedReputation, setSelectedReputation] = useState<string>('All');
  const [viewMode, setViewMode] = useState<'operational' | 'archive'>('operational');

  // Add Indicator Modal State
  const [isAddOpen, setIsAddOpen] = useState(false);
  const [newType, setNewType] = useState<string>('Domain');
  const [newValue, setNewValue] = useState('');
  const [newReputation, setNewReputation] = useState<string>('Confirmed Malicious');
  const [newSource, setNewSource] = useState('Analyst Telemetry Submission');
  const [newCaseId, setNewCaseId] = useState('');
  const [newEvidence, setNewEvidence] = useState('');
  const [newDetails, setNewDetails] = useState('');
  const [savingIoc, setSavingIoc] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  // Sync Feed Modal State
  const [syncModalOpen, setSyncModalOpen] = useState(false);
  const [isSyncing, setIsSyncing] = useState(false);
  const [syncResult, setSyncResult] = useState<{
    status: string;
    message: string;
    providers: Record<string, string>;
    localTelemetrySynced: number;
    totalIndicators: number;
  } | null>(null);

  const types = ['All', 'Domain', 'IP', 'URL', 'Attachment', 'SHA-256'];
  const reputations = [
    'All',
    'Confirmed Malicious',
    'Suspicious',
    'Informational',
    'Benign Infrastructure',
    'Unknown'
  ];

  // Fetch indicators from backend
  const fetchIndicators = useCallback(async () => {
    setLoading(true);
    try {
      const data = await apiClient.getThreatIntelligence({
        view: viewMode,
        type: selectedType !== 'All' ? selectedType : undefined,
        reputation: selectedReputation !== 'All' ? selectedReputation : undefined,
        search: searchTerm.trim() || undefined
      });
      setIndicators(data);
    } catch (err) {
      console.warn('[TRACE-X] Error loading threat intel:', err);
    } finally {
      setLoading(false);
    }
  }, [viewMode, selectedType, selectedReputation, searchTerm]);

  useEffect(() => {
    fetchIndicators();
  }, [fetchIndicators]);

  const handleSyncFeed = async () => {
    setIsSyncing(true);
    setSyncResult(null);
    try {
      const res = await apiClient.syncThreatIntelligence(true);
      setSyncResult(res);
      setSyncModalOpen(true);
      await fetchIndicators();
      if (onRefresh) await onRefresh();
    } catch (err: any) {
      setSyncResult({
        status: 'ERROR',
        message: err?.message || 'Failed to communicate with sync endpoint.',
        providers: { VirusTotal: 'ERROR', AbuseIPDB: 'ERROR', IPInfo: 'ERROR' },
        localTelemetrySynced: 0,
        totalIndicators: indicators.length
      });
      setSyncModalOpen(true);
    } finally {
      setIsSyncing(false);
    }
  };

  const handleAddIocSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);

    const val = newValue.trim();
    if (!val) {
      setFormError('Please enter an indicator value.');
      return;
    }

    // Strict validation for Confirmed Malicious
    if (newReputation === 'Confirmed Malicious' && newEvidence.trim().length < 10) {
      setFormError('Supporting evidence of at least 10 characters is mandatory for Confirmed Malicious indicators.');
      return;
    }

    setSavingIoc(true);
    try {
      await apiClient.addThreatIndicator({
        indicator_type: newType,
        indicator_value: val,
        reputation: newReputation,
        source: newSource.trim() || 'Manual Analyst Submission',
        evidence: newEvidence.trim(),
        details: newDetails.trim() || `${newType} threat cataloged in intelligence feed`,
        case_id: newCaseId.trim() || 'MANUAL-TELEMETRY',
        confidence: newReputation === 'Confirmed Malicious' ? 95 : 85
      });

      await fetchIndicators();
      if (onRefresh) await onRefresh();
      setIsAddOpen(false);
      setNewValue('');
      setNewEvidence('');
      setNewDetails('');
      setNewCaseId('');
    } catch (err: any) {
      setFormError(err?.message || 'Failed to record threat indicator in database.');
    } finally {
      setSavingIoc(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold text-slate-900 tracking-tight flex items-center gap-2">
            <span>Threat Intelligence</span>
            <span className="text-xs px-2.5 py-0.5 rounded-full font-mono font-bold bg-blue-50 text-blue-700 border border-blue-200">
              {indicators.length} {viewMode === 'operational' ? 'Operational' : 'Total'}
            </span>
          </h1>
          <p className="text-xs sm:text-sm text-slate-500 mt-1">
            Global telemetry correlation of active phishing domains, C2 servers, droppers, and infrastructure IOCs.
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
              title="Hide demo and test fixtures"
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
            onClick={() => {
              setFormError(null);
              setIsAddOpen(true);
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-blue-600 text-white text-xs font-semibold hover:bg-blue-700 shadow-xs transition-all cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add Indicator</span>
          </button>

          <button
            onClick={handleSyncFeed}
            disabled={isSyncing}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-slate-200 bg-white text-xs font-semibold text-slate-700 hover:bg-slate-50 shadow-xs transition-all cursor-pointer disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isSyncing ? 'animate-spin text-blue-600' : ''}`} />
            <span>Sync Feed</span>
          </button>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs space-y-3">
        <div className="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3">
          {/* Type Pills */}
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] font-bold text-slate-400 uppercase tracking-wider mr-1">Type:</span>
            {types.map((t) => (
              <button
                key={t}
                onClick={() => setSelectedType(t)}
                className={`px-2.5 py-1 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                  selectedType === t
                    ? 'bg-blue-600 text-white shadow-xs'
                    : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                }`}
              >
                {t}
              </button>
            ))}
          </div>

          {/* Search Box */}
          <div className="relative min-w-[280px]">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search value, details, source, case..."
              className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 pl-9 pr-3 text-xs text-slate-900 placeholder-slate-400 focus:bg-white focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-100 transition-all font-mono"
            />
          </div>
        </div>

        {/* Reputation Filter */}
        <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-100">
          <span className="text-[11px] font-bold text-slate-400 uppercase tracking-wider mr-1">Reputation:</span>
          {reputations.map((r) => (
            <button
              key={r}
              onClick={() => setSelectedReputation(r)}
              className={`px-2.5 py-0.5 rounded-lg text-[11px] font-medium transition-all cursor-pointer ${
                selectedReputation === r
                  ? 'bg-slate-800 text-white font-bold'
                  : 'bg-slate-50 text-slate-600 hover:bg-slate-100 border border-slate-200/60'
              }`}
            >
              {r}
            </button>
          ))}
        </div>
      </div>

      {/* Threat Indicators Table */}
      {loading ? (
        <div className="rounded-2xl border border-slate-200 bg-white p-12 text-center text-slate-400 shadow-xs">
          <RefreshCw className="w-6 h-6 animate-spin mx-auto mb-2 text-blue-600" />
          <p className="text-xs">Querying threat intelligence catalog...</p>
        </div>
      ) : (
        <ThreatIntelTable indicators={indicators} onSelectCase={onSelectCase} />
      )}

      {/* Sync Feed Status Modal */}
      {syncModalOpen && syncResult && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/60 backdrop-blur-sm animate-in fade-in duration-150">
          <div className="relative w-full max-w-lg rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl space-y-4">
            <button
              onClick={() => setSyncModalOpen(false)}
              className="absolute right-4 top-4 p-1.5 text-slate-400 hover:text-slate-700 rounded-lg cursor-pointer"
            >
              <X className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-3">
              <div className={`p-2.5 rounded-xl ${syncResult.status === 'OK' ? 'bg-emerald-50 text-emerald-600 border border-emerald-200' : 'bg-amber-50 text-amber-600 border border-amber-200'}`}>
                {syncResult.status === 'OK' ? <CheckCircle2 className="w-5 h-5" /> : <KeyRound className="w-5 h-5" />}
              </div>
              <div>
                <h3 className="text-base font-bold text-slate-900">
                  {syncResult.status === 'OK' ? 'Threat Feed Synchronized' : 'Threat Intelligence Sync Status'}
                </h3>
                <span className={`text-[11px] font-mono font-bold px-2 py-0.5 rounded ${
                  syncResult.status === 'OK' ? 'bg-emerald-100 text-emerald-800' : 'bg-amber-100 text-amber-800'
                }`}>
                  {syncResult.status}
                </span>
              </div>
            </div>

            <p className="text-xs text-slate-600 leading-relaxed bg-slate-50 p-3 rounded-xl border border-slate-200/80">
              {syncResult.message}
            </p>

            {/* Providers Breakdown */}
            <div className="space-y-2">
              <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">
                External Live Providers:
              </span>
              <div className="grid grid-cols-3 gap-2">
                {Object.entries(syncResult.providers || {}).map(([name, provStatus]) => (
                  <div key={name} className="p-2.5 rounded-xl border border-slate-200 bg-white text-center">
                    <span className="block text-xs font-bold text-slate-800">{name}</span>
                    <span className={`inline-block mt-1 text-[10px] font-mono font-bold px-1.5 py-0.5 rounded ${
                      provStatus === 'CONFIGURED' ? 'bg-emerald-100 text-emerald-800' : 'bg-slate-100 text-slate-600'
                    }`}>
                      {provStatus === 'CONFIGURED' ? 'Active' : 'Not Configured'}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            {/* Local Sync Telemetry */}
            <div className="p-3 rounded-xl bg-blue-50/70 border border-blue-100 flex items-center justify-between text-xs">
              <span className="text-blue-900 font-medium">Local Investigation Telemetry:</span>
              <span className="font-mono font-bold text-blue-700">
                +{syncResult.localTelemetrySynced} Synced ({syncResult.totalIndicators} Catalog Total)
              </span>
            </div>

            {syncResult.status === 'NOT_CONFIGURED' && (
              <div className="p-3 rounded-xl bg-amber-50/70 border border-amber-200 text-xs text-amber-800 space-y-1">
                <span className="font-bold block flex items-center gap-1.5">
                  <Info className="w-4 h-4 text-amber-600" />
                  How to configure external live feeds:
                </span>
                <p className="text-[11px] text-amber-700">
                  Add <code className="bg-amber-100 px-1 py-0.5 rounded font-mono">VIRUSTOTAL_API_KEY</code>, <code className="bg-amber-100 px-1 py-0.5 rounded font-mono">ABUSEIPDB_API_KEY</code>, or <code className="bg-amber-100 px-1 py-0.5 rounded font-mono">IPINFO_TOKEN</code> in <code className="bg-amber-100 px-1 py-0.5 rounded font-mono">backend/.env</code> and restart the backend.
                </p>
              </div>
            )}

            <button
              onClick={() => setSyncModalOpen(false)}
              className="w-full rounded-xl bg-slate-900 py-2.5 text-xs font-bold text-white hover:bg-slate-800 transition-all cursor-pointer"
            >
              Acknowledge & Close
            </button>
          </div>
        </div>
      )}

      {/* Add Indicator Modal */}
      {isAddOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/60 backdrop-blur-sm animate-in fade-in duration-150">
          <div className="relative w-full max-w-lg rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl space-y-4">
            <button
              onClick={() => setIsAddOpen(false)}
              className="absolute right-4 top-4 p-1.5 text-slate-400 hover:text-slate-700 rounded-lg cursor-pointer"
            >
              <X className="w-5 h-5" />
            </button>

            <div>
              <h3 className="text-lg font-bold text-slate-900">Add Threat Intelligence Indicator</h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Ingest verified domain, IP, URL, or hash telemetry into the forensic intelligence catalog.
              </p>
            </div>

            {formError && (
              <div className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-700 flex items-start gap-2">
                <ShieldAlert className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
                <span>{formError}</span>
              </div>
            )}

            <form onSubmit={handleAddIocSubmit} className="space-y-3.5 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Indicator Type</label>
                  <select
                    value={newType}
                    onChange={(e) => setNewType(e.target.value)}
                    className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-slate-900 focus:bg-white focus:border-blue-500 focus:outline-none"
                  >
                    <option value="Domain">Domain (FQDN)</option>
                    <option value="IPv4">IPv4 Address</option>
                    <option value="IPv6">IPv6 Address</option>
                    <option value="URL">Full URL</option>
                    <option value="SHA-256">SHA-256 File Hash</option>
                    <option value="Attachment">Attachment Filename</option>
                  </select>
                </div>

                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Reputation Classification</label>
                  <select
                    value={newReputation}
                    onChange={(e) => setNewReputation(e.target.value)}
                    className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-slate-900 focus:bg-white focus:border-blue-500 focus:outline-none"
                  >
                    <option value="Confirmed Malicious">Confirmed Malicious</option>
                    <option value="Suspicious">Suspicious</option>
                    <option value="Informational">Informational</option>
                    <option value="Benign Infrastructure">Benign Infrastructure</option>
                    <option value="Unknown">Unknown</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">Indicator Value</label>
                <input
                  type="text"
                  required
                  value={newValue}
                  onChange={(e) => setNewValue(e.target.value)}
                  placeholder={
                    newType === 'Domain'
                      ? 'e.g. secure-login-harvester.org'
                      : newType === 'IPv4'
                      ? 'e.g. 185.220.101.42'
                      : newType === 'IPv6'
                      ? 'e.g. 2001:db8::8a2e:370:7334'
                      : newType === 'URL'
                      ? 'e.g. https://secure-login-harvester.org/auth/verify'
                      : newType === 'SHA-256'
                      ? 'e.g. e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
                      : 'e.g. invoice_march2026.pdf.exe'
                  }
                  className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-slate-900 focus:bg-white focus:border-blue-500 focus:outline-none font-mono"
                />
              </div>

              {/* Supporting Evidence - Highlighted and Required for Confirmed Malicious */}
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="font-semibold text-slate-700">
                    Supporting Forensic Evidence {newReputation === 'Confirmed Malicious' && (
                      <span className="text-rose-600 font-bold">* (Required &ge;10 chars)</span>
                    )}
                  </label>
                  <span className={`text-[10px] font-mono ${
                    newReputation === 'Confirmed Malicious' && newEvidence.trim().length < 10
                      ? 'text-rose-600 font-bold'
                      : 'text-slate-400'
                  }`}>
                    {newEvidence.trim().length} chars
                  </span>
                </div>
                <textarea
                  value={newEvidence}
                  onChange={(e) => setNewEvidence(e.target.value)}
                  placeholder={
                    newReputation === 'Confirmed Malicious'
                      ? 'Mandatory: Detailed forensic evidence justifying malicious verdict (e.g. observed phishing credential harvest form, reverse proxy to C2 server)'
                      : 'Observed forensic evidence or correlation rationale'
                  }
                  rows={2}
                  className={`w-full rounded-xl border p-2 text-slate-900 focus:bg-white focus:outline-none ${
                    newReputation === 'Confirmed Malicious' && newEvidence.trim().length < 10
                      ? 'border-rose-300 bg-rose-50/40 focus:border-rose-500'
                      : 'border-slate-200 bg-slate-50 focus:border-blue-500'
                  }`}
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Source Attribution</label>
                  <input
                    type="text"
                    value={newSource}
                    onChange={(e) => setNewSource(e.target.value)}
                    placeholder="e.g. Internal SOC Triage"
                    className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-slate-900 focus:bg-white focus:border-blue-500 focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Associated Case ID (Optional)</label>
                  <input
                    type="text"
                    value={newCaseId}
                    onChange={(e) => setNewCaseId(e.target.value)}
                    placeholder="e.g. CASE-2611-352353"
                    className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-slate-900 focus:bg-white focus:border-blue-500 focus:outline-none font-mono"
                  />
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1">Details & Rationale</label>
                <input
                  type="text"
                  value={newDetails}
                  onChange={(e) => setNewDetails(e.target.value)}
                  placeholder="e.g. Active credential harvesting host targeting financial credentials"
                  className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-slate-900 focus:bg-white focus:border-blue-500 focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={savingIoc || !newValue.trim()}
                className="w-full rounded-xl bg-blue-600 py-2.5 text-xs font-bold text-white shadow-md hover:bg-blue-700 disabled:opacity-50 transition-all cursor-pointer mt-2"
              >
                {savingIoc ? 'Persisting Indicator...' : 'Add Indicator to Intelligence Catalog'}
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
