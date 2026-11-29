import React, { useState, useEffect } from 'react';
import { EmailInvestigationCase } from '../../types/forensics';
import { InvestigationHeader } from './InvestigationHeader';
import { EmailInfoCard } from './EmailInfoCard';
import { AuthAnalysisCard } from './AuthAnalysisCard';
import { ThreatSignalsCard } from './ThreatSignalsCard';
import { InfrastructureMap } from './InfrastructureMap';
import { ForensicTimeline } from './ForensicTimeline';
import { ThreatIntelTable } from './ThreatIntelTable';
import { IocSection } from './IocSection';
import { AiAssistantPanel } from './AiAssistantPanel';
import { RecommendedActions } from './RecommendedActions';
import { ForensicReportModal } from './ForensicReportModal';
import { IocExportModal } from './IocExportModal';
import { FileText, ShieldAlert, Download, Share2, Printer } from 'lucide-react';

interface InvestigationResultsViewProps {
  caseData?: EmailInvestigationCase | null;
  onBackToDashboard: () => void;
}

export const InvestigationResultsView: React.FC<InvestigationResultsViewProps> = ({
  caseData,
  onBackToDashboard
}) => {
  const [isReportModalOpen, setIsReportModalOpen] = useState(false);
  const [isIocModalOpen, setIsIocModalOpen] = useState(false);

  // Allow deep linking directly into either modal via URL query param (?modal=ioc | ?modal=dossier)
  useEffect(() => {
    if (!caseData) return;
    const params = new URLSearchParams(window.location.search);
    const modalParam = params.get('modal');
    if (modalParam === 'ioc' || modalParam === 'iocs') {
      setIsIocModalOpen(true);
    } else if (modalParam === 'dossier' || modalParam === 'report') {
      setIsReportModalOpen(true);
    }
  }, [caseData]);

  if (!caseData) {
    return (
      <div className="flex flex-col items-center justify-center p-12 text-center bg-white dark:bg-slate-900 rounded-2xl border border-slate-200 dark:border-slate-800">
        <ShieldAlert className="w-12 h-12 text-slate-400 mb-3" />
        <h3 className="text-lg font-bold text-slate-900 dark:text-white">No Investigation Selected</h3>
        <p className="text-sm text-slate-500 max-w-md mt-1 mb-6">
          Select an active case from the Investigations module or ingest a new email artifact.
        </p>
        <button
          onClick={onBackToDashboard}
          className="px-5 py-2.5 bg-blue-600 text-white text-sm font-semibold rounded-xl hover:bg-blue-700 transition cursor-pointer"
        >
          Return to Dashboard
        </button>
      </div>
    );
  }

  const handleOpenFullReport = () => {
    setIsReportModalOpen(true);
  };

  const handleOpenIocExport = () => {
    setIsIocModalOpen(true);
  };

  return (
    <div className="space-y-8 pb-12">
      {/* 1. Score & Case Header */}
      <InvestigationHeader
        caseData={caseData}
        onBackToDashboard={onBackToDashboard}
        onOpenReportModal={handleOpenFullReport}
        onOpenIocModal={handleOpenIocExport}
      />

      {/* 2. Email Information Card */}
      <EmailInfoCard caseData={caseData} />

      {/* 3. Authentication Analysis (SPF / DKIM / DMARC) */}
      <AuthAnalysisCard auth={caseData.auth} />

      {/* 4. Threat Detection Signals */}
      <ThreatSignalsCard signals={caseData.signals} />

      {/* 5. Infrastructure Intelligence / Geo Map */}
      <InfrastructureMap
        hops={caseData.infrastructureHops}
        primaryInfrastructure={caseData.primaryInfrastructure}
        serverRoute={caseData.serverRoute}
        initialExtractionResult={caseData.extractedIps}
        rawHeaders={caseData.rawHeaders}
      />

      {/* 6. Forensic Timeline */}
      {caseData.timeline.length > 0 && (
        <ForensicTimeline timeline={caseData.timeline} />
      )}

      {/* 7. Threat Intelligence Table */}
      {caseData.threatIntel.length > 0 && (
        <ThreatIntelTable indicators={caseData.threatIntel} />
      )}

      {/* 8. IOC Section */}
      <IocSection iocs={caseData.iocs} caseId={caseData.caseId} />

      {/* 9. AI Investigation Assistant & Recommended Actions Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6">
          <AiAssistantPanel caseData={caseData} />
        </div>
        <div className="lg:col-span-6">
          <RecommendedActions initialActions={caseData.recommendedActions} />
        </div>
      </div>

      {/* 10. Generate Forensic Report & Export Buttons (Section 16 requirement) */}
      <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm flex flex-col sm:flex-row items-center justify-between gap-4">
        <div>
          <h3 className="text-base font-bold text-slate-900">Incident Dossier & Evidence Export</h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Compile this investigation into an audit-compliant forensic report or machine-readable IOC package.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 w-full sm:w-auto">
          <button
            onClick={handleOpenIocExport}
            className="flex-1 sm:flex-initial inline-flex items-center justify-center gap-2 rounded-xl border border-slate-200 bg-white px-5 py-3 text-xs font-bold text-slate-700 hover:bg-slate-50 hover:border-slate-300 shadow-sm transition-all"
          >
            <ShieldAlert className="w-4 h-4 text-blue-600" />
            <span>Export IOC Report</span>
          </button>

          <button
            onClick={handleOpenFullReport}
            className="flex-1 sm:flex-initial inline-flex items-center justify-center gap-2 rounded-xl bg-blue-600 px-6 py-3 text-xs font-bold text-white shadow-lg shadow-blue-600/25 hover:bg-blue-700 transition-all"
          >
            <FileText className="w-4 h-4" />
            <span>Generate Forensic Report</span>
          </button>
        </div>
      </div>

      {/* 11. Forensic Investigation Dossier Modal */}
      <ForensicReportModal
        isOpen={isReportModalOpen}
        onClose={() => setIsReportModalOpen(false)}
        caseData={caseData}
      />

      {/* 12. Dedicated IOC Threat Intelligence Export Modal */}
      <IocExportModal
        isOpen={isIocModalOpen}
        onClose={() => setIsIocModalOpen(false)}
        caseData={caseData}
      />
    </div>
  );
};
