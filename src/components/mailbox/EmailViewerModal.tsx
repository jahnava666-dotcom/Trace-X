import React, { useState } from 'react';
import {
  GmailSyncedMessage,
  GmailFolderType,
  EmailInvestigationCase
} from '../../types/forensics';
import { RiskBadge } from '../common/RiskBadge';
import {
  X,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  ExternalLink,
  Lock,
  FileText,
  Code,
  Paperclip,
  CheckCircle2,
  Info,
  Calendar,
  User,
  Hash,
  ArrowRight
} from 'lucide-react';

interface EmailViewerModalProps {
  message: GmailSyncedMessage | null;
  isOpen: boolean;
  onClose: () => void;
  onReclassify: (messageId: string, folder: GmailFolderType, notes?: string) => Promise<void>;
  onOpenCase?: (caseData: EmailInvestigationCase) => void;
}

export const EmailViewerModal: React.FC<EmailViewerModalProps> = ({
  message,
  isOpen,
  onClose,
  onReclassify,
  onOpenCase
}) => {
  const [activeTab, setActiveTab] = useState<'html' | 'plain' | 'headers' | 'attachments'>('html');
  const [reclassifyNotes, setReclassifyNotes] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);

  if (!isOpen || !message) return null;

  const handleActionReclassify = async (targetFolder: GmailFolderType) => {
    setIsSubmitting(true);
    setFeedbackMsg(null);
    try {
      await onReclassify(message.id, targetFolder, reclassifyNotes || undefined);
      setFeedbackMsg(`Successfully reclassified to ${targetFolder.toUpperCase()} folder.`);
      setReclassifyNotes('');
      setTimeout(() => setFeedbackMsg(null), 3000);
    } catch {
      setFeedbackMsg('Failed to reclassify message. Please try again.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const folderColor = {
    spam: 'bg-red-50 text-red-700 border-red-200',
    genuine: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    review: 'bg-amber-50 text-amber-700 border-amber-200'
  }[message.folder];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/60 backdrop-blur-sm animate-in fade-in duration-200">
      <div className="relative w-full max-w-4xl max-h-[90vh] bg-white rounded-2xl shadow-2xl border border-slate-200 flex flex-col overflow-hidden">
        {/* Top Header */}
        <div className="flex items-start justify-between p-5 border-b border-slate-100 bg-slate-50/70">
          <div className="space-y-1.5 flex-1 pr-4">
            <div className="flex items-center gap-2 flex-wrap">
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-bold uppercase tracking-wider border ${folderColor}`}
              >
                {message.folder === 'spam' && <ShieldAlert className="w-3.5 h-3.5" />}
                {message.folder === 'genuine' && <ShieldCheck className="w-3.5 h-3.5" />}
                {message.folder === 'review' && <AlertTriangle className="w-3.5 h-3.5" />}
                {message.folder}
              </span>

              <RiskBadge verdict={message.verdict} size="sm" />

              <span className="text-xs font-mono font-bold text-slate-500 bg-slate-200/70 px-2 py-0.5 rounded">
                Risk Score: {message.riskScore}/100
              </span>

              {message.userOverride && (
                <span className="text-xs bg-indigo-50 text-indigo-700 border border-indigo-200 px-2 py-0.5 rounded-full font-medium">
                  Manually Reclassified
                </span>
              )}
            </div>

            <h2 className="text-lg font-bold text-slate-900 line-clamp-2">
              {message.subject || '(No Subject)'}
            </h2>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-slate-700 hover:bg-slate-200/50 rounded-lg transition-colors cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Telemetry Bar */}
        <div className="px-5 py-3 bg-white border-b border-slate-100 grid grid-cols-1 md:grid-cols-2 gap-2 text-xs text-slate-600">
          <div className="flex items-center gap-2 overflow-hidden">
            <User className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            <span className="font-semibold text-slate-700 shrink-0">From:</span>
            <span className="font-mono text-slate-800 truncate" title={message.sender}>
              {message.sender}
            </span>
          </div>

          <div className="flex items-center gap-2 overflow-hidden">
            <Calendar className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            <span className="font-semibold text-slate-700 shrink-0">Date:</span>
            <span className="text-slate-800 truncate">
              {message.receivedTimestamp
                ? new Date(message.receivedTimestamp).toLocaleString()
                : message.dateStr || 'Unknown'}
            </span>
          </div>

          <div className="flex items-center gap-2 overflow-hidden col-span-1 md:col-span-2">
            <Hash className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            <span className="font-semibold text-slate-700 shrink-0">Gmail Msg ID:</span>
            <span className="font-mono text-slate-500 text-[11px] truncate">
              {message.gmailMessageId}
            </span>
            {message.caseId && (
              <span className="ml-auto inline-flex items-center gap-1 text-[11px] font-semibold text-blue-600">
                Case Linked: {message.caseId}
              </span>
            )}
          </div>
        </div>

        {/* Security Sandbox Alert */}
        <div className="px-5 py-2 bg-slate-900 text-slate-200 text-xs flex items-center justify-between gap-2 border-y border-slate-800">
          <div className="flex items-center gap-2">
            <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>
              <strong>Safe Sandbox Rendering:</strong> Active scripts, trackers, and external embeds have been neutralized. Original Gmail email remains untouched.
            </span>
          </div>
          {message.caseData && onOpenCase && (
            <button
              onClick={() => {
                onOpenCase(message.caseData!);
                onClose();
              }}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-blue-600 hover:bg-blue-500 text-white font-semibold text-xs transition-colors shrink-0 cursor-pointer shadow"
            >
              <span>View Forensic Case</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        {/* View Tabs */}
        <div className="flex items-center gap-2 px-5 pt-3 border-b border-slate-200 bg-slate-50/50">
          <button
            onClick={() => setActiveTab('html')}
            className={`pb-2.5 px-3 text-xs font-bold border-b-2 flex items-center gap-1.5 transition-colors cursor-pointer ${
              activeTab === 'html'
                ? 'border-blue-600 text-blue-600'
                : 'border-transparent text-slate-500 hover:text-slate-800'
            }`}
          >
            <Code className="w-3.5 h-3.5" />
            <span>Sanitized HTML</span>
          </button>

          <button
            onClick={() => setActiveTab('plain')}
            className={`pb-2.5 px-3 text-xs font-bold border-b-2 flex items-center gap-1.5 transition-colors cursor-pointer ${
              activeTab === 'plain'
                ? 'border-blue-600 text-blue-600'
                : 'border-transparent text-slate-500 hover:text-slate-800'
            }`}
          >
            <FileText className="w-3.5 h-3.5" />
            <span>Plain Text</span>
          </button>

          <button
            onClick={() => setActiveTab('headers')}
            className={`pb-2.5 px-3 text-xs font-bold border-b-2 flex items-center gap-1.5 transition-colors cursor-pointer ${
              activeTab === 'headers'
                ? 'border-blue-600 text-blue-600'
                : 'border-transparent text-slate-500 hover:text-slate-800'
            }`}
          >
            <Hash className="w-3.5 h-3.5" />
            <span>Raw RFC Headers</span>
          </button>

          <button
            onClick={() => setActiveTab('attachments')}
            className={`pb-2.5 px-3 text-xs font-bold border-b-2 flex items-center gap-1.5 transition-colors cursor-pointer ${
              activeTab === 'attachments'
                ? 'border-blue-600 text-blue-600'
                : 'border-transparent text-slate-500 hover:text-slate-800'
            }`}
          >
            <Paperclip className="w-3.5 h-3.5" />
            <span>Attachments ({message.attachments?.length || 0})</span>
          </button>
        </div>

        {/* Tab Content Body */}
        <div className="flex-1 p-5 overflow-y-auto bg-slate-50 min-h-[250px] max-h-[420px]">
          {activeTab === 'html' && (
            <div className="bg-white rounded-xl p-6 border border-slate-200 shadow-sm">
              {message.sanitizedHtml ? (
                <div
                  className="prose prose-sm max-w-none text-slate-800 font-sans break-words selection:bg-blue-100"
                  dangerouslySetInnerHTML={{ __html: message.sanitizedHtml }}
                />
              ) : message.bodyPlain ? (
                <pre className="whitespace-pre-wrap font-sans text-sm text-slate-800 leading-relaxed">
                  {message.bodyPlain}
                </pre>
              ) : (
                <div className="text-center py-8 text-slate-400 text-sm">
                  (No HTML or Plaintext content extracted)
                </div>
              )}
            </div>
          )}

          {activeTab === 'plain' && (
            <div className="bg-white rounded-xl p-5 border border-slate-200 shadow-sm font-mono text-xs text-slate-800 whitespace-pre-wrap leading-relaxed select-text">
              {message.bodyPlain || message.snippet || '(No plaintext content available)'}
            </div>
          )}

          {activeTab === 'headers' && (
            <div className="bg-slate-900 rounded-xl p-4 border border-slate-800 shadow-inner text-emerald-400 font-mono text-xs overflow-x-auto whitespace-pre-wrap max-h-[380px]">
              {message.rawHeaders || '(Raw RFC headers unavailable)'}
            </div>
          )}

          {activeTab === 'attachments' && (
            <div className="space-y-3">
              {message.attachments && message.attachments.length > 0 ? (
                message.attachments.map((att, idx) => (
                  <div
                    key={idx}
                    className="flex items-center justify-between p-3 bg-white rounded-xl border border-slate-200 shadow-sm"
                  >
                    <div className="flex items-center gap-3">
                      <div className="p-2 rounded-lg bg-blue-50 text-blue-600">
                        <Paperclip className="w-4 h-4" />
                      </div>
                      <div>
                        <p className="text-xs font-bold text-slate-900">{att.filename}</p>
                        <p className="text-[11px] text-slate-500">
                          {att.mimeType} • {(att.size / 1024).toFixed(1)} KB
                        </p>
                      </div>
                    </div>
                    {att.sha256 && (
                      <div className="text-right">
                        <span className="text-[10px] uppercase font-bold text-slate-400">SHA-256 Hash</span>
                        <p className="font-mono text-[10px] text-slate-600 max-w-[200px] truncate" title={att.sha256}>
                          {att.sha256}
                        </p>
                      </div>
                    )}
                  </div>
                ))
              ) : (
                <div className="text-center py-10 bg-white rounded-xl border border-dashed border-slate-200 text-slate-400 text-xs">
                  No attachments associated with this email.
                </div>
              )}
            </div>
          )}
        </div>

        {/* Reclassification & Analyst Feedback Bar */}
        <div className="p-4 bg-white border-t border-slate-200 flex flex-col sm:flex-row items-center justify-between gap-3">
          <div className="w-full sm:w-auto flex-1 flex items-center gap-2">
            <input
              type="text"
              value={reclassifyNotes}
              onChange={(e) => setReclassifyNotes(e.target.value)}
              placeholder="Analyst reason / audit notes (optional)..."
              className="w-full px-3 py-2 text-xs rounded-xl border border-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-500 bg-slate-50"
            />
          </div>

          <div className="flex items-center gap-2 flex-wrap justify-end w-full sm:w-auto">
            <span className="text-xs font-semibold text-slate-500 mr-1">Reclassify:</span>

            {message.folder !== 'genuine' && (
              <button
                disabled={isSubmitting}
                onClick={() => handleActionReclassify('genuine')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-xs transition-colors cursor-pointer disabled:opacity-50"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>Genuine</span>
              </button>
            )}

            {message.folder !== 'spam' && (
              <button
                disabled={isSubmitting}
                onClick={() => handleActionReclassify('spam')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-red-600 hover:bg-red-700 text-white font-bold text-xs transition-colors cursor-pointer disabled:opacity-50"
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>Spam / Threat</span>
              </button>
            )}

            {message.folder !== 'review' && (
              <button
                disabled={isSubmitting}
                onClick={() => handleActionReclassify('review')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-amber-500 hover:bg-amber-600 text-white font-bold text-xs transition-colors cursor-pointer disabled:opacity-50"
              >
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>Review Required</span>
              </button>
            )}
          </div>
        </div>

        {feedbackMsg && (
          <div className="px-5 py-2 bg-emerald-50 border-t border-emerald-200 text-emerald-800 text-xs font-medium flex items-center justify-between">
            <span>{feedbackMsg}</span>
          </div>
        )}
      </div>
    </div>
  );
};
