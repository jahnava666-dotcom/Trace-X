import React, { useState, useEffect, useCallback } from 'react';
import {
  GmailStatusResponse,
  GmailSyncedMessage,
  GmailFolderType,
  EmailInvestigationCase
} from '../../types/forensics';
import { apiClient } from '../../api/client';
import { EmailViewerModal } from './EmailViewerModal';
import { RiskBadge } from '../common/RiskBadge';
import {
  Inbox,
  Mail,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  RefreshCw,
  Play,
  Pause,
  LogOut,
  ExternalLink,
  Lock,
  Search,
  Filter,
  Eye,
  CheckCircle2,
  Paperclip,
  Clock,
  Layers,
  ArrowRight,
  Sparkles
} from 'lucide-react';

interface GmailInboxViewProps {
  onOpenInvestigationCase?: (c: EmailInvestigationCase) => void;
}

export const GmailInboxView: React.FC<GmailInboxViewProps> = ({ onOpenInvestigationCase }) => {
  const [status, setStatus] = useState<GmailStatusResponse>({
    connected: false,
    clientIdConfigured: false,
    account: null,
    totalSynced: 0,
    spamCount: 0,
    genuineCount: 0,
    reviewCount: 0,
    syncStatus: 'idle',
    lastSyncTime: null,
    copyOnlyMode: true
  });

  // Active view folder: 'all' | 'inbox' | 'spam' | 'trash' | 'archive' | 'threats' | 'genuine' | 'review'
  const [activeFolder, setActiveFolder] = useState<
    'all' | 'inbox' | 'spam' | 'trash' | 'archive' | 'threats' | 'genuine' | 'review'
  >('inbox');
  const [messages, setMessages] = useState<GmailSyncedMessage[]>([]);
  const [totalCount, setTotalCount] = useState<number>(0);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isSyncing, setIsSyncing] = useState<boolean>(false);
  const [isReanalyzing, setIsReanalyzing] = useState<boolean>(false);
  const [selectedMessage, setSelectedMessage] = useState<GmailSyncedMessage | null>(null);
  const [isViewerOpen, setIsViewerOpen] = useState<boolean>(false);
  const [notificationMsg, setNotificationMsg] = useState<{ text: string; type: 'success' | 'error' | 'info' | 'warning' } | null>(null);

  const showNotification = (text: string, type: 'success' | 'error' | 'info' | 'warning' = 'info') => {
    setNotificationMsg({ text, type });
    setTimeout(() => setNotificationMsg(null), 4000);
  };

  // Fetch status and messages
  const fetchStatus = useCallback(async () => {
    try {
      const s = await apiClient.getGmailStatus();
      setStatus(s);
    } catch (err) {
      console.warn('Failed to fetch Gmail status:', err);
    }
  }, []);

  const fetchMessages = useCallback(async () => {
    setIsLoading(true);
    try {
      let folderParam: string | undefined = undefined;
      let locationParam: string | undefined = undefined;

      if (activeFolder === 'inbox') {
        locationParam = 'inbox';
      } else if (activeFolder === 'spam') {
        locationParam = 'spam';
      } else if (activeFolder === 'trash') {
        locationParam = 'trash';
      } else if (activeFolder === 'archive') {
        locationParam = 'archive';
      } else if (activeFolder === 'threats') {
        folderParam = 'spam';
      } else if (activeFolder === 'genuine') {
        folderParam = 'genuine';
      } else if (activeFolder === 'review') {
        folderParam = 'review';
      }

      const res = await apiClient.getGmailMessages(folderParam, searchQuery || undefined, 50, 0, locationParam);
      setMessages(res.messages || []);
      setTotalCount(res.total || 0);
    } catch (err) {
      console.warn('Failed to fetch messages:', err);
    } finally {
      setIsLoading(false);
    }
  }, [activeFolder, searchQuery]);

  useEffect(() => {
    fetchStatus();
    fetchMessages();
    // Real-time automatic polling (every 12 seconds) to immediately reflect background-synced messages
    const pollInterval = setInterval(() => {
      fetchStatus();
      fetchMessages();
    }, 12000);
    return () => clearInterval(pollInterval);
  }, [fetchStatus, fetchMessages]);

  // Folder-specific email counts:
  const totalEmailsCount = typeof status.totalSynced === 'number'
    ? status.totalSynced
    : (typeof totalCount === 'number' ? totalCount : messages.length);

  const inboxCount = typeof status.inboxCount === 'number'
    ? status.inboxCount
    : messages.filter(m => m.isInbox).length;

  const spamFolderCount = typeof status.gmailSpamCount === 'number'
    ? status.gmailSpamCount
    : messages.filter(m => m.isSpam).length;

  const trashCount = typeof status.trashCount === 'number'
    ? status.trashCount
    : messages.filter(m => m.isTrash).length;

  const archivedCount = typeof status.archivedCount === 'number'
    ? status.archivedCount
    : messages.filter(m => !m.isInbox && !m.isSpam && !m.isTrash).length;

  const threatsDetectedCount = typeof status.spamCount === 'number'
    ? status.spamCount
    : messages.filter(m => m.folder === 'spam').length;

  const genuineEmailsCount = typeof status.genuineCount === 'number'
    ? status.genuineCount
    : messages.filter(m => m.folder === 'genuine').length;

  const pendingReviewCount = typeof status.reviewCount === 'number'
    ? status.reviewCount
    : messages.filter(m => m.folder === 'review').length;

  // Trigger manual AI reanalysis
  const handleReanalyzeAll = async () => {
    if (isReanalyzing) return;
    setIsReanalyzing(true);
    showNotification('Re-analyzing emails with TRACE-X deep AI threat engine...', 'info');
    try {
      const res = await apiClient.reanalyzeGmailMessages();
      if (res.success) {
        showNotification(res.message || `Re-analyzed ${res.analyzedCount || 0} emails successfully.`, 'success');
        await fetchStatus();
        await fetchMessages();
      } else {
        showNotification(res.message || 'Re-analysis failed.', 'error');
      }
    } catch {
      showNotification('Re-analysis encountered a network error.', 'error');
    } finally {
      setIsReanalyzing(false);
    }
  };

  // Connect Gmail: Redirect to OAuth URL
  const handleConnectGmail = async () => {
    try {
      const connectData = await apiClient.getGmailConnectUrl();
      if (connectData?.authUrl) {
        window.location.href = connectData.authUrl;
      } else {
        showNotification('Google OAuth credentials not configured on backend. Please configure GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.', 'error');
      }
    } catch (err) {
      showNotification('Could not initiate Google OAuth connection.', 'error');
    }
  };

  // Trigger manual sync
  const handleSyncNow = async () => {
    if (isSyncing) return;
    setIsSyncing(true);
    showNotification('Synchronizing messages from Gmail in Copy-Only Mode...', 'info');
    try {
      const res = await apiClient.syncGmailNow(15);
      if (res.success) {
        const imported = res.importedCount ?? res.imported ?? 0;
        const msg = res.message || `Sync complete: ${imported} new emails analyzed. (${res.spamCount ?? 0} spam, ${res.genuineCount ?? 0} genuine, ${res.reviewCount ?? 0} review)`;
        showNotification(msg, 'success');
        if (res.warnings && res.warnings.length > 0) {
          showNotification(`Notice: ${res.warnings.length} warning(s) during sync: ${res.warnings[0]}`, 'warning');
        }
      } else {
        const errorDetail = res.message || res.error || 'Gmail synchronization encountered an issue.';
        showNotification(errorDetail, 'error');
      }
      await fetchStatus();
      await fetchMessages();
    } catch (err) {
      showNotification('Sync operation encountered a network error.', 'error');
    } finally {
      setIsSyncing(false);
    }
  };

  // Pause / Resume
  const handleTogglePause = async () => {
    try {
      if (status.syncStatus === 'paused') {
        const res = await apiClient.resumeGmailSync();
        if (res.success) {
          showNotification('Gmail synchronization resumed.', 'success');
        }
      } else {
        const res = await apiClient.pauseGmailSync();
        if (res.success) {
          showNotification('Gmail synchronization paused.', 'info');
        }
      }
      await fetchStatus();
    } catch {
      showNotification('Failed to toggle sync status.', 'error');
    }
  };

  // Disconnect
  const handleDisconnect = async () => {
    if (!window.confirm('Disconnect this Gmail account from TRACE-X? Original emails in Gmail will remain intact.')) return;
    try {
      const res = await apiClient.disconnectGmail();
      if (res.success) {
        showNotification('Gmail account disconnected.', 'success');
        await fetchStatus();
        await fetchMessages();
      }
    } catch {
      showNotification('Failed to disconnect Gmail account.', 'error');
    }
  };

  // Open email viewer
  const handleOpenEmail = async (msg: GmailSyncedMessage) => {
    try {
      const detail = await apiClient.getGmailMessageDetail(msg.id);
      setSelectedMessage(detail || msg);
    } catch {
      setSelectedMessage(msg);
    }
    setIsViewerOpen(true);
  };

  // Reclassify
  const handleReclassify = async (messageId: string, folder: GmailFolderType, notes?: string) => {
    const res = await apiClient.reclassifyGmailMessage(messageId, folder, notes);
    if (res.success) {
      // Update local state
      setMessages((prev) =>
        prev.map((m) =>
          m.id === messageId
            ? { ...m, folder, userOverride: true, correctionNotes: notes }
            : m
        )
      );
      if (selectedMessage && selectedMessage.id === messageId) {
        setSelectedMessage({
          ...selectedMessage,
          folder,
          userOverride: true,
          correctionNotes: notes
        });
      }
      await fetchStatus();
    }
  };

  return (
    <div className="space-y-6">
      {/* Toast Notification */}
      {notificationMsg && (
        <div
          className={`p-4 rounded-xl border text-sm font-semibold flex items-center justify-between shadow-lg transition-all animate-in slide-in-from-top-2 ${
            notificationMsg.type === 'success'
              ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
              : notificationMsg.type === 'error'
              ? 'bg-red-50 text-red-800 border-red-200'
              : notificationMsg.type === 'warning'
              ? 'bg-amber-50 text-amber-800 border-amber-200'
              : 'bg-blue-50 text-blue-800 border-blue-200'
          }`}
        >
          <span>{notificationMsg.text}</span>
          <button
            onClick={() => setNotificationMsg(null)}
            className="text-slate-400 hover:text-slate-700 ml-4 font-bold"
          >
            ×
          </button>
        </div>
      )}

      {/* Connection & Header Bar */}
      <div className="bg-white rounded-2xl p-6 border border-slate-200 shadow-sm">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-500 animate-pulse" />
              <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500 font-mono">
                TRACE-X Automatic Gmail Ingestion Engine
              </span>
              <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-bold bg-blue-50 text-blue-700 border border-blue-200">
                <Lock className="w-3 h-3" />
                <span>Strict Copy-Only Mode</span>
              </span>
            </div>

            <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-900 tracking-tight">
              Synchronized Gmail Mailbox
            </h1>
            <p className="text-xs sm:text-sm text-slate-500 max-w-2xl">
              Real-time mirror and AI threat classification of incoming user emails. Live Gmail messages,
              labels, and trash remain completely untouched.
            </p>
          </div>

          {/* Action buttons / Account status */}
          <div className="flex flex-wrap items-center gap-3">
            {status.connected && status.account ? (
              <div className="flex items-center gap-2 flex-wrap">
                <div className="px-3.5 py-2 rounded-xl bg-slate-50 border border-slate-200 text-xs">
                  <span className="text-slate-500 block text-[10px] uppercase font-bold">Connected Inbox</span>
                  <span className="font-mono font-bold text-slate-800">{status.account.email}</span>
                </div>

                <div className="px-3.5 py-2 rounded-xl bg-slate-50 border border-slate-200 text-xs">
                  <span className="text-slate-500 block text-[10px] uppercase font-bold">Auto-Sync Daemon</span>
                  <div className="flex items-center gap-1.5 font-bold text-xs mt-0.5">
                    {status.syncStatus === 'syncing' || isSyncing ? (
                      <span className="text-blue-600 flex items-center gap-1 font-mono">
                        <RefreshCw className="w-3 h-3 animate-spin" />
                        Syncing...
                      </span>
                    ) : status.syncStatus === 'paused' ? (
                      <span className="text-amber-600 font-mono">Paused</span>
                    ) : status.syncStatus === 'auth_expired' ? (
                      <span className="text-rose-600 font-mono">Auth Expired</span>
                    ) : (
                      <span className="text-emerald-600 flex items-center gap-1 font-mono">
                        <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse"></span>
                        Active (30s Polling)
                      </span>
                    )}
                  </div>
                </div>

                <button
                  onClick={handleSyncNow}
                  disabled={isSyncing || status.syncStatus === 'paused'}
                  className="inline-flex items-center gap-2 rounded-xl bg-blue-600 px-4 py-2.5 text-xs sm:text-sm font-bold text-white shadow-lg shadow-blue-600/20 hover:bg-blue-700 transition-all cursor-pointer disabled:opacity-50"
                  title="Pull latest messages from Gmail"
                >
                  <RefreshCw className={`w-4 h-4 ${isSyncing ? 'animate-spin' : ''}`} />
                  <span>{isSyncing ? 'Syncing...' : 'Sync Now'}</span>
                </button>

                <button
                  onClick={handleReanalyzeAll}
                  disabled={isReanalyzing || isSyncing}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-50 border border-indigo-200 px-3.5 py-2.5 text-xs sm:text-sm font-bold text-indigo-700 hover:bg-indigo-100 transition-all cursor-pointer disabled:opacity-50"
                  title="Re-run deep AI threat classification across stored emails"
                >
                  <Sparkles className={`w-4 h-4 ${isReanalyzing ? 'animate-spin' : ''}`} />
                  <span>{isReanalyzing ? 'Analyzing...' : 'Re-analyze AI'}</span>
                </button>

                <button
                  onClick={handleTogglePause}
                  className={`inline-flex items-center gap-1.5 px-3 py-2.5 rounded-xl border text-xs sm:text-sm font-semibold transition-colors cursor-pointer ${
                    status.syncStatus === 'paused'
                      ? 'bg-amber-50 text-amber-800 border-amber-200 hover:bg-amber-100'
                      : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                  }`}
                  title={status.syncStatus === 'paused' ? 'Resume synchronization' : 'Pause synchronization'}
                >
                  {status.syncStatus === 'paused' ? (
                    <>
                      <Play className="w-4 h-4 text-emerald-600" />
                      <span>Resume</span>
                    </>
                  ) : (
                    <>
                      <Pause className="w-4 h-4 text-amber-600" />
                      <span>Pause</span>
                    </>
                  )}
                </button>

                <button
                  onClick={handleDisconnect}
                  className="p-2.5 text-slate-400 hover:text-red-600 hover:bg-red-50 rounded-xl border border-slate-200 transition-colors cursor-pointer"
                  title="Disconnect Gmail Account"
                >
                  <LogOut className="w-4 h-4" />
                </button>
              </div>
            ) : (
              <button
                onClick={handleConnectGmail}
                className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-indigo-600 px-5 py-3 text-sm font-bold text-white shadow-lg shadow-blue-600/20 hover:from-blue-700 hover:to-indigo-700 transition-all hover:scale-[1.01] cursor-pointer"
              >
                <Mail className="w-4 h-4" />
                <span>Connect Gmail via Google OAuth</span>
              </button>
            )}
          </div>
        </div>

        {/* Not connected notice banner */}
        {!status.connected && (
          <div className="mt-6 p-4 rounded-xl bg-amber-50/70 border border-amber-200/80 flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <p className="text-xs sm:text-sm font-bold text-amber-900">
                Gmail Mailbox Not Connected
              </p>
              <p className="text-xs text-amber-700 leading-relaxed">
                Connect your Google account with read-only permissions (<code>https://www.googleapis.com/auth/gmail.readonly</code>)
                to automatically stream arriving emails into TRACE-X for AI phishing analysis, IP origin forensics, and automated triage.
                TRACE-X operates in copy-only mode and will never delete, move, or modify emails in your actual Gmail inbox.
              </p>
            </div>
          </div>
        )}
      </div>

      {/* Metrics Cards Bar: Primary Locations (Inbox, Spam, Trash, All Mail) */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        {/* Primary / Inbox */}
        <div
          onClick={() => setActiveFolder('inbox')}
          className={`p-4 rounded-2xl border transition-all cursor-pointer ${
            activeFolder === 'inbox'
              ? 'bg-blue-50/70 border-blue-300 ring-2 ring-blue-500/20'
              : 'bg-white border-slate-200 hover:border-slate-300 shadow-sm'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold uppercase text-blue-700">Primary / Inbox</span>
            <Inbox className="w-4 h-4 text-blue-600" />
          </div>
          <p className="text-2xl font-extrabold text-blue-900 mt-2">{inboxCount}</p>
          <span className="text-[11px] text-slate-500 font-medium">Gmail INBOX label</span>
        </div>

        {/* Gmail Spam */}
        <div
          onClick={() => setActiveFolder('spam')}
          className={`p-4 rounded-2xl border transition-all cursor-pointer ${
            activeFolder === 'spam'
              ? 'bg-amber-50/70 border-amber-300 ring-2 ring-amber-500/20'
              : 'bg-white border-slate-200 hover:border-slate-300 shadow-sm'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold uppercase text-amber-700">Gmail Spam</span>
            <AlertTriangle className="w-4 h-4 text-amber-600" />
          </div>
          <p className="text-2xl font-extrabold text-amber-900 mt-2">{spamFolderCount}</p>
          <span className="text-[11px] text-slate-500 font-medium">Gmail SPAM label</span>
        </div>

        {/* Gmail Trash */}
        <div
          onClick={() => setActiveFolder('trash')}
          className={`p-4 rounded-2xl border transition-all cursor-pointer ${
            activeFolder === 'trash'
              ? 'bg-rose-50/70 border-rose-300 ring-2 ring-rose-500/20'
              : 'bg-white border-slate-200 hover:border-slate-300 shadow-sm'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold uppercase text-rose-700">Gmail Trash</span>
            <LogOut className="w-4 h-4 text-rose-600 rotate-90" />
          </div>
          <p className="text-2xl font-extrabold text-rose-900 mt-2">{trashCount}</p>
          <span className="text-[11px] text-slate-500 font-medium">Gmail TRASH label</span>
        </div>

        {/* All Mail */}
        <div
          onClick={() => setActiveFolder('all')}
          className={`p-4 rounded-2xl border transition-all cursor-pointer ${
            activeFolder === 'all'
              ? 'bg-slate-100 border-slate-400 ring-2 ring-slate-500/20'
              : 'bg-white border-slate-200 hover:border-slate-300 shadow-sm'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold uppercase text-slate-700">All Mail</span>
            <Layers className="w-4 h-4 text-slate-600" />
          </div>
          <p className="text-2xl font-extrabold text-slate-900 mt-2">{totalEmailsCount}</p>
          <span className="text-[11px] text-slate-500 font-medium">All synchronized copies</span>
        </div>
      </div>

      {/* Filter Tabs & Search Bar */}
      <div className="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="p-4 border-b border-slate-100 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          {/* Sub-folder selector pills: 4 Native Locations + 3 TRACE-X Verdict Filters */}
          <div className="flex items-center gap-1.5 overflow-x-auto pb-1 sm:pb-0">
            <button
              onClick={() => setActiveFolder('inbox')}
              className={`px-3 py-1.5 rounded-xl text-xs font-bold transition-all cursor-pointer shrink-0 flex items-center gap-1.5 ${
                activeFolder === 'inbox'
                  ? 'bg-blue-600 text-white'
                  : 'bg-blue-50 text-blue-700 hover:bg-blue-100'
              }`}
            >
              <Inbox className="w-3.5 h-3.5" />
              <span>Inbox ({inboxCount})</span>
            </button>

            <button
              onClick={() => setActiveFolder('spam')}
              className={`px-3 py-1.5 rounded-xl text-xs font-bold transition-all cursor-pointer shrink-0 flex items-center gap-1.5 ${
                activeFolder === 'spam'
                  ? 'bg-amber-600 text-white'
                  : 'bg-amber-50 text-amber-800 hover:bg-amber-100'
              }`}
            >
              <AlertTriangle className="w-3.5 h-3.5" />
              <span>Spam ({spamFolderCount})</span>
            </button>

            <button
              onClick={() => setActiveFolder('trash')}
              className={`px-3 py-1.5 rounded-xl text-xs font-bold transition-all cursor-pointer shrink-0 flex items-center gap-1.5 ${
                activeFolder === 'trash'
                  ? 'bg-rose-600 text-white'
                  : 'bg-rose-50 text-rose-700 hover:bg-rose-100'
              }`}
            >
              <LogOut className="w-3.5 h-3.5 rotate-90" />
              <span>Trash ({trashCount})</span>
            </button>

            <button
              onClick={() => setActiveFolder('all')}
              className={`px-3 py-1.5 rounded-xl text-xs font-bold transition-all cursor-pointer shrink-0 ${
                activeFolder === 'all'
                  ? 'bg-slate-900 text-white'
                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              All Mail ({totalEmailsCount})
            </button>

            <button
              onClick={() => setActiveFolder('archive')}
              className={`px-3 py-1.5 rounded-xl text-xs font-bold transition-all cursor-pointer shrink-0 ${
                activeFolder === 'archive'
                  ? 'bg-slate-700 text-white'
                  : 'bg-slate-50 text-slate-600 border border-slate-200 hover:bg-slate-100'
              }`}
              title="Emails archived or with no active folder labels"
            >
              Archive ({archivedCount})
            </button>

            <div className="h-4 w-px bg-slate-200 mx-1 hidden sm:block" />

            <button
              onClick={() => setActiveFolder('threats')}
              className={`px-3 py-1.5 rounded-xl text-xs font-bold transition-all cursor-pointer shrink-0 flex items-center gap-1.5 ${
                activeFolder === 'threats'
                  ? 'bg-red-600 text-white'
                  : 'bg-red-50 text-red-700 hover:bg-red-100'
              }`}
              title="TRACE-X AI Threat Verdict"
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              <span>Threats ({threatsDetectedCount})</span>
            </button>

            <button
              onClick={() => setActiveFolder('genuine')}
              className={`px-3 py-1.5 rounded-xl text-xs font-bold transition-all cursor-pointer shrink-0 flex items-center gap-1.5 ${
                activeFolder === 'genuine'
                  ? 'bg-emerald-600 text-white'
                  : 'bg-emerald-50 text-emerald-700 hover:bg-emerald-100'
              }`}
              title="TRACE-X Genuine Verdict"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Genuine ({genuineEmailsCount})</span>
            </button>

            <button
              onClick={() => setActiveFolder('review')}
              className={`px-3 py-1.5 rounded-xl text-xs font-bold transition-all cursor-pointer shrink-0 flex items-center gap-1.5 ${
                activeFolder === 'review'
                  ? 'bg-amber-600 text-white'
                  : 'bg-amber-50 text-amber-800 hover:bg-amber-100'
              }`}
              title="TRACE-X Review Required Verdict"
            >
              <AlertTriangle className="w-3.5 h-3.5" />
              <span>Review ({pendingReviewCount})</span>
            </button>
          </div>

          {/* Search Input */}
          <div className="relative w-full sm:w-72">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search sender, subject..."
              className="w-full pl-9 pr-3 py-1.5 text-xs rounded-xl border border-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-500 bg-slate-50"
            />
          </div>
        </div>

        {/* Message List Table */}
        {isLoading ? (
          <div className="p-12 text-center text-slate-500 flex flex-col items-center justify-center">
            <RefreshCw className="w-6 h-6 animate-spin text-blue-600 mb-2" />
            <p className="text-xs font-semibold">Loading synchronized messages...</p>
          </div>
        ) : messages.length === 0 ? (
          <div className="p-12 text-center text-slate-400 flex flex-col items-center justify-center">
            <Mail className="w-10 h-10 text-slate-300 mb-3" />
            <p className="text-sm font-bold text-slate-600">No messages in this folder</p>
            <p className="text-xs text-slate-400 mt-1 max-w-sm">
              {status.connected
                ? 'Click "Sync Now" above to retrieve latest incoming messages from your connected Gmail inbox.'
                : 'Connect your Gmail account using the button above to begin automatic synchronization.'}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-slate-50/80 text-slate-500 uppercase font-mono text-[10px] tracking-wider border-b border-slate-200">
                  <th className="py-3 px-4">Verdict & Risk</th>
                  <th className="py-3 px-4">Sender</th>
                  <th className="py-3 px-4">Subject & Snippet</th>
                  <th className="py-3 px-4">Gmail Location</th>
                  <th className="py-3 px-4">AI Verdict</th>
                  <th className="py-3 px-4">Received</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {messages.map((msg) => (
                  <tr
                    key={msg.id}
                    className="hover:bg-slate-50/70 transition-colors group cursor-pointer"
                    onClick={() => handleOpenEmail(msg)}
                  >
                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-2">
                        <RiskBadge verdict={msg.verdict} size="sm" />
                        <span
                          className={`font-mono font-bold text-xs ${
                            msg.riskScore >= 70
                              ? 'text-red-600'
                              : msg.riskScore >= 40
                              ? 'text-amber-600'
                              : 'text-emerald-600'
                          }`}
                        >
                          {msg.riskScore}
                        </span>
                      </div>
                    </td>

                    <td className="py-3 px-4 font-medium text-slate-800 max-w-[180px] truncate">
                      <span title={msg.sender}>{msg.sender}</span>
                    </td>

                    <td className="py-3 px-4 max-w-[320px]">
                      <div className="flex items-center gap-1.5">
                        <span className="font-semibold text-slate-900 truncate">
                          {msg.subject || '(No Subject)'}
                        </span>
                        {msg.hasAttachments && (
                          <span title="Has attachments">
                            <Paperclip className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-slate-500 truncate mt-0.5">
                        {msg.snippet || '(No snippet available)'}
                      </p>
                    </td>

                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-1 flex-wrap">
                        {msg.isInbox && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-blue-100 text-blue-800 border border-blue-200">
                            INBOX
                          </span>
                        )}
                        {msg.isSpam && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-amber-100 text-amber-800 border border-amber-200">
                            SPAM
                          </span>
                        )}
                        {msg.isTrash && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-rose-100 text-rose-800 border border-rose-200">
                            TRASH
                          </span>
                        )}
                        {!msg.isInbox && !msg.isSpam && !msg.isTrash && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-slate-100 text-slate-600 border border-slate-200">
                            ARCHIVE
                          </span>
                        )}
                        {/* Native Category Pills */}
                        {msg.labelIds?.includes('CATEGORY_UPDATES') && (
                          <span className="px-1 py-0.2 rounded text-[9px] font-medium bg-slate-100 text-slate-600 border border-slate-200">
                            Updates
                          </span>
                        )}
                        {msg.labelIds?.includes('CATEGORY_PROMOTIONS') && (
                          <span className="px-1 py-0.2 rounded text-[9px] font-medium bg-purple-50 text-purple-700 border border-purple-200">
                            Promotions
                          </span>
                        )}
                        {msg.labelIds?.includes('CATEGORY_SOCIAL') && (
                          <span className="px-1 py-0.2 rounded text-[9px] font-medium bg-sky-50 text-sky-700 border border-sky-200">
                            Social
                          </span>
                        )}
                        {msg.labelIds?.includes('CATEGORY_PERSONAL') && (
                          <span className="px-1 py-0.2 rounded text-[9px] font-medium bg-emerald-50 text-emerald-700 border border-emerald-200">
                            Primary
                          </span>
                        )}
                      </div>
                    </td>

                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-bold uppercase tracking-wider ${
                            msg.folder === 'spam'
                              ? 'bg-red-50 text-red-700 border border-red-200'
                              : msg.folder === 'genuine'
                              ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                              : 'bg-amber-50 text-amber-700 border border-amber-200'
                          }`}
                        >
                          {msg.folder === 'spam' ? 'Threat' : msg.folder === 'genuine' ? 'Genuine' : 'Review'}
                        </span>
                        {msg.analysisStatus === 'pending' && (
                          <span className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-slate-100 text-slate-600 border border-slate-200">
                            Pending
                          </span>
                        )}
                        {msg.analysisStatus === 'failed' && (
                          <span className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-rose-100 text-rose-700 border border-rose-200">
                            Failed
                          </span>
                        )}
                      </div>
                    </td>

                    <td className="py-3 px-4 whitespace-nowrap text-slate-500 text-[11px]">
                      {msg.receivedTimestamp
                        ? new Date(msg.receivedTimestamp).toLocaleDateString() +
                          ' ' +
                          new Date(msg.receivedTimestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
                        : msg.dateStr || 'Recent'}
                    </td>

                    <td className="py-3 px-4 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          onClick={() => handleOpenEmail(msg)}
                          className="px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold text-xs transition-colors cursor-pointer inline-flex items-center gap-1"
                        >
                          <Eye className="w-3.5 h-3.5" />
                          <span>View</span>
                        </button>

                        {msg.caseData && onOpenInvestigationCase && (
                          <button
                            onClick={() => onOpenInvestigationCase(msg.caseData!)}
                            className="px-2.5 py-1 rounded-lg bg-blue-50 hover:bg-blue-100 text-blue-700 font-semibold text-xs transition-colors cursor-pointer inline-flex items-center gap-1"
                            title="Open full forensic case"
                          >
                            <span>Dossier</span>
                            <ArrowRight className="w-3 h-3" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Email Viewer Modal */}
      <EmailViewerModal
        message={selectedMessage}
        isOpen={isViewerOpen}
        onClose={() => setIsViewerOpen(false)}
        onReclassify={handleReclassify}
        onOpenCase={onOpenInvestigationCase}
      />
    </div>
  );
};
