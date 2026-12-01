import { AI_PRESET_RESPONSES } from '../data/mockData';
import {
  EmailInvestigationCase,
  GeneratedReport,
  ThreatIntelligenceIndicator,
  IpGeolocationResult,
  EmailIpExtractionResponse,
  GmailFolderType,
  GmailAccount,
  GmailSyncedMessage,
  GmailStatusResponse,
  GmailConnectResponse,
  GmailSyncLog,
  ValidatedIocPackage
} from '../types/forensics';
import { EvidenceItem, VerificationResult } from '../services/evidenceService';

const API_BASE_URL = import.meta.env.VITE_API_URL || '';

/**
 * Helper to execute fetch requests with credentials (cookies) and optional Authorization header
 */
const authFetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
  const token = typeof window !== 'undefined' ? sessionStorage.getItem('tracex_auth_token') : null;
  const headers = new Headers(init?.headers || {});
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  return fetch(input, {
    ...init,
    credentials: init?.credentials || 'include',
    headers
  });
};

export type NotificationCategory =
  | 'new_email'
  | 'critical_threat'
  | 'high_risk'
  | 'evidence'
  | 'investigation'
  | 'system_sync'
  | 'security';

export interface AppNotification {
  id: string;
  userId?: string;
  category?: NotificationCategory | string;
  caseId?: string | null;
  resourceType?: 'case' | 'email' | 'evidence' | 'mailbox' | 'security' | string | null;
  resourceId?: string | null;
  title: string;
  desc: string;
  description?: string;
  severity?: 'critical' | 'high' | 'warning' | 'info' | 'success' | string;
  time: string;
  createdAt?: string | null;
  readAt?: string | null;
  unread: boolean;
  isRead?: boolean;
  urgent: boolean;
  isCritical?: boolean;
  type?: 'threat_alert' | 'audit_event';
}

export interface NotificationCounts {
  total: number;
  unread: number;
  read: number;
  critical: number;
}

export interface InAppNotificationListResponse {
  notifications: AppNotification[];
  counts: NotificationCounts;
}

export interface InAppNotificationPreferences {
  newEmail: boolean;
  criticalThreat: boolean;
  highRisk: boolean;
  evidence: boolean;
  systemSync: boolean;
  updatedAt?: string | null;
}

export const triggerNotificationRefresh = () => {
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('tracex:notifications-refresh'));
  }
};

export interface GlobalSearchResult {
  cases: EmailInvestigationCase[];
  evidence: EvidenceItem[];
  totalMatches: number;
  query: string;
}

/**
 * TRACE-X Production Client Layer
 * Communicates with FastAPI Digital Forensics & Threat Intelligence Backend
 */
export const apiClient = {
  // GET /api/cases/stats
  getDashboardStats: async (): Promise<{
    analyzedCount: number;
    mailboxCount?: number;
    manualUploadsCount?: number;
    threatsCount: number;
    highRiskCount: number;
    criticalCount: number;
    likelySafeCount: number;
    suspiciousCount: number;
    lastSyncTime?: string | null;
    isRealtimeLive: boolean;
  }> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/cases/stats`);
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Error fetching dashboard stats:', err);
    }
    return {
      analyzedCount: 0,
      threatsCount: 0,
      highRiskCount: 0,
      criticalCount: 0,
      likelySafeCount: 0,
      suspiciousCount: 0,
      isRealtimeLive: false
    };
  },

  // GET /api/search?q=...
  globalSearch: async (q: string): Promise<GlobalSearchResult> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/search?q=${encodeURIComponent(q.trim())}`);
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Error in global search:', err);
    }
    return { cases: [], evidence: [], totalMatches: 0, query: q };
  },

  // GET /api/notifications
  getNotifications: async (
    filter: 'all' | 'unread' | 'read' | 'critical' = 'all',
    limit = 50
  ): Promise<InAppNotificationListResponse> => {
    try {
      const res = await authFetch(
        `${API_BASE_URL}/api/notifications?filter=${encodeURIComponent(filter)}&limit=${limit}`
      );
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) {
          const unread = data.filter((n) => n.unread).length;
          return {
            notifications: data,
            counts: {
              total: data.length,
              unread,
              read: data.length - unread,
              critical: data.filter((n) => n.urgent).length
            }
          };
        }
        return {
          notifications: data.notifications || [],
          counts: data.counts || { total: 0, unread: 0, read: 0, critical: 0 }
        };
      }
    } catch (err) {
      console.warn('[TRACE-X] Error fetching notifications:', err);
    }
    return { notifications: [], counts: { total: 0, unread: 0, read: 0, critical: 0 } };
  },

  // PATCH /api/notifications/:id/read
  markNotificationRead: async (
    notificationId: string
  ): Promise<{ success: boolean; counts?: NotificationCounts }> => {
    try {
      const res = await authFetch(
        `${API_BASE_URL}/api/notifications/${encodeURIComponent(notificationId)}/read`,
        { method: 'PATCH' }
      );
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Error marking notification read:', err);
    }
    return { success: false };
  },

  // POST /api/notifications/mark-all-read
  markAllNotificationsRead: async (): Promise<{ success: boolean; counts?: NotificationCounts }> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/notifications/mark-all-read`, {
        method: 'POST'
      });
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Error marking all notifications read:', err);
    }
    return { success: false };
  },

  // DELETE /api/notifications/:id
  deleteNotification: async (
    notificationId: string
  ): Promise<{ success: boolean; counts?: NotificationCounts }> => {
    try {
      const res = await authFetch(
        `${API_BASE_URL}/api/notifications/${encodeURIComponent(notificationId)}`,
        { method: 'DELETE' }
      );
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Error deleting notification:', err);
    }
    return { success: false };
  },

  // DELETE /api/notifications/clear-read
  clearReadNotifications: async (): Promise<{ success: boolean; counts?: NotificationCounts }> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/notifications/clear-read`, {
        method: 'DELETE'
      });
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Error clearing read notifications:', err);
    }
    return { success: false };
  },

  // GET /api/health
  checkHealth: async (): Promise<{ status: string; version: string; database: string }> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/health`);
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Backend health check failed:', err);
    }
    return { status: 'offline', version: '1.0.0', database: 'unavailable' };
  },

  // POST /api/analyze-email
  analyzeEmail: async (input: { file?: File; rawText?: string; isDemo?: boolean }): Promise<EmailInvestigationCase> => {
    // Synthetic demo cases are disabled in production
    if (input.isDemo && !input.file && !input.rawText) {
      throw new Error('Synthetic demo cases are disabled in production. Please upload an email artifact (.eml, .msg) or paste raw RFC-822 header text.');
    }

    const formData = new FormData();
    if (input.file) {
      formData.append('file', input.file);
    }
    if (input.rawText) {
      formData.append('rawText', input.rawText);
    }

    const res = await fetch(`${API_BASE_URL}/api/analyze-email`, {
      method: 'POST',
      body: formData
    });

    if (res.ok) {
      const caseResult: EmailInvestigationCase = await res.json();
      return caseResult;
    } else {
      let detailMsg = `Server returned HTTP ${res.status}`;
      try {
        const errorData = await res.json();
        if (errorData?.detail) detailMsg = errorData.detail;
      } catch {}
      throw new Error(detailMsg);
    }
  },

  // POST /api/extract-email-ips
  extractEmailIps: async (input: { file?: File; rawText?: string }, signal?: AbortSignal): Promise<EmailIpExtractionResponse> => {
    const formData = new FormData();
    if (input.file) {
      formData.append('file', input.file);
    }
    if (input.rawText) {
      formData.append('rawText', input.rawText);
    }

    const res = await fetch(`${API_BASE_URL}/api/extract-email-ips`, {
      method: 'POST',
      body: formData,
      signal
    });

    if (!res.ok) {
      let errorMsg = `Server error (${res.status})`;
      try {
        const data = await res.json();
        if (data?.detail) errorMsg = data.detail;
      } catch {
        errorMsg = res.statusText || errorMsg;
      }
      throw new Error(errorMsg);
    }
    return await res.json();
  },

  // GET /api/cases
  getInvestigations: async (): Promise<{ cases: EmailInvestigationCase[]; isDemo: boolean }> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/cases`);
      if (res.ok) {
        const cases: EmailInvestigationCase[] = await res.json();
        if (Array.isArray(cases)) {
          return { cases, isDemo: false };
        }
      }
    } catch (err) {
      console.warn('[TRACE-X] Error fetching cases from backend API:', err);
    }
    return {
      cases: [],
      isDemo: false
    };
  },

  // GET /api/cases/{id}
  getInvestigationById: async (id: string): Promise<EmailInvestigationCase | null> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/cases/${id}`);
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn(`[TRACE-X] Error fetching case ${id}:`, err);
    }
    return null;
  },

  // PATCH /api/cases/{id}/status
  updateCaseStatus: async (
    caseId: string,
    status: 'Open' | 'Under Review' | 'Mitigated' | 'Closed'
  ): Promise<boolean> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/cases/${caseId}/status`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status })
      });
      return res.ok;
    } catch {
      return false;
    }
  },

  // DELETE /api/cases/{id}
  deleteCase: async (caseId: string): Promise<boolean> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/cases/${caseId}`, {
        method: 'DELETE'
      });
      return res.ok;
    } catch {
      return false;
    }
  },

  // GET /api/threat-intelligence
  getThreatIntelligence: async (filterOptions?: {
    search?: string;
    type?: string;
    view?: string;
    reputation?: string;
    caseId?: string;
  }): Promise<ThreatIntelligenceIndicator[]> => {
    try {
      const params = new URLSearchParams();
      if (filterOptions?.search) params.append('search', filterOptions.search.trim());
      if (filterOptions?.type && filterOptions.type !== 'All') params.append('type', filterOptions.type);
      if (filterOptions?.view) params.append('view', filterOptions.view);
      if (filterOptions?.reputation && filterOptions.reputation !== 'All') params.append('reputation', filterOptions.reputation);
      if (filterOptions?.caseId) params.append('case_id', filterOptions.caseId);

      const url = `${API_BASE_URL}/api/threat-intelligence${params.toString() ? `?${params.toString()}` : ''}`;
      const res = await fetch(url);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) return data;
      }
    } catch (err) {
      console.warn('[TRACE-X] Failed to fetch threat intel from API:', err);
    }
    return [];
  },

  // POST /api/threat-intelligence
  addThreatIndicator: async (indicator: {
    indicator_type: string;
    indicator_value: string;
    risk_level?: string;
    reputation?: string;
    source?: string;
    evidence?: string;
    details?: string;
    confidence?: number;
    severity?: string;
    case_id?: string;
    metadata?: Record<string, any>;
  }): Promise<ThreatIntelligenceIndicator> => {
    const res = await fetch(`${API_BASE_URL}/api/threat-intelligence`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(indicator)
    });
    if (!res.ok) {
      let errDetail = `HTTP ${res.status}`;
      try {
        const errJson = await res.json();
        if (errJson?.detail) errDetail = errJson.detail;
      } catch {
        errDetail = res.statusText || errDetail;
      }
      throw new Error(errDetail);
    }
    return await res.json();
  },

  // POST /api/threat-intelligence/sync
  syncThreatIntelligence: async (syncLocal: boolean = true): Promise<{
    status: string;
    message: string;
    providers: Record<string, string>;
    localTelemetrySynced: number;
    totalIndicators: number;
  }> => {
    const res = await fetch(`${API_BASE_URL}/api/threat-intelligence/sync?sync_local=${syncLocal}`, {
      method: 'POST'
    });
    if (!res.ok) {
      throw new Error(`Feed sync failed with status ${res.status}`);
    }
    return await res.json();
  },

  // GET /api/geolocation?ip=...
  getGeolocation: async (ip: string, signal?: AbortSignal): Promise<IpGeolocationResult> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/geolocation?ip=${encodeURIComponent(ip.trim())}`, { signal });
      if (!res.ok) {
        let errorMsg = `HTTP Error ${res.status}`;
        try {
          const data = await res.json();
          if (data?.detail) errorMsg = data.detail;
        } catch {
          errorMsg = res.statusText || errorMsg;
        }
        throw new Error(errorMsg);
      }
      return await res.json();
    } catch (err: any) {
      if (err.name === 'AbortError') {
        throw err;
      }
      console.warn('[TRACE-X] Geolocation lookup error:', err);
      throw err;
    }
  },

  // GET /api/evidence
  getEvidence: async (investigationId?: string): Promise<EvidenceItem[]> => {
    try {
      const url = investigationId
        ? `${API_BASE_URL}/api/evidence?investigation_id=${encodeURIComponent(investigationId)}`
        : `${API_BASE_URL}/api/evidence`;
      const res = await fetch(url);
      if (res.ok) return await res.json();
    } catch (err) {
      console.warn('[TRACE-X] Failed to fetch evidence from API:', err);
    }
    return [];
  },

  // POST /api/evidence (upload file)
  uploadEvidence: async (
    file: File,
    investigationId: string,
    evidenceType: string,
    description: string
  ): Promise<EvidenceItem | null> => {
    try {
      const formData = new FormData();
      formData.append('file', file);
      formData.append('investigation_id', investigationId);
      formData.append('evidence_type', evidenceType);
      formData.append('description', description);

      const res = await fetch(`${API_BASE_URL}/api/evidence`, {
        method: 'POST',
        body: formData
      });
      if (res.ok) return await res.json();
    } catch (err) {
      console.warn('[TRACE-X] Failed to upload evidence to API:', err);
    }
    return null;
  },

  // POST /api/evidence/verify
  verifyEvidenceHash: async (
    evidenceId: string,
    expectedHash: string,
    rawContent?: string
  ): Promise<VerificationResult> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/evidence/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ evidenceId, expectedHash, rawContent })
      });
      if (res.ok) return await res.json();
    } catch (err) {
      console.warn('[TRACE-X] Evidence verification request error:', err);
    }
    return {
      verified: false,
      computedHash: null,
      expectedHash,
      timestamp: new Date().toISOString(),
      message: 'Network error communicating with forensic verification engine.',
      forensicDisclaimer: 'Integrity verification requires an active backend connection.'
    };
  },

  // POST /api/reports/generate
  generateReport: async (
    caseId: string,
    format: 'PDF' | 'JSON' | 'STIX 2.1' = 'PDF'
  ): Promise<GeneratedReport> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/reports/generate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ caseId, format })
      });
      if (res.ok) return await res.json();
      const errData = await res.json().catch(() => null);
      throw new Error(errData?.detail || `Failed to generate report for ${caseId}`);
    } catch (err: any) {
      console.warn('[TRACE-X] Report generation API request error:', err);
      throw err;
    }
  },

  // GET /api/reports
  getReports: async (options?: {
    search?: string;
    threat_level?: string;
    format?: string;
    view?: string;
    date_range?: string;
    sort?: string;
  }): Promise<GeneratedReport[]> => {
    try {
      const params = new URLSearchParams();
      if (options?.search) params.append('search', options.search.trim());
      if (options?.threat_level && options.threat_level !== 'All') params.append('threat_level', options.threat_level);
      if (options?.format && options.format !== 'All') params.append('format', options.format);
      if (options?.view) params.append('view', options.view);
      if (options?.date_range && options.date_range !== 'all') params.append('date_range', options.date_range);
      if (options?.sort) params.append('sort', options.sort);

      const url = `${API_BASE_URL}/api/reports${params.toString() ? `?${params.toString()}` : ''}`;
      const res = await fetch(url);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) return data;
      }
    } catch (err) {
      console.warn('[TRACE-X] Error fetching reports:', err);
    }
    return [];
  },

  // GET /api/reports/:reportId
  getReportDetail: async (reportId: string): Promise<{
    report: GeneratedReport;
    case?: EmailInvestigationCase | null;
  } | null> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/reports/${encodeURIComponent(reportId)}`);
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn(`[TRACE-X] Error fetching report ${reportId}:`, err);
    }
    return null;
  },

  // GET /api/cases/export-csv
  exportInvestigationsCsv: async (view: 'operational' | 'archive' = 'operational'): Promise<boolean> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/cases/export-csv?view=${view}`);
      if (!res.ok) throw new Error(`Export failed with status ${res.status}`);
      const blob = await res.blob();
      const contentDisposition = res.headers.get('Content-Disposition');
      let targetFilename = `TRACE-X_Investigations_Export_${new Date().toISOString().split('T')[0]}.csv`;
      if (contentDisposition) {
        const match = contentDisposition.match(/filename="?([^";]+)"?/);
        if (match && match[1]) targetFilename = match[1];
      }
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = targetFilename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      return true;
    } catch (err) {
      console.warn('[TRACE-X] Error downloading CSV export:', err);
      return false;
    }
  },

  // GET /api/reports/:reportId/download
  downloadReportFile: async (reportId: string, filename?: string): Promise<boolean> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/reports/${encodeURIComponent(reportId)}/download`);
      if (!res.ok) {
        throw new Error(`Download failed with status ${res.status}`);
      }
      const blob = await res.blob();
      const contentDisposition = res.headers.get('Content-Disposition');
      let targetFilename = filename;
      if (!targetFilename && contentDisposition) {
        const match = contentDisposition.match(/filename="?([^";]+)"?/);
        if (match && match[1]) targetFilename = match[1];
      }
      if (!targetFilename) {
        targetFilename = `${reportId}.pdf`;
      }
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = targetFilename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      return true;
    } catch (err) {
      console.warn('[TRACE-X] Error downloading report:', err);
      return false;
    }
  },

  // GET /api/cases/:caseId/iocs/validated
  getValidatedIocs: async (caseId: string): Promise<ValidatedIocPackage | null> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/cases/${encodeURIComponent(caseId)}/iocs/validated`);
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn(`[TRACE-X] Error fetching validated IOCs for ${caseId}:`, err);
    }
    return null;
  },

  // GET /api/cases/:caseId/iocs/export?format=stix|json|csv|txt
  downloadIocExport: async (
    caseId: string,
    format: 'stix' | 'json' | 'csv' | 'txt',
    customFilename?: string
  ): Promise<boolean> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/cases/${encodeURIComponent(caseId)}/iocs/export?format=${format}`);
      if (!res.ok) {
        throw new Error(`IOC export failed with status ${res.status}`);
      }
      const blob = await res.blob();
      const contentDisposition = res.headers.get('Content-Disposition');
      let targetFilename = customFilename;
      if (!targetFilename && contentDisposition) {
        const match = contentDisposition.match(/filename="?([^";]+)"?/);
        if (match && match[1]) targetFilename = match[1];
      }
      if (!targetFilename) {
        const ext = format === 'stix' || format === 'json' ? 'json' : format;
        targetFilename = `${caseId}_Threat_Intel_${format.toUpperCase()}.${ext}`;
      }
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = targetFilename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      return true;
    } catch (err) {
      console.warn('[TRACE-X] Error downloading IOC export:', err);
      return false;
    }
  },

  // POST /api/cases
  createInvestigationCase: async (caseData: Partial<EmailInvestigationCase>): Promise<EmailInvestigationCase | null> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/cases`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(caseData)
      });
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Failed to create case via API:', err);
    }
    return null;
  },

  // GET /api/chat/status
  checkAiStatus: async (): Promise<AiStatusInfo> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/chat/status`);
      if (res.ok) {
        return await res.json();
      }
    } catch {
      // Backend unreachable
    }
    return {
      status: 'offline',
      provider: 'Local Offline Engine',
      error: 'Backend API service is currently unreachable'
    };
  },

  // POST /api/chat
  sendChatMessage: async (
    message: string,
    conversationId: string = 'default-session',
    context?: {
      current_page?: string;
      case_id?: string;
      case_data?: EmailInvestigationCase;
    }
  ): Promise<ChatMessageResponse> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message,
          conversation_id: conversationId,
          context
        })
      });
      if (res.ok) {
        const data = await res.json();
        return {
          answer: data.answer || data.response,
          response: data.response || data.answer,
          conversation_id: data.conversation_id || conversationId,
          intent: data.intent || 'general_cybersecurity',
          topic: data.topic || 'general_triage',
          confidence: data.confidence ?? 0.9,
          mode: data.mode || 'rule_based_expert',
          provider: data.provider || 'TRACE-X Intelligence Core',
          sources: data.sources || ['TRACE-X Core'],
          case_id: data.case_id,
          suggested_questions: data.suggested_questions || [
            'What does DMARC failure mean?',
            'What is SHA-256?',
            'How do I analyze an email in TRACE-X?'
          ],
          actions: data.actions || [{ label: 'Open Dashboard', action: 'navigate_dashboard' }],
          disclaimer: data.disclaimer,
          error: data.error
        };
      }
    } catch (err) {
      console.warn('[TRACE-X] Chat endpoint request failed, using local cyber-forensic fallback:', err);
    }

    // Client-side intelligent fallback when backend is unreachable or offline
    const q = message.toLowerCase().trim();
    let respText = '';
    let topic = 'general_triage';
    let intent = 'general_cybersecurity';

    // 1. General knowledge / Off-topic
    if (q.includes('capital of japan') || (q.includes('capital') && q.includes('japan'))) {
      respText = "The capital of Japan is **Tokyo**.\n\n*(Note: Operating in local offline fallback. TRACE-X Assistant specializes in email threat analysis and digital forensics.)*";
      topic = 'general_knowledge';
      intent = 'out_of_scope';
    } else if (q.includes('simpler words') || q.includes('simplify') || q.includes('layman') || q.includes('plain english')) {
      respText = "### In Simpler Words\n\nEmail forensics in TRACE-X checks three fundamental questions:\n\n1. **Is the sender real?** We check SPF, DKIM, and DMARC to confirm the email actually came from who claims to have sent it.\n2. **Where did it travel?** We trace the path across mail servers (Received headers) to spot suspicious relays.\n3. **Is it dangerous?** We inspect links and calculate digital fingerprints (SHA-256) of attachments to stop scams before harm is done.";
      topic = 'follow_up_simplify';
      intent = 'follow_up';
    } else if (q.includes('spf') && q.includes('dkim') && (q.includes('difference') || q.includes('vs') || q.includes('between'))) {
      respText = "### Difference Between SPF and DKIM\n\n- **SPF (Sender Policy Framework)** authorizes **sending servers**: the domain owner publishes IP addresses allowed to send mail on their behalf.\n- **DKIM (DomainKeys Identified Mail)** guarantees **message integrity**: the sending server cryptographically signs the email header and body using a private key, verified with a public DNS key.\n\n**DMARC** requires the domain in the visible `From:` header to align with SPF or DKIM.";
      topic = 'spf_vs_dkim';
      intent = 'threat_detection';
    } else if (q.includes('dmarc') && (q.includes('fail') || q.includes('mean') || q.includes('what'))) {
      respText = "### What Does a DMARC Failure Mean?\n\nA **DMARC failure** means the incoming message failed domain alignment under RFC 7489:\n\n1. The visible `From:` domain does not match the SPF authorized sending domain (`Return-Path:`).\n2. The visible `From:` domain does not match the cryptographic signature domain in DKIM (`d=`).\n\nBecause both checks failed, recipient mail servers enforce the domain's policy (`p=quarantine` or `p=reject`) to prevent spoofing.";
      topic = 'dmarc_failure_explanation';
      intent = 'threat_detection';
    } else if (q.includes('sha-256') || q.includes('sha256')) {
      respText = "### What is a SHA-256 Hash?\n\n**SHA-256 (Secure Hash Algorithm 256-bit)** is a mathematical algorithm that generates a unique 64-character fingerprint for any file or email.\n\n- **Tamper Evidence**: Altering even one byte completely changes the hash.\n- **Evidence Integrity**: TRACE-X computes SHA-256 hashes upon evidence acquisition to verify chain of custody without revealing private file contents.";
      topic = 'sha256_hash_explanation';
      intent = 'forensics_evidence';
    } else if (q.includes('preserve') || (q.includes('evidence') && (q.includes('how') || q.includes('custody')))) {
      respText = "### How to Preserve Forensic Evidence\n\n1. **Acquire Raw RFC-822 EML**: Export the untruncated message directly; do not forward or re-save from desktop clients.\n2. **Generate Baseline Hashes**: Compute SHA-256 digests immediately upon acquisition.\n3. **Maintain Chain of Custody**: Record timestamp (UTC), analyst name, and source mailbox.\n4. **Store in Evidence Vault**: Upload to TRACE-X's Evidence Vault where cryptographic hashes are verified.";
      topic = 'evidence_preservation';
      intent = 'forensics_evidence';
    } else if (q.includes('location verified') || q.includes('sender location') || q.includes('reliable is ip') || q.includes('accurate is ip')) {
      respText = "### Is a Sender's Location Verified by IP Geolocation?\n\n**No.** An IP-based location is never 100% verified proof of a sender's real-world identity. IP geolocation only identifies the registration point of the network infrastructure (ISP, data center, or proxy). Adversaries routinely route attacks through VPNs, Tor nodes, or compromised VPS relays.";
      topic = 'geolocation_reliability';
      intent = 'infrastructure_intelligence';
    } else if (q.includes('risk score') || q.includes('score')) {
      if (context?.case_data) {
        respText = `### Risk Score for ${context.case_data.caseId}\n\nComposite Threat Score: **${context.case_data.riskScore}/100** (${context.case_data.verdict})\n\nSubject: "${context.case_data.subject}"\nSender: ${context.case_data.from}\nSummary: ${context.case_data.summary}`;
      } else {
        respText = "### Understanding TRACE-X Risk Scores\n\nTRACE-X evaluates composite threat telemetry on a 0–100 scale:\n\n- **0–29**: Likely Safe\n- **30–59**: Suspicious\n- **60–84**: High Risk\n- **85–100**: Critical Threat\n\nUpload an email in **Analyze Email** to inspect a specific score.";
      }
      topic = 'risk_score_interpretation';
      intent = 'app_usage';
    } else if (q.includes('how to analyze') || q.includes('analyze an email') || q.includes('how do i analyze')) {
      respText = "### How to Analyze an Email in TRACE-X\n\n1. Go to the **Analyze Email** tab in the sidebar.\n2. Drag and drop a `.eml` or `.msg` file, paste raw headers, or click *Load Sample Phishing Email*.\n3. TRACE-X automatically validates SPF/DKIM/DMARC, traces Received hops, and calculates SHA-256 hashes.\n4. Review the generated investigation dossier and threat score.";
      topic = 'analyze_email_workflow';
      intent = 'app_usage';
    } else if (q.includes('phish')) {
      respText = "### What is Phishing?\n\n**Phishing** is a deceptive cyberattack where an adversary impersonates a trusted entity (bank, CEO, IT department) to steal credentials or deploy malware.\n\nCommon indicators include Return-Path mismatches, DMARC failures, lookalike domains, and deceptive redirects.";
      topic = 'phishing_explanation';
      intent = 'threat_detection';
    } else {
      respText = `### TRACE-X Local Intelligence Guidance\n\nI am operating in offline local mode and received your query: "*${message}*".\n\n**I can answer questions on:**\n- SPF, DKIM, and DMARC authentication protocols\n- Email header interpretation and Received hops\n- IP geolocation accuracy and network infrastructure\n- SHA-256 hashing and digital evidence preservation\n- TRACE-X platform workflows and case analysis`;
      topic = 'general_triage';
      intent = 'general_cybersecurity';
    }

    return {
      answer: respText,
      response: respText,
      conversation_id: conversationId,
      intent,
      topic,
      confidence: 0.85,
      mode: 'rule_based_expert',
      provider: 'TRACE-X Local Client Fallback',
      suggested_questions: [
        'What does DMARC failure mean?',
        'What is SHA-256?',
        'How do I analyze an email in TRACE-X?'
      ],
      actions: [
        { label: 'Analyze an Email', action: 'navigate_analyze' },
        { label: 'Open Dashboard', action: 'navigate_dashboard' }
      ],
      disclaimer: 'Offline mode: Operating via TRACE-X Local Cyber-Forensic Knowledge Base.'
    };
  },

  // POST /api/chat/clear
  clearChatHistory: async (conversationId: string = 'default-session'): Promise<boolean> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/chat/clear`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ conversation_id: conversationId })
      });
      return res.ok;
    } catch {
      return false;
    }
  },

  // POST /api/ai-assistant (maintained for backward compatibility)
  askAiAssistant: async (query: string, caseData?: EmailInvestigationCase): Promise<string> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/ai-assistant`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query, caseData })
      });
      if (res.ok) {
        const data = await res.json();
        if (data.answer || data.response) return data.answer || data.response;
      }
    } catch {
      // fallback
    }

    const chatFallback = await apiClient.sendChatMessage(query, 'assistant-compat', {
      current_page: 'results',
      case_id: caseData?.caseId,
      case_data: caseData
    });
    return chatFallback.answer || chatFallback.response;
  },

  // -------------------------------------------------------------
  // TRACE-X Automatic Gmail Integration & Real-Time Sync API
  // -------------------------------------------------------------

  // GET /api/gmail/status
  getGmailStatus: async (): Promise<GmailStatusResponse> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/gmail/status`);
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Error fetching Gmail status:', err);
    }
    return {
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
    };
  },

  // GET /api/gmail/connect
  getGmailConnectUrl: async (state?: string): Promise<GmailConnectResponse | null> => {
    try {
      const qs = state ? `?state=${encodeURIComponent(state)}` : '';
      const res = await authFetch(`${API_BASE_URL}/api/gmail/connect${qs}`);
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Error fetching Gmail connect URL:', err);
    }
    return null;
  },

  // POST /api/auth/exchange-code
  exchangeAuthCode: async (code: string): Promise<{
    success: boolean;
    accessToken?: string;
    tokenType?: string;
    userId?: string;
    expiresIn?: number;
  }> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/auth/exchange-code`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code })
      });
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Error exchanging authorization code:', err);
    }
    return { success: false };
  },

  // POST /api/gmail/sync
  syncGmailNow: async (maxMessages: number = 15): Promise<{
    success: boolean;
    syncType?: string;
    messagesFound?: number;
    imported?: number;
    importedCount?: number;
    skippedCount?: number;
    failedCount?: number;
    spamCount?: number;
    genuineCount?: number;
    reviewCount?: number;
    warnings?: string[];
    message?: string;
    error?: string;
  }> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/gmail/sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ maxMessages })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        return {
          ...data,
          importedCount: data.importedCount ?? data.imported ?? 0,
          message: data.message || `Synchronized ${data.importedCount ?? data.imported ?? 0} messages successfully.`
        };
      }
      return {
        success: false,
        importedCount: data.importedCount ?? data.imported ?? 0,
        message: data.detail || data.message || data.error || 'Gmail synchronization failed',
        warnings: data.warnings || []
      };
    } catch (err) {
      return {
        success: false,
        importedCount: 0,
        message: err instanceof Error ? err.message : 'Network error during sync',
        warnings: []
      };
    }
  },

  // POST /api/gmail/pause
  pauseGmailSync: async (): Promise<{ success: boolean; status?: string; message?: string }> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/gmail/pause`, { method: 'POST' });
      return await res.json();
    } catch (err) {
      return { success: false, message: 'Failed to pause Gmail sync' };
    }
  },

  // POST /api/gmail/resume
  resumeGmailSync: async (): Promise<{ success: boolean; status?: string; message?: string }> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/gmail/resume`, { method: 'POST' });
      return await res.json();
    } catch (err) {
      return { success: false, message: 'Failed to resume Gmail sync' };
    }
  },

  // POST /api/gmail/disconnect
  disconnectGmail: async (): Promise<{ success: boolean; message?: string }> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/gmail/disconnect`, { method: 'POST' });
      return await res.json();
    } catch (err) {
      return { success: false, message: 'Failed to disconnect Gmail account' };
    }
  },

  // GET /api/gmail/messages
  getGmailMessages: async (
    folder?: string,
    search?: string,
    limit: number = 50,
    offset: number = 0,
    location?: string
  ): Promise<{ total: number; limit: number; offset: number; messages: GmailSyncedMessage[] }> => {
    try {
      const params = new URLSearchParams();
      if (folder) params.append('folder', folder);
      if (location) params.append('location', location);
      if (search) params.append('search', search);
      params.append('limit', limit.toString());
      params.append('offset', offset.toString());

      const res = await authFetch(`${API_BASE_URL}/api/gmail/messages?${params.toString()}`);
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Error fetching Gmail messages:', err);
    }
    return { total: 0, limit, offset, messages: [] };
  },

  // GET /api/gmail/messages/{id}
  getGmailMessageDetail: async (messageId: string): Promise<GmailSyncedMessage | null> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/gmail/messages/${encodeURIComponent(messageId)}`);
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Error fetching message detail:', err);
    }
    return null;
  },

  // POST /api/gmail/messages/{id}/reclassify
  reclassifyGmailMessage: async (
    messageId: string,
    newFolder: GmailFolderType,
    notes?: string
  ): Promise<{ success: boolean; messageId?: string; folder?: string; userOverride?: boolean; notes?: string }> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/gmail/messages/${encodeURIComponent(messageId)}/reclassify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ newFolder, notes })
      });
      return await res.json();
    } catch (err) {
      return { success: false };
    }
  },

  // POST /api/gmail/reanalyze
  reanalyzeGmailMessages: async (messageId?: string): Promise<{
    success: boolean;
    analyzedCount?: number;
    failedCount?: number;
    pendingCount?: number;
    spamCount?: number;
    genuineCount?: number;
    reviewCount?: number;
    message?: string;
  }> => {
    try {
      const qs = messageId ? `?message_id=${encodeURIComponent(messageId)}` : '';
      const res = await authFetch(`${API_BASE_URL}/api/gmail/reanalyze${qs}`, {
        method: 'POST'
      });
      if (res.ok) {
        return await res.json();
      }
      return { success: false, message: 'Reanalysis failed on server' };
    } catch (err) {
      return { success: false, message: err instanceof Error ? err.message : 'Network error during reanalysis' };
    }
  },

  // GET /api/gmail/sync-history
  getGmailSyncHistory: async (limit: number = 20): Promise<GmailSyncLog[]> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/gmail/sync-history?limit=${limit}`);
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Error fetching sync history:', err);
    }
    return [];
  },

  // GET /api/settings
  getSettings: async (): Promise<UserSettingsResponse | null> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/settings`);
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[TRACE-X] Error fetching user settings:', err);
    }
    return null;
  },

  // PUT /api/settings
  updateSettings: async (payload: UpdateSettingsPayload): Promise<{
    success: boolean;
    message?: string;
    settings?: UserSettings;
    notificationPreferences?: InAppNotificationPreferences;
    providers?: SettingsProviders;
    deliveryStatus?: DeliveryStatus;
  }> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/settings`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) {
        return { success: false, message: data.detail || 'Failed to update preferences' };
      }
      return data;
    } catch (err) {
      return { success: false, message: err instanceof Error ? err.message : 'Network error updating settings' };
    }
  },

  // POST /api/settings/password-reset
  requestPasswordReset: async (email?: string): Promise<PasswordResetResponse> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/settings/password-reset`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email })
      });
      if (res.ok) {
        return await res.json();
      }
      const data = await res.json().catch(() => ({}));
      return {
        status: 'NOT_CONFIGURED',
        message: data.detail || 'Password reset request failed',
        email: email || ''
      };
    } catch (err) {
      return {
        status: 'NOT_CONFIGURED',
        message: 'Network error communicating with authentication service',
        email: email || ''
      };
    }
  },

  // POST /api/settings/change-password
  changePassword: async (payload: {
    currentPassword: string;
    newPassword: string;
    confirmPassword: string;
  }): Promise<{ success: boolean; message: string }> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/settings/change-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        return { success: false, message: data.detail || 'Password change failed.' };
      }
      return { success: true, message: data.message || 'Password changed successfully.' };
    } catch (err) {
      return { success: false, message: err instanceof Error ? err.message : 'Network error changing password.' };
    }
  },

  // POST /api/settings/confirm-password-reset
  confirmPasswordReset: async (payload: {
    token: string;
    newPassword: string;
    confirmPassword: string;
  }): Promise<{ success: boolean; message: string }> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/settings/confirm-password-reset`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        return { success: false, message: data.detail || 'Failed to reset password.' };
      }
      return { success: true, message: data.message || 'Password reset successful.' };
    } catch (err) {
      return { success: false, message: err instanceof Error ? err.message : 'Network error resetting password.' };
    }
  },

  // POST /api/settings/test-notification
  sendTestNotification: async (email?: string): Promise<{
    status: 'SUCCESS' | 'NOT_CONFIGURED' | 'DELIVERY_ERROR';
    message: string;
    recipient?: string;
    notificationId?: string;
    providerMessageId?: string;
  }> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/settings/test-notification`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email })
      });
      const data = await res.json();
      return data;
    } catch (err) {
      return {
        status: 'DELIVERY_ERROR',
        message: err instanceof Error ? err.message : 'Network error sending test notification',
        recipient: email
      };
    }
  },

  // POST /api/auth/login
  login: async (email: string, password: string): Promise<AuthSessionResponse> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        return { success: false, message: data.detail || 'Invalid email or password.' };
      }
      return data;
    } catch (err) {
      return {
        success: false,
        message: err instanceof Error ? err.message : 'Unable to reach authentication server.'
      };
    }
  },

  // POST /api/auth/register
  register: async (email: string, password: string, fullName: string): Promise<AuthSessionResponse> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password, fullName })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        return { success: false, message: data.detail || 'Registration failed.' };
      }
      return data;
    } catch (err) {
      return {
        success: false,
        message: err instanceof Error ? err.message : 'Unable to reach registration server.'
      };
    }
  },

  // GET /api/auth/me
  getCurrentUser: async (): Promise<{ authenticated: boolean; user?: AuthUserPayload }> => {
    try {
      const res = await authFetch(`${API_BASE_URL}/api/auth/me`);
      if (!res.ok) return { authenticated: false };
      return await res.json();
    } catch {
      return { authenticated: false };
    }
  },

  // POST /api/auth/logout
  logout: async (): Promise<void> => {
    try {
      await authFetch(`${API_BASE_URL}/api/auth/logout`, { method: 'POST' });
    } catch {
      // Non-blocking logout
    }
  },

  // POST /api/auth/forgot-password
  forgotPassword: async (email: string): Promise<ForgotPasswordResponse> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/auth/forgot-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        return {
          status: data.status || 'SUCCESS',
          message:
            data.message ||
            'If an account with that email address exists, password recovery instructions have been sent.'
        };
      }
      const detailObj = typeof data.detail === 'object' && data.detail !== null ? data.detail : null;
      const detailMsg =
        detailObj?.message ||
        (typeof data.detail === 'string' ? data.detail : null) ||
        data.message ||
        'Password recovery request failed.';
      const statusCode =
        detailObj?.status ||
        (res.status === 503
          ? 'NOT_CONFIGURED'
          : res.status === 429
          ? 'RATE_LIMITED'
          : res.status === 502
          ? 'DELIVERY_ERROR'
          : 'ERROR');

      return {
        status: statusCode,
        message: detailMsg,
        missingEnvVars: detailObj?.missingEnvVars
      };
    } catch (err) {
      return {
        status: 'ERROR',
        message: err instanceof Error ? err.message : 'Network error communicating with recovery service.'
      };
    }
  },

  // GET /api/auth/verify-reset-token
  verifyResetToken: async (token: string): Promise<{ valid: boolean; reason?: string; message?: string; expiresAt?: string }> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/auth/verify-reset-token?token=${encodeURIComponent(token)}`);
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.valid) {
        return { valid: true, expiresAt: data.expiresAt };
      }
      return {
        valid: false,
        message: data.detail || 'This password reset link is invalid or has expired.'
      };
    } catch (err) {
      return {
        valid: false,
        message: err instanceof Error ? err.message : 'Unable to verify password reset link.'
      };
    }
  },

  // POST /api/auth/reset-password
  confirmPublicPasswordReset: async (payload: {
    token: string;
    newPassword: string;
    confirmPassword: string;
  }): Promise<{ success: boolean; message: string }> => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/auth/reset-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(payload)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        return { success: false, message: data.detail || 'Failed to reset password.' };
      }
      return { success: true, message: data.message || 'Your password has been updated. Please login with your new password.' };
    } catch (err) {
      return {
        success: false,
        message: err instanceof Error ? err.message : 'Network error resetting password.'
      };
    }
  }
};

export interface DeliveryStatus {
  emailAlerts: 'ENABLED' | 'DISABLED' | 'NOT CONFIGURED' | 'DELIVERY ERROR' | 'IDLE' | 'SENT' | 'RETRY SCHEDULED';
  criticalAlerts: 'ENABLED' | 'DISABLED' | 'NOT CONFIGURED' | 'DELIVERY ERROR' | 'IDLE' | 'SENT' | 'RETRY SCHEDULED';
  digestLastError?: string | null;
  criticalLastError?: string | null;
  lastTestStatus?: string;
  lastTestError?: string | null;
}

export interface UserSettings {
  userId: string;
  fullName: string;
  email: string;
  role: string;
  emailAlerts: boolean;
  criticalAlerts: boolean;
  theme: 'light' | 'dark';
  autoArchiveEvidence: boolean;
  updatedAt?: string;
}

export interface SettingsProviders {
  emailAlerts: 'CONFIGURED' | 'NOT_CONFIGURED';
  criticalAlerts: 'CONFIGURED' | 'NOT_CONFIGURED';
  passwordReset: 'CONFIGURED' | 'NOT_CONFIGURED';
  missingEnvVars?: string[];
  smtpHost?: string | null;
  smtpPort?: number;
  useTls?: boolean;
}

export interface UserSettingsResponse {
  settings: UserSettings;
  notificationPreferences?: InAppNotificationPreferences;
  providers: SettingsProviders;
  deliveryStatus?: DeliveryStatus;
  success?: boolean;
  message?: string;
}

export interface UpdateSettingsPayload {
  fullName?: string;
  emailAlerts?: boolean;
  criticalAlerts?: boolean;
  notificationPreferences?: Partial<InAppNotificationPreferences>;
  theme?: 'light' | 'dark';
  autoArchiveEvidence?: boolean;
}

export interface PasswordResetResponse {
  status: 'NOT_CONFIGURED' | 'SUCCESS';
  message: string;
  email: string;
}

export interface AuthUserPayload {
  id: string;
  email: string;
  fullName: string;
  role: string;
}

export interface AuthSessionResponse {
  success: boolean;
  accessToken?: string;
  tokenType?: string;
  expiresIn?: number;
  user?: AuthUserPayload;
  message?: string;
}

export interface ForgotPasswordResponse {
  status: 'SUCCESS' | 'NOT_CONFIGURED' | 'DELIVERY_ERROR' | 'RATE_LIMITED' | 'ERROR';
  message: string;
  missingEnvVars?: string[];
}

export interface ChatActionItem {
  label: string;
  action: string;
}

export interface AiStatusInfo {
  status: 'connected' | 'unavailable' | 'unconfigured' | 'offline';
  provider?: string;
  model?: string;
  error?: string;
}

export interface ChatMessageResponse {
  answer: string;
  response: string;
  conversation_id: string;
  intent: string;
  topic: string;
  confidence: number;
  mode: 'ai_llm' | 'rule_based_expert' | 'fallback_error';
  provider: string;
  suggested_questions: string[];
  actions: ChatActionItem[];
  sources?: string[];
  case_id?: string;
  disclaimer?: string;
  error?: string;
}

