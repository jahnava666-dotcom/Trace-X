import React, { useState, useEffect, useCallback, useRef } from 'react';
import { NavigationTab, Sidebar } from './components/common/Sidebar';
import { Navbar } from './components/common/Navbar';
import { LandingPage } from './components/landing/LandingPage';
import { DashboardView } from './components/dashboard/DashboardView';
import { DropZone } from './components/analyze/DropZone';
import { AnalysisProgress } from './components/analyze/AnalysisProgress';
import { InvestigationResultsView } from './components/investigation/InvestigationResultsView';
import { InvestigationsView } from './components/pages/InvestigationsView';
import { EvidenceVaultView } from './components/pages/EvidenceVaultView';
import { ThreatIntelView } from './components/pages/ThreatIntelView';
import { ReportsView } from './components/pages/ReportsView';
import { SettingsView } from './components/pages/SettingsView';
import { GmailInboxView } from './components/mailbox/GmailInboxView';
import { ResetPasswordView } from './components/auth/ResetPasswordView';
import { EmailInvestigationCase } from './types/forensics';
import { apiClient, AppNotification, triggerNotificationRefresh } from './api/client';
import { useAuth } from './context/AuthContext';
import { fetchDashboardStats, DashboardStats } from './services/statsService';
import { updateInvestigationStatusInDb, deleteInvestigationFromDb } from './services/investigationService';
import { useSupabaseRealtime } from './hooks/useSupabaseRealtime';
import { TraceXAssistant } from './components/chat/TraceXAssistant';

export const App: React.FC = () => {
  const { user } = useAuth();

  // App views: 'landing' or in-app tabs
  const [currentView, setCurrentView] = useState<
    | 'landing'
    | 'dashboard'
    | 'mailbox'
    | 'analyze'
    | 'analyzing'
    | 'results'
    | 'investigations'
    | 'evidence'
    | 'threat-intel'
    | 'reports'
    | 'settings'
    | 'reset-password'
  >(() => {
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      const tabParam = params.get('tab');
      if (window.location.pathname === '/reset-password' || tabParam === 'reset-password') {
        return 'reset-password';
      }
      if (tabParam && ['dashboard', 'mailbox', 'analyze', 'investigations', 'evidence', 'threat-intel', 'reports', 'settings'].includes(tabParam)) {
        return tabParam as any;
      }
    }
    return 'landing';
  });

  const [resetPageToken, setResetPageToken] = useState<string>(() => {
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      return params.get('token') || params.get('resetToken') || '';
    }
    return '';
  });

  const [externalAuthRequest, setExternalAuthRequest] = useState<{
    mode: 'login' | 'register' | 'forgot';
    message?: string | null;
    nonce: number;
  } | null>(null);

  const [activeCase, setActiveCase] = useState<EmailInvestigationCase | null>(null);
  const [casesList, setCasesList] = useState<EmailInvestigationCase[]>([]);
  const [isDemoFallback, setIsDemoFallback] = useState(false);
  const [dashboardStats, setDashboardStats] = useState<DashboardStats | undefined>(undefined);
  const [reportsList, setReportsList] = useState<any[]>([]);
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);
  const [investigationsFilter, setInvestigationsFilter] = useState<string>('All');
  const [analysisError, setAnalysisError] = useState<string | null>(null);

  // Stored analysis result while animation runs
  const pendingAnalysisRef = useRef<EmailInvestigationCase | null>(null);

  // Load investigations & dashboard stats from backend
  const loadData = useCallback(async () => {
    try {
      const { cases } = await apiClient.getInvestigations();
      setCasesList(cases);
      setIsDemoFallback(false);

      if (cases && cases.length > 0) {
        setActiveCase((prev) => {
          if (prev && cases.some((c) => c.caseId === prev.caseId)) return prev;
          return cases[0];
        });
      }

      const stats = await fetchDashboardStats();
      setDashboardStats(stats);

      const reports = await apiClient.getReports();
      setReportsList(reports || []);
    } catch (err) {
      console.warn('[TRACE-X] Error loading initial data:', err);
      setCasesList([]);
      setReportsList([]);
      setIsDemoFallback(false);
    }
  }, []);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const tabParam = params.get('tab');
    if (window.location.pathname === '/reset-password' || tabParam === 'reset-password') {
      setResetPageToken(params.get('token') || params.get('resetToken') || '');
      setCurrentView('reset-password');
    } else if (tabParam && ['dashboard', 'mailbox', 'analyze', 'investigations', 'evidence', 'threat-intel', 'reports', 'settings'].includes(tabParam)) {
      setCurrentView(tabParam as any);
    }
    const authParam = params.get('auth');
    if (authParam && ['login', 'register', 'forgot'].includes(authParam)) {
      setExternalAuthRequest({
        mode: authParam as 'login' | 'register' | 'forgot',
        nonce: Date.now()
      });
    }
    const caseIdParam = params.get('caseId');
    if (caseIdParam) {
      handleSelectCaseById(caseIdParam);
    }

    // Secure Single-Use OAuth Code Exchange
    const codeParam = params.get('code');
    if (codeParam) {
      // Exchange short-lived single-use code immediately for session token
      apiClient.exchangeAuthCode(codeParam).then((res) => {
        if (res.success && res.accessToken) {
          // Token is securely stored in HttpOnly cookie and memory/sessionStorage
          sessionStorage.setItem('tracex_auth_token', res.accessToken);
        }
      }).catch((err) => {
        console.warn('[TRACE-X Auth] Auth code exchange error:', err);
      }).finally(() => {
        // Strip sensitive OAuth code and params from URL to prevent exposure in browser history & referrers
        params.delete('code');
        params.delete('connected');
        const cleanUrl = window.location.pathname + (params.toString() ? `?${params.toString()}` : '');
        window.history.replaceState({}, document.title, cleanUrl);
      });
    } else if (params.get('connected')) {
      params.delete('connected');
      const cleanUrl = window.location.pathname + (params.toString() ? `?${params.toString()}` : '');
      window.history.replaceState({}, document.title, cleanUrl);
    }
  }, []);

  useEffect(() => {
    loadData();
    // Real-time operational polling interval (15s) for live telemetry synchronization
    const pollTimer = setInterval(() => {
      loadData();
    }, 15000);
    return () => clearInterval(pollTimer);
  }, [user, loadData]);

  // Real-time Supabase listeners
  useSupabaseRealtime({
    table: 'investigations',
    onInsert: () => {
      loadData();
    },
    onUpdate: () => {
      loadData();
    },
    onDelete: () => {
      loadData();
    },
    enabled: Boolean(user)
  });

  useSupabaseRealtime({
    table: 'email_analyses',
    onInsert: () => {
      loadData();
    },
    enabled: Boolean(user)
  });

  // Active sidebar navigation mapping
  const getSidebarTab = (): NavigationTab => {
    if (currentView === 'dashboard') return 'dashboard';
    if (currentView === 'mailbox') return 'mailbox';
    if (currentView === 'analyze' || currentView === 'analyzing') return 'analyze';
    if (currentView === 'investigations' || currentView === 'results') return 'investigations';
    if (currentView === 'evidence') return 'evidence';
    if (currentView === 'threat-intel') return 'threat-intel';
    if (currentView === 'reports') return 'reports';
    if (currentView === 'settings') return 'settings';
    return 'dashboard';
  };

  // 1. Landing Page Navigation
  const handleGetStarted = () => {
    setCurrentView('dashboard');
  };

  const handleViewDemo = () => {
    setCurrentView('dashboard');
  };

  // 2. Analyze Email Flow
  const handleStartAnalysis = async (file?: File, rawText?: string) => {
    setAnalysisError(null);
    setCurrentView('analyzing');
    try {
      const result = await apiClient.analyzeEmail({ file, rawText, isDemo: false });
      pendingAnalysisRef.current = result;
    } catch (err: any) {
      console.error('[TRACE-X] Analysis error:', err);
      setAnalysisError(err?.message || 'Failed to analyze email artifact.');
      setCurrentView('analyze');
    }
  };

  const handleUseDemoEmail = () => {
    setAnalysisError('Synthetic demo cases are disabled. Please upload a real .eml / .msg file or connect your Gmail account.');
    setCurrentView('analyze');
  };

  const handleAnalysisAnimationComplete = () => {
    if (pendingAnalysisRef.current) {
      const newlyAnalyzed = pendingAnalysisRef.current;
      setActiveCase(newlyAnalyzed);
      setCasesList((prev) => {
        const filtered = prev.filter((c) => c.caseId !== newlyAnalyzed.caseId);
        return [newlyAnalyzed, ...filtered];
      });
      pendingAnalysisRef.current = null;
      loadData();
      triggerNotificationRefresh();
    }
    setCurrentView('results');
  };

  // 3. View Case Detail
  const handleViewCase = (caseItem: EmailInvestigationCase) => {
    setActiveCase(caseItem);
    setCurrentView('results');
  };

  const handleSelectCaseById = async (caseId: string) => {
    const existing = casesList.find((c) => c.caseId.toLowerCase() === caseId.toLowerCase());
    if (existing) {
      setActiveCase(existing);
      setCurrentView('results');
      return;
    }
    const fetched = await apiClient.getInvestigationById(caseId);
    if (fetched) {
      setActiveCase(fetched);
      setCurrentView('results');
    }
  };

  const handleFilterFromStatCard = (filter: 'All' | 'Threats' | 'High Risk' | 'Critical') => {
    setInvestigationsFilter(filter);
    setCurrentView('investigations');
  };

  // 4. Case Management CRUD
  const handleDeleteCase = async (caseId: string) => {
    await deleteInvestigationFromDb(caseId);
    setCasesList((prev) => prev.filter((c) => c.caseId !== caseId));
    loadData();
  };

  const handleUpdateStatus = async (
    caseId: string,
    newStatus: 'Open' | 'Under Review' | 'Mitigated' | 'Closed'
  ) => {
    await updateInvestigationStatusInDb(caseId, newStatus);
    setCasesList((prev) =>
      prev.map((c) => (c.caseId === caseId ? { ...c, status: newStatus } : c))
    );
    triggerNotificationRefresh();
  };

  const handleNavigateNotification = async (notification: AppNotification) => {
    if (notification.resourceType === 'evidence') {
      if (notification.caseId) {
        const fetched = await apiClient.getInvestigationById(notification.caseId);
        if (fetched) setActiveCase(fetched);
      }
      setCurrentView('evidence');
      return;
    }

    if (notification.resourceType === 'mailbox') {
      setCurrentView('mailbox');
      return;
    }

    if (notification.resourceType === 'security') {
      setCurrentView('settings');
      return;
    }

    if (notification.caseId) {
      await handleSelectCaseById(notification.caseId);
      return;
    }

    if (notification.resourceType === 'email') {
      setCurrentView('mailbox');
    }
  };

  // 5. Sidebar Nav Selection
  const handleSelectSidebarTab = (tab: NavigationTab) => {
    if (tab === 'mailbox') {
      setCurrentView('mailbox');
    } else if (tab === 'analyze') {
      setCurrentView('analyze');
    } else if (tab === 'investigations') {
      setCurrentView('investigations');
    } else if (tab === 'evidence') {
      setCurrentView('evidence');
    } else if (tab === 'threat-intel') {
      setCurrentView('threat-intel');
    } else if (tab === 'reports') {
      setCurrentView('reports');
    } else if (tab === 'settings') {
      setCurrentView('settings');
    } else {
      setCurrentView('dashboard');
    }
  };

  const handleNavigateFromChat = (tab: NavigationTab | 'results') => {
    if (tab === 'results') {
      setCurrentView('results');
    } else {
      handleSelectSidebarTab(tab);
    }
  };

  // Render Dedicated Reset Password Page
  if (currentView === 'reset-password') {
    return (
      <ResetPasswordView
        token={resetPageToken}
        onNavigateToLogin={(bannerMessage) => {
          window.history.replaceState({}, document.title, '/?tab=dashboard');
          setCurrentView('dashboard');
          setExternalAuthRequest({
            mode: 'login',
            message: bannerMessage || null,
            nonce: Date.now()
          });
        }}
        onRequestNewLink={() => {
          window.history.replaceState({}, document.title, '/?tab=dashboard');
          setCurrentView('dashboard');
          setExternalAuthRequest({
            mode: 'forgot',
            message: null,
            nonce: Date.now()
          });
        }}
      />
    );
  }

  // Render Landing Page
  if (currentView === 'landing') {
    return (
      <>
        <LandingPage
          onGetStarted={handleGetStarted}
          onViewDemo={handleViewDemo}
        />
        <TraceXAssistant
          currentView="landing"
          activeCase={activeCase}
          onNavigateTab={handleNavigateFromChat}
        />
      </>
    );
  }

  // Render Main Application Shell
  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col selection:bg-blue-600 selection:text-white">
      {/* Top Bar */}
      <Navbar
        onNavigateHome={() => setCurrentView('landing')}
        onOpenMobileMenu={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
        isMobileMenuOpen={isMobileMenuOpen}
        onSelectCase={handleSelectCaseById}
        onNavigateNotification={handleNavigateNotification}
        externalAuthRequest={externalAuthRequest}
      />

      <div className="flex-1 flex overflow-hidden">
        {/* Sidebar */}
        <Sidebar
          activeTab={getSidebarTab()}
          onSelectTab={handleSelectSidebarTab}
          isMobileOpen={isMobileMenuOpen}
          onCloseMobile={() => setIsMobileMenuOpen(false)}
        />

        {/* Main Content Workspace Area */}
        <main className="flex-1 overflow-y-auto p-4 sm:p-6 lg:p-8">
          <div className="max-w-7xl mx-auto">
            {currentView === 'dashboard' && (
              <DashboardView
                cases={casesList}
                onViewCase={handleViewCase}
                onNavigateToAnalyze={() => setCurrentView('analyze')}
                onNavigateToMailbox={() => setCurrentView('mailbox')}
                onFilterStatCard={handleFilterFromStatCard}
                stats={dashboardStats}
                isDemoFallback={isDemoFallback}
              />
            )}

            {currentView === 'mailbox' && (
              <GmailInboxView
                onOpenInvestigationCase={(caseData) => {
                  setActiveCase(caseData);
                  setCurrentView('results');
                }}
              />
            )}

            {currentView === 'analyze' && (
              <DropZone
                onStartAnalysis={handleStartAnalysis}
                onUseDemo={handleUseDemoEmail}
                errorMessage={analysisError}
                onClearError={() => setAnalysisError(null)}
              />
            )}

            {currentView === 'analyzing' && (
              <AnalysisProgress
                onComplete={handleAnalysisAnimationComplete}
              />
            )}

            {currentView === 'results' && (
              <InvestigationResultsView
                caseData={activeCase}
                onBackToDashboard={() => setCurrentView('dashboard')}
              />
            )}

            {currentView === 'investigations' && (
              <InvestigationsView
                cases={casesList}
                onViewCase={handleViewCase}
                onDeleteCase={handleDeleteCase}
                onUpdateStatus={handleUpdateStatus}
                initialVerdictFilter={investigationsFilter}
              />
            )}

            {currentView === 'evidence' && (
              <EvidenceVaultView
                caseIdFilter={activeCase?.caseId}
              />
            )}

            {currentView === 'threat-intel' && (
              <ThreatIntelView
                indicators={activeCase?.threatIntel}
                onRefresh={loadData}
                onSelectCase={handleSelectCaseById}
              />
            )}

            {currentView === 'reports' && (
              <ReportsView
                reports={reportsList}
                cases={casesList}
                onSelectCase={handleSelectCaseById}
              />
            )}

            {currentView === 'settings' && (
              <SettingsView />
            )}
          </div>
        </main>
      </div>

      {/* Floating TRACE-X Assistant AI Chatbot */}
      <TraceXAssistant
        currentView={currentView}
        activeCase={activeCase}
        onNavigateTab={handleNavigateFromChat}
      />
    </div>
  );
};

export default App;
