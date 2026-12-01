import React, { useState, useEffect, useRef } from 'react';
import {
  Search,
  Bell,
  Shield,
  User,
  Menu,
  X,
  CheckCheck,
  ExternalLink,
  LogIn,
  LogOut,
  Check,
  CheckCircle2,
  ChevronDown,
  Loader2,
  FileText,
  ShieldAlert,
  ArrowRight,
  Database,
  Sun,
  Moon,
  Trash2,
  Mail,
  AlertTriangle,
  Archive,
  RefreshCw,
  ShieldCheck
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useTheme } from '../../context/ThemeContext';
import { AuthModal } from '../auth/AuthModal';
import {
  apiClient,
  AppNotification,
  GlobalSearchResult,
  NotificationCounts
} from '../../api/client';
import { EmailInvestigationCase } from '../../types/forensics';
import { RiskBadge } from '../common/RiskBadge';

interface NavbarProps {
  onNavigateHome?: () => void;
  onOpenMobileMenu?: () => void;
  isMobileMenuOpen?: boolean;
  onSelectCase?: (caseId: string) => void;
  onNavigateNotification?: (notification: AppNotification) => void;
  externalAuthRequest?: {
    mode: 'login' | 'register' | 'forgot';
    message?: string | null;
    nonce: number;
  } | null;
}

export const Navbar: React.FC<NavbarProps> = ({
  onNavigateHome,
  onOpenMobileMenu,
  isMobileMenuOpen,
  onSelectCase,
  onNavigateNotification,
  externalAuthRequest
}) => {
  const { user, profile, signOut } = useAuth();
  const { isDark, toggleTheme } = useTheme();
  const [showNotifications, setShowNotifications] = useState(false);
  const [showUserMenu, setShowUserMenu] = useState(false);
  const [isAuthModalOpen, setIsAuthModalOpen] = useState(false);
  const [authInitialMode, setAuthInitialMode] = useState<'login' | 'register' | 'forgot'>('login');
  const [authBannerMsg, setAuthBannerMsg] = useState<string | null>(null);

  useEffect(() => {
    if (externalAuthRequest) {
      setAuthInitialMode(externalAuthRequest.mode);
      setAuthBannerMsg(externalAuthRequest.message || null);
      setIsAuthModalOpen(true);
    }
  }, [externalAuthRequest]);

  // Backend Core Engine live verification state
  const [coreEngineState, setCoreEngineState] = useState<{
    verified: boolean;
    label: string;
    details: string;
    isOnline: boolean;
  }>({
    verified: false,
    label: 'Checking Engine...',
    details: 'Verifying core forensic engine and SQLite database',
    isOnline: false
  });

  // Global Search state
  const [searchQuery, setSearchQuery] = useState('');
  const [isSearching, setIsSearching] = useState(false);
  const [searchResults, setSearchResults] = useState<GlobalSearchResult | null>(null);
  const [isSearchOpen, setIsSearchOpen] = useState(false);
  const searchContainerRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);

  // Notifications state
  const [notifications, setNotifications] = useState<AppNotification[]>([]);
  const [notifCounts, setNotifCounts] = useState<NotificationCounts>({
    total: 0,
    unread: 0,
    read: 0,
    critical: 0
  });
  const [notifFilter, setNotifFilter] = useState<'all' | 'unread' | 'read' | 'critical'>('all');
  const notificationsContainerRef = useRef<HTMLDivElement>(null);
  const unreadCount = notifCounts.unread;

  // 1. Verify Core Engine & Database genuinely on mount
  useEffect(() => {
    let active = true;
    apiClient.checkHealth().then((res) => {
      if (!active) return;
      if (res.status === 'ok' || res.status === 'operational') {
        const dbName = res.database === 'sqlite' || res.database === 'connected' ? 'Local SQLite Engine' : res.database || 'SQLite';
        setCoreEngineState({
          verified: true,
          label: 'TRACE-X Core Operational',
          details: `${dbName} | v${res.version || '1.0.0'}`,
          isOnline: true
        });
      } else {
        setCoreEngineState({
          verified: true,
          label: 'Core Engine Offline',
          details: 'Unable to communicate with local forensic backend',
          isOnline: false
        });
      }
    }).catch(() => {
      if (!active) return;
      setCoreEngineState({
        verified: true,
        label: 'Core Engine Offline',
        details: 'Unable to communicate with local forensic backend',
        isOnline: false
      });
    });

    return () => {
      active = false;
    };
  }, []);

  // 2. Load genuine persistent in-app notifications + real-time polling
  useEffect(() => {
    let active = true;

    const loadNotifications = async () => {
      const res = await apiClient.getNotifications(notifFilter);
      if (!active) return;
      setNotifications(res.notifications);
      setNotifCounts(res.counts);
    };

    loadNotifications();
    const timer = setInterval(loadNotifications, 8000);
    const onRefreshEvent = () => {
      loadNotifications();
    };
    window.addEventListener('tracex:notifications-refresh', onRefreshEvent);

    return () => {
      active = false;
      clearInterval(timer);
      window.removeEventListener('tracex:notifications-refresh', onRefreshEvent);
    };
  }, [notifFilter, user?.id]);

  // 3. Debounced Global Search
  useEffect(() => {
    if (!searchQuery.trim()) {
      setSearchResults(null);
      setIsSearchOpen(false);
      setIsSearching(false);
      return;
    }

    setIsSearching(true);
    setIsSearchOpen(true);
    const timer = setTimeout(async () => {
      try {
        const results = await apiClient.globalSearch(searchQuery);
        setSearchResults(results);
      } finally {
        setIsSearching(false);
      }
    }, 220);

    return () => clearTimeout(timer);
  }, [searchQuery]);

  // 4. Click outside to dismiss search & notifications
  useEffect(() => {
    const handleOutsideClick = (e: MouseEvent) => {
      if (searchContainerRef.current && !searchContainerRef.current.contains(e.target as Node)) {
        setIsSearchOpen(false);
      }
      if (
        notificationsContainerRef.current &&
        !notificationsContainerRef.current.contains(e.target as Node)
      ) {
        setShowNotifications(false);
      }
    };
    document.addEventListener('mousedown', handleOutsideClick);
    return () => document.removeEventListener('mousedown', handleOutsideClick);
  }, []);

  // 5. Global Keyboard shortcut: Command/Ctrl + K to focus search
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
      if (e.key === 'Escape') {
        setIsSearchOpen(false);
        setShowNotifications(false);
        setShowUserMenu(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handleSelectSearchResult = (caseId: string) => {
    setIsSearchOpen(false);
    setSearchQuery('');
    if (onSelectCase) {
      onSelectCase(caseId);
    }
  };

  const handleMarkSingleRead = async (e: React.MouseEvent, id: string) => {
    e.stopPropagation();
    const res = await apiClient.markNotificationRead(id);
    if (res.success) {
      setNotifications((prev) =>
        notifFilter === 'unread'
          ? prev.filter((item) => item.id !== id)
          : prev.map((item) => (item.id === id ? { ...item, unread: false, isRead: true } : item))
      );
      if (res.counts) {
        setNotifCounts(res.counts);
      }
    }
  };

  const handleDeleteSingleNotification = async (e: React.MouseEvent, id: string) => {
    e.stopPropagation();
    const res = await apiClient.deleteNotification(id);
    if (res.success) {
      setNotifications((prev) => prev.filter((item) => item.id !== id));
      if (res.counts) {
        setNotifCounts(res.counts);
      }
    }
  };

  const handleNotificationClick = async (n: AppNotification) => {
    if (n.unread) {
      const res = await apiClient.markNotificationRead(n.id);
      if (res.success && res.counts) {
        setNotifCounts(res.counts);
      }
      setNotifications((prev) =>
        notifFilter === 'unread'
          ? prev.filter((item) => item.id !== n.id)
          : prev.map((item) => (item.id === n.id ? { ...item, unread: false, isRead: true } : item))
      );
    }
    setShowNotifications(false);

    if (onNavigateNotification) {
      onNavigateNotification(n);
    } else if (n.caseId && onSelectCase) {
      onSelectCase(n.caseId);
    }
  };

  const handleMarkAllRead = async () => {
    const res = await apiClient.markAllNotificationsRead();
    if (res.success) {
      setNotifications((prev) =>
        notifFilter === 'unread'
          ? []
          : prev.map((item) => ({ ...item, unread: false, isRead: true }))
      );
      if (res.counts) {
        setNotifCounts(res.counts);
      }
    }
  };

  const handleClearReadNotifications = async () => {
    const res = await apiClient.clearReadNotifications();
    if (res.success) {
      setNotifications((prev) => prev.filter((item) => item.unread));
      if (res.counts) {
        setNotifCounts(res.counts);
      }
    }
  };

  const getCategoryMeta = (category?: string) => {
    switch (category) {
      case 'critical_threat':
        return {
          label: 'Critical Threat',
          pillClass: 'bg-red-100 text-red-700 border-red-200 dark:bg-red-950/50 dark:text-red-300 dark:border-red-800',
          icon: <ShieldAlert className="w-3.5 h-3.5 text-red-600 dark:text-red-400 shrink-0" />
        };
      case 'high_risk':
        return {
          label: 'High Risk',
          pillClass: 'bg-amber-100 text-amber-800 border-amber-200 dark:bg-amber-950/50 dark:text-amber-300 dark:border-amber-800',
          icon: <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
        };
      case 'new_email':
        return {
          label: 'New Email',
          pillClass: 'bg-blue-100 text-blue-700 border-blue-200 dark:bg-blue-950/50 dark:text-blue-300 dark:border-blue-800',
          icon: <Mail className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400 shrink-0" />
        };
      case 'evidence':
        return {
          label: 'Evidence Vault',
          pillClass: 'bg-purple-100 text-purple-700 border-purple-200 dark:bg-purple-950/50 dark:text-purple-300 dark:border-purple-800',
          icon: <Archive className="w-3.5 h-3.5 text-purple-600 dark:text-purple-400 shrink-0" />
        };
      case 'investigation':
        return {
          label: 'Investigation',
          pillClass: 'bg-indigo-100 text-indigo-700 border-indigo-200 dark:bg-indigo-950/50 dark:text-indigo-300 dark:border-indigo-800',
          icon: <FileText className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400 shrink-0" />
        };
      case 'system_sync':
        return {
          label: 'System & Sync',
          pillClass: 'bg-emerald-100 text-emerald-700 border-emerald-200 dark:bg-emerald-950/50 dark:text-emerald-300 dark:border-emerald-800',
          icon: <RefreshCw className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
        };
      case 'security':
        return {
          label: 'Security',
          pillClass: 'bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700',
          icon: <ShieldCheck className="w-3.5 h-3.5 text-slate-600 dark:text-slate-300 shrink-0" />
        };
      default:
        return {
          label: 'Alert',
          pillClass: 'bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700',
          icon: <Bell className="w-3.5 h-3.5 text-slate-500 shrink-0" />
        };
    }
  };

  const getInitials = () => {
    const rawName = profile?.full_name || (typeof window !== 'undefined' ? localStorage.getItem('tracex_analyst_name') : null) || user?.email || 'SOC';
    return rawName
      .split(' ')
      .map((n) => n[0])
      .filter(Boolean)
      .join('')
      .toUpperCase()
      .substring(0, 2) || 'SA';
  };

  const displayName = profile?.full_name || (typeof window !== 'undefined' ? localStorage.getItem('tracex_analyst_name') : null) || user?.email?.split('@')[0] || 'SOC Lead Analyst';
  const displayRole = profile?.role ? `${profile.role.replace('_', ' ').toUpperCase()}` : 'SOC Analyst Tier 2';

  return (
    <>
      <header className="sticky top-0 z-30 flex h-16 w-full items-center justify-between border-b border-slate-200 bg-white/95 px-4 sm:px-6 backdrop-blur-md">
        <div className="flex items-center gap-3">
          {/* Mobile hamburger */}
          <button
            onClick={onOpenMobileMenu}
            className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-800 lg:hidden focus:outline-none"
            aria-label="Toggle navigation menu"
          >
            {isMobileMenuOpen ? <X className="h-6 w-6" /> : <Menu className="h-6 w-6" />}
          </button>

          {/* Logo */}
          <div
            onClick={onNavigateHome}
            className="flex cursor-pointer items-center gap-2.5 transition-opacity hover:opacity-90"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-blue-600 shadow-sm shadow-blue-500/20 text-white">
              <Shield className="h-5 w-5" />
            </div>
            <div className="flex flex-col">
              <div className="flex items-center gap-1.5">
                <span className="text-base sm:text-lg font-bold tracking-tight text-slate-900 dark:text-white whitespace-nowrap">TRACE-X</span>
              </div>
              <span className="hidden text-[10px] font-medium text-slate-500 sm:inline-block dark:text-slate-400">
                AI Email Threat & Forensic Intelligence
              </span>
            </div>
          </div>
        </div>

        {/* Center Global Search */}
        <div ref={searchContainerRef} className="hidden md:flex flex-1 max-w-lg mx-6 relative">
          <div className="relative w-full">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
            <input
              ref={searchInputRef}
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              onFocus={() => {
                if (searchQuery.trim()) setIsSearchOpen(true);
              }}
              placeholder="Search Case ID, IP, Domain, Hash, or Evidence..."
              className="w-full rounded-lg border border-slate-200 bg-slate-50 py-1.5 pl-9 pr-14 text-sm text-slate-800 placeholder-slate-400 focus:border-blue-500 focus:bg-white focus:outline-none focus:ring-2 focus:ring-blue-100 transition-all"
            />
            <div className="absolute right-2.5 top-1/2 -translate-y-1/2 flex items-center gap-1">
              {isSearching ? (
                <Loader2 className="w-3.5 h-3.5 text-blue-600 animate-spin" />
              ) : (
                <span className="text-[10px] bg-slate-200 text-slate-600 rounded px-1.5 py-0.5 font-mono">
                  ⌘K
                </span>
              )}
            </div>
          </div>

          {/* Search Dropdown Results */}
          {isSearchOpen && (
            <div className="absolute top-full left-0 right-0 mt-2 rounded-xl border border-slate-200 bg-white shadow-2xl shadow-slate-300/60 z-50 overflow-hidden animate-in fade-in duration-150 max-h-96 overflow-y-auto">
              {isSearching && !searchResults && (
                <div className="p-4 text-center text-xs text-slate-500 flex items-center justify-center gap-2">
                  <Loader2 className="w-4 h-4 animate-spin text-blue-600" />
                  <span>Searching forensic telemetry records...</span>
                </div>
              )}

              {searchResults && searchResults.totalMatches === 0 && !isSearching && (
                <div className="p-6 text-center text-xs text-slate-500">
                  <ShieldAlert className="w-6 h-6 text-slate-400 mx-auto mb-1.5" />
                  <p className="font-semibold text-slate-700">No forensic records found</p>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    No cases, IOCs, or SHA-256 hashes matched "{searchQuery}".
                  </p>
                </div>
              )}

              {searchResults && searchResults.totalMatches > 0 && (
                <div className="divide-y divide-slate-100">
                  {/* Matching Cases */}
                  {searchResults.cases.length > 0 && (
                    <div className="p-2">
                      <div className="px-2 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-400 flex items-center justify-between">
                        <span>Investigation Cases ({searchResults.cases.length})</span>
                      </div>
                      <div className="space-y-1 mt-1">
                        {searchResults.cases.map((c) => (
                          <div
                            key={c.caseId}
                            onClick={() => handleSelectSearchResult(c.caseId)}
                            className="p-2.5 rounded-lg hover:bg-slate-50 cursor-pointer transition-colors flex items-center justify-between gap-3 group"
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-2">
                                <span className="font-mono text-xs font-bold text-slate-900 group-hover:text-blue-600 transition-colors">
                                  {c.caseId}
                                </span>
                                <RiskBadge verdict={c.verdict} size="sm" />
                              </div>
                              <div className="text-xs font-medium text-slate-700 truncate mt-0.5">
                                {c.subject}
                              </div>
                              <div className="text-[11px] text-slate-400 truncate">
                                From: {c.email || c.from}
                              </div>
                            </div>
                            <ArrowRight className="w-4 h-4 text-slate-300 group-hover:text-blue-600 transition-colors shrink-0" />
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Matching Evidence Vault Items */}
                  {searchResults.evidence.length > 0 && (
                    <div className="p-2 bg-slate-50/50">
                      <div className="px-2 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                        <span>Evidence Vault Items ({searchResults.evidence.length})</span>
                      </div>
                      <div className="space-y-1 mt-1">
                        {searchResults.evidence.map((ev) => (
                          <div
                            key={ev.id}
                            onClick={() => ev.investigation_id && handleSelectSearchResult(ev.investigation_id)}
                            className="p-2 rounded-lg hover:bg-white cursor-pointer transition-colors flex items-center justify-between gap-2 group"
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-2">
                                <FileText className="w-3.5 h-3.5 text-blue-600" />
                                <span className="font-semibold text-xs text-slate-800 truncate">
                                  {ev.description || ev.evidence_type}
                                </span>
                              </div>
                              <div className="font-mono text-[10px] text-slate-400 truncate mt-0.5">
                                SHA-256: {ev.sha256_hash}
                              </div>
                            </div>
                            {ev.investigation_id && (
                              <span className="font-mono text-[10px] font-bold bg-slate-100 text-slate-700 px-1.5 py-0.5 rounded">
                                {ev.investigation_id}
                              </span>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Right User & Notification Controls */}
        <div className="flex items-center gap-3">
          {/* Verified Status Indicator */}
          <div
            className={`hidden xl:flex items-center gap-2 px-2.5 py-1 rounded-full text-xs font-medium border transition-colors ${
              coreEngineState.isOnline
                ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
                : 'bg-rose-50 border-rose-200 text-rose-700'
            }`}
            title={coreEngineState.verified ? `${coreEngineState.label} (${coreEngineState.details})` : 'Verifying core engine...'}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                coreEngineState.isOnline ? 'bg-emerald-500 animate-pulse' : 'bg-rose-500'
              }`}
            ></span>
            <span className="font-semibold">{coreEngineState.label}</span>
          </div>

          {/* Theme Toggle Button */}
          <button
            type="button"
            onClick={toggleTheme}
            className="rounded-lg p-2 text-slate-500 hover:bg-slate-100 hover:text-slate-800 transition-colors cursor-pointer dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            title={isDark ? 'Switch to High-Contrast Light Theme' : 'Switch to High-Contrast SOC Dark Theme'}
            aria-label="Toggle theme"
          >
            {isDark ? (
              <Sun className="h-5 w-5 text-amber-400 transition-transform hover:rotate-45" />
            ) : (
              <Moon className="h-5 w-5 text-indigo-500 transition-transform hover:-rotate-12" />
            )}
          </button>

          {/* Notification Bell & Notification Center */}
          <div ref={notificationsContainerRef} className="relative">
            <button
              type="button"
              onClick={() => setShowNotifications(!showNotifications)}
              className="relative rounded-lg p-2 text-slate-500 hover:bg-slate-100 hover:text-slate-800 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-200 transition-colors cursor-pointer"
              aria-label="View security notifications"
            >
              <Bell className="h-5 w-5" />
              {unreadCount > 0 && (
                <span
                  data-testid="notification-unread-badge"
                  className="absolute right-0.5 top-0.5 flex h-4 min-w-4 px-1 items-center justify-center rounded-full bg-red-600 text-[9px] font-bold text-white shadow-xs"
                >
                  {unreadCount > 99 ? '99+' : unreadCount}
                </span>
              )}
            </button>

            {/* Notifications Dropdown / Notification Center */}
            {showNotifications && (
              <div
                data-testid="notification-center-dropdown"
                className="fixed inset-x-3 top-16 sm:inset-x-auto sm:top-auto sm:absolute sm:right-0 sm:mt-2 sm:w-[420px] rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl shadow-slate-300/60 dark:shadow-slate-950/80 z-50 animate-in fade-in slide-in-from-top-2 duration-150 overflow-hidden"
              >
                {/* Header */}
                <div className="flex items-center justify-between px-3.5 py-2.5 border-b border-slate-100 dark:border-slate-800">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-bold text-slate-900 dark:text-white">Notification Center</span>
                    {unreadCount > 0 && (
                      <span className="rounded-full bg-red-100 dark:bg-red-950/60 text-red-700 dark:text-red-300 text-[10px] font-bold px-2 py-0.5 border border-red-200 dark:border-red-800">
                        {unreadCount} Unread
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2.5">
                    {unreadCount > 0 && (
                      <button
                        type="button"
                        onClick={handleMarkAllRead}
                        className="text-[11px] text-blue-600 dark:text-blue-400 hover:text-blue-700 font-semibold flex items-center gap-1 cursor-pointer"
                      >
                        <CheckCheck className="w-3.5 h-3.5" /> Mark all read
                      </button>
                    )}
                    {notifCounts.read > 0 && (
                      <button
                        type="button"
                        onClick={handleClearReadNotifications}
                        className="text-[11px] text-slate-500 dark:text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 font-medium flex items-center gap-1 cursor-pointer"
                      >
                        Clear read
                      </button>
                    )}
                  </div>
                </div>

                {/* Filter Tabs */}
                <div className="grid grid-cols-4 gap-1 px-2.5 py-2 bg-slate-50 dark:bg-slate-950/50 border-b border-slate-100 dark:border-slate-800 text-[11px] font-semibold">
                  {(
                    [
                      { id: 'all', label: 'All', count: notifCounts.total },
                      { id: 'unread', label: 'Unread', count: notifCounts.unread },
                      { id: 'read', label: 'Read', count: notifCounts.read },
                      { id: 'critical', label: 'Critical', count: notifCounts.critical }
                    ] as const
                  ).map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setNotifFilter(tab.id)}
                      className={`rounded-lg py-1 px-1.5 transition-colors cursor-pointer flex items-center justify-center gap-1 ${
                        notifFilter === tab.id
                          ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs border border-slate-200/80 dark:border-slate-700'
                          : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                      }`}
                    >
                      <span>{tab.label}</span>
                      <span className="text-[9px] font-mono opacity-75">({tab.count})</span>
                    </button>
                  ))}
                </div>

                {/* Notifications List */}
                <div className="divide-y divide-slate-100 dark:divide-slate-800 max-h-80 overflow-y-auto">
                  {notifications.length === 0 ? (
                    <div className="p-8 text-center text-xs text-slate-400 dark:text-slate-500 space-y-1">
                      <Bell className="w-6 h-6 mx-auto text-slate-300 dark:text-slate-700" />
                      <p className="font-semibold text-slate-600 dark:text-slate-400">
                        No {notifFilter !== 'all' ? `${notifFilter} ` : ''}notifications
                      </p>
                      <p className="text-[11px]">
                        Real-time alerts from Gmail sync, threat detection, evidence vault, and security events appear here.
                      </p>
                    </div>
                  ) : (
                    notifications.map((n) => {
                      const cat = getCategoryMeta(n.category);
                      return (
                        <div
                          key={n.id}
                          onClick={() => handleNotificationClick(n)}
                          className={`p-3 hover:bg-slate-50 dark:hover:bg-slate-800/70 transition-colors cursor-pointer group ${
                            n.unread
                              ? n.urgent
                                ? 'bg-red-50/40 dark:bg-red-950/20'
                                : 'bg-blue-50/40 dark:bg-blue-950/20'
                              : ''
                          }`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <div className="flex items-center gap-1.5 min-w-0">
                              {n.unread && (
                                <span
                                  className={`h-2 w-2 rounded-full shrink-0 ${
                                    n.urgent ? 'bg-red-600' : 'bg-blue-600'
                                  }`}
                                  title="Unread"
                                />
                              )}
                              {cat.icon}
                              <span
                                className={`text-[9px] font-mono font-bold px-1.5 py-0.5 rounded border ${cat.pillClass}`}
                              >
                                {cat.label}
                              </span>
                              {n.caseId && (
                                <span className="text-[9px] font-mono font-semibold bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 px-1.5 py-0.5 rounded truncate max-w-[120px]">
                                  {n.caseId}
                                </span>
                              )}
                            </div>

                            <div className="flex items-center gap-1 shrink-0">
                              <span className="text-[10px] text-slate-400 whitespace-nowrap mr-1">
                                {n.time}
                              </span>
                              {n.unread && (
                                <button
                                  type="button"
                                  onClick={(e) => handleMarkSingleRead(e, n.id)}
                                  title="Mark as read"
                                  aria-label="Mark notification as read"
                                  className="p-1 rounded text-slate-400 hover:text-blue-600 hover:bg-blue-50 dark:hover:bg-blue-950/50 transition-colors cursor-pointer"
                                >
                                  <Check className="w-3.5 h-3.5" />
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={(e) => handleDeleteSingleNotification(e, n.id)}
                                title="Delete notification"
                                aria-label="Delete notification"
                                className="p-1 rounded text-slate-400 hover:text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/50 transition-colors cursor-pointer"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </div>

                          <div
                            className={`text-xs font-semibold mt-1.5 ${
                              n.urgent
                                ? 'text-red-700 dark:text-red-300'
                                : 'text-slate-900 dark:text-slate-100'
                            }`}
                          >
                            {n.title}
                          </div>
                          <p className="text-[11px] text-slate-600 dark:text-slate-400 mt-0.5 line-clamp-2">
                            {n.desc}
                          </p>
                        </div>
                      );
                    })
                  )}
                </div>

                {/* Footer */}
                <div className="px-3.5 py-2 border-t border-slate-100 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 flex items-center justify-between text-[10px] text-slate-400">
                  <span>Live In-App Alert Stream (No SMTP Required)</span>
                  <span className="font-mono">{notifCounts.total} Total</span>
                </div>
              </div>
            )}
          </div>

          {/* User Profile / Auth State */}
          {user ? (
            <div className="relative">
              <button
                onClick={() => setShowUserMenu(!showUserMenu)}
                className="flex items-center gap-2.5 pl-2 border-l border-slate-200 hover:opacity-85 transition-opacity cursor-pointer"
              >
                <div className="flex h-9 w-9 items-center justify-center rounded-full bg-blue-600 text-white font-bold text-xs ring-2 ring-blue-100">
                  {getInitials()}
                </div>
                <div className="hidden md:flex flex-col text-left">
                  <span className="text-xs font-semibold text-slate-800 leading-tight">{displayName}</span>
                  <span className="text-[10px] text-slate-500 font-medium">{displayRole}</span>
                </div>
                <ChevronDown className="w-3.5 h-3.5 text-slate-400 hidden sm:block" />
              </button>

              {/* User Dropdown */}
              {showUserMenu && (
                <div className="absolute right-0 mt-2 w-64 rounded-xl border border-slate-200 bg-white p-2 shadow-xl shadow-slate-200/50 z-50 animate-in fade-in duration-150">
                  <div className="px-3 py-2 border-b border-slate-100">
                    <div className="font-semibold text-xs text-slate-900 truncate">{displayName}</div>
                    <div className="text-[11px] text-slate-500 truncate">{user.email}</div>
                    <div className="mt-1 flex items-center gap-1 text-[10px] font-mono text-emerald-600">
                      <CheckCircle2 className="w-3 h-3" /> Authenticated SOC Session
                    </div>
                  </div>

                  <div className="py-1 text-xs">
                    <button
                      onClick={async () => {
                        setShowUserMenu(false);
                        await signOut();
                      }}
                      className="w-full flex items-center gap-2 px-3 py-2 text-red-600 hover:bg-red-50 rounded-lg transition-colors text-left cursor-pointer"
                    >
                      <LogOut className="w-4 h-4" />
                      <span>Logout</span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="flex items-center gap-2 pl-2 border-l border-slate-200">
              <button
                onClick={() => {
                  setAuthInitialMode('login');
                  setAuthBannerMsg(null);
                  setIsAuthModalOpen(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-600 text-white text-xs font-semibold hover:bg-blue-700 shadow-sm transition-all cursor-pointer"
              >
                <LogIn className="w-3.5 h-3.5" />
                <span>Login</span>
              </button>
            </div>
          )}
        </div>
      </header>

      {/* Auth Modal */}
      <AuthModal
        isOpen={isAuthModalOpen}
        initialMode={authInitialMode}
        bannerMessage={authBannerMsg}
        onClose={() => {
          setIsAuthModalOpen(false);
          setAuthBannerMsg(null);
        }}
      />
    </>
  );
};
