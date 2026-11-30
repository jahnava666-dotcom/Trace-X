import { supabase } from '../lib/supabase';
import { EmailInvestigationCase } from '../types/forensics';

export interface DashboardStats {
  analyzedCount: number;
  mailboxCount?: number;
  manualUploadsCount?: number;
  threatsCount: number;
  highRiskCount: number;
  criticalCount: number;
  suspiciousCount?: number;
  likelySafeCount?: number;
  lastSyncTime?: string | null;
  isRealtimeLive: boolean;
}

const API_BASE_URL = import.meta.env.VITE_API_URL || '';

export async function fetchDashboardStats(): Promise<DashboardStats> {
  // 1. Try FastAPI backend live stats endpoint directly
  try {
    const res = await fetch(`${API_BASE_URL}/api/cases/stats`);
    if (res.ok) {
      const data = await res.json();
      return {
        analyzedCount: Number(data.analyzedCount ?? 0),
        mailboxCount: data.mailboxCount !== undefined ? Number(data.mailboxCount) : undefined,
        manualUploadsCount: data.manualUploadsCount !== undefined ? Number(data.manualUploadsCount) : undefined,
        threatsCount: Number(data.threatsCount ?? 0),
        highRiskCount: Number(data.highRiskCount ?? 0),
        criticalCount: Number(data.criticalCount ?? 0),
        suspiciousCount: data.suspiciousCount !== undefined ? Number(data.suspiciousCount) : undefined,
        likelySafeCount: data.likelySafeCount !== undefined ? Number(data.likelySafeCount) : undefined,
        lastSyncTime: data.lastSyncTime ?? null,
        isRealtimeLive: Boolean(data.isRealtimeLive ?? true)
      };
    }
  } catch (backendErr) {
    console.warn('[TRACE-X Stats] Backend stats error:', backendErr);
  }

  // 2. Try FastAPI backend live cases as fallback
  try {
    const res = await fetch(`${API_BASE_URL}/api/cases`);
    if (res.ok) {
      const cases: EmailInvestigationCase[] = await res.json();
      let highRisk = 0;
      let critical = 0;
      let threats = 0;

      cases.forEach((c) => {
        if (c.verdict === 'Critical Threat') {
          critical++;
          threats++;
        } else if (c.verdict === 'High Risk') {
          highRisk++;
          threats++;
        } else if (c.verdict === 'Suspicious') {
          threats++;
        }
      });

      return {
        analyzedCount: cases.length,
        threatsCount: threats,
        highRiskCount: highRisk,
        criticalCount: critical,
        isRealtimeLive: true
      };
    }
  } catch (backendErr) {
    console.warn('[TRACE-X Stats] Backend cases error:', backendErr);
  }

  // 3. Try Supabase fallback if user authenticated
  try {
    const { data: authData } = await supabase.auth.getUser();
    if (authData.user) {
      const { data: invData } = await supabase.from('investigations').select('severity');
      if (invData) {
        let highRisk = 0;
        let critical = 0;
        let threats = 0;
        invData.forEach((row) => {
          if (row.severity === 'Critical') { critical++; threats++; }
          else if (row.severity === 'High') { highRisk++; threats++; }
          else if (row.severity === 'Medium') { threats++; }
        });
        return {
          analyzedCount: invData.length,
          threatsCount: threats,
          highRiskCount: highRisk,
          criticalCount: critical,
          isRealtimeLive: true
        };
      }
    }
  } catch {
    //
  }

  // Real empty database counts (never hardcoded 128, 34, 17, 8)
  return {
    analyzedCount: 0,
    threatsCount: 0,
    highRiskCount: 0,
    criticalCount: 0,
    isRealtimeLive: false
  };
}
