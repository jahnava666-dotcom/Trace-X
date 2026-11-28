import { supabase } from '../lib/supabase';

export interface AuditLogEntry {
  id: string;
  sequence_number?: number;
  user_id: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  metadata: Record<string, any>;
  prev_hash?: string | null;
  curr_hash?: string | null;
  schema_version?: string;
  provenance?: string;
  created_at: string;
}

export interface ChainValidationResult {
  chain_valid: boolean;
  total_records: number;
  historical_events_count?: number;
  native_events_count?: number;
  verified_records: number;
  tampered_index: number | null;
  details: string;
  genesis_hash?: string;
  head_hash?: string;
  chain_version?: string;
  migration_timestamp?: string;
  checkpoint_status?: {
    checkpointValid: boolean;
    exists?: boolean;
    sequenceNumber?: number;
    headHash?: string;
    signatureAlgorithm?: string;
    message?: string;
  };
  provenance_disclosure?: string;
  limitation_disclosure?: string;
  legal_disclosure?: string;
}

const API_BASE_URL = import.meta.env.VITE_API_URL || '';

/**
 * Append-only audit logger for TRACE-X Digital Forensics
 */
export async function recordAuditLog(
  action: string,
  resourceType: string,
  resourceId?: string | null,
  metadata: Record<string, any> = {}
): Promise<AuditLogEntry | null> {
  try {
    const { data: authData } = await supabase.auth.getUser();
    const userId = authData.user?.id || 'analyst-soc';

    const { data, error } = await supabase
      .from('audit_logs')
      .insert({
        user_id: userId,
        action,
        resource_type: resourceType,
        resource_id: resourceId ?? null,
        metadata: {
          ...metadata,
          userAgent: navigator.userAgent,
          loggedAt: new Date().toISOString()
        }
      })
      .select()
      .maybeSingle();

    if (!error && data) {
      return data as AuditLogEntry;
    }
  } catch {
    //
  }
  return null;
}

/**
 * Fetch append-only audit trail logs with filtering
 */
export async function fetchAuditLogs(options?: {
  limit?: number;
  action?: string;
  resource_id?: string;
  sort?: string;
}): Promise<AuditLogEntry[]> {
  try {
    const params = new URLSearchParams();
    if (options?.limit) params.append('limit', options.limit.toString());
    if (options?.action && options.action !== 'All') params.append('action', options.action);
    if (options?.resource_id && options.resource_id.trim()) params.append('resource_id', options.resource_id.trim());
    if (options?.sort) params.append('sort', options.sort);

    const qs = params.toString() ? `?${params.toString()}` : '';
    const res = await fetch(`${API_BASE_URL}/api/audit-logs${qs}`);
    if (res.ok) {
      const data = await res.json();
      if (Array.isArray(data)) return data;
    }
  } catch (err) {
    console.warn('[TRACE-X Audit] API fetch error:', err);
  }

  // Fallback to Supabase
  try {
    const limit = options?.limit || 50;
    const { data, error } = await supabase
      .from('audit_logs')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(limit);

    if (!error && data) {
      return data as AuditLogEntry[];
    }
  } catch {
    //
  }

  return [];
}

/**
 * Validate the cryptographic hash chain of the custody audit trail
 */
export async function validateAuditChain(): Promise<ChainValidationResult> {
  try {
    const res = await fetch(`${API_BASE_URL}/api/audit-logs/validate-chain`);
    if (res.ok) {
      const data = await res.json();
      return {
        chain_valid: Boolean(data.chainValid ?? data.chain_valid),
        total_records: data.totalEvents ?? data.total_records ?? 0,
        historical_events_count: data.historicalEventsCount ?? 0,
        native_events_count: data.nativeEventsCount ?? 0,
        verified_records: data.totalEvents ?? data.verified_records ?? 0,
        tampered_index: data.tamperedEventId ?? data.tampered_index ?? null,
        details: data.message ?? data.details ?? 'Chain verified.',
        genesis_hash: data.genesisHash ?? data.genesis_hash,
        head_hash: data.latestHash ?? data.head_hash,
        chain_version: data.chainVersion ?? 'v2',
        migration_timestamp: data.migrationTimestamp,
        checkpoint_status: data.checkpointStatus,
        provenance_disclosure: data.provenanceDisclosure,
        limitation_disclosure: data.limitationDisclosure,
        legal_disclosure: data.legalDisclosure,
      };
    }
  } catch (err) {
    console.warn('[TRACE-X Audit] Chain validation error:', err);
  }
  return {
    chain_valid: false,
    total_records: 0,
    verified_records: 0,
    tampered_index: null,
    details: 'Unable to communicate with cryptographic chain validation endpoint',
  };
}
