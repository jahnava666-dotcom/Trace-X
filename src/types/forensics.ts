export type ThreatVerdict = 'Likely Safe' | 'Suspicious' | 'High Risk' | 'Critical Threat';

export type AuthStatus = 'PASS' | 'FAIL' | 'SUSPICIOUS' | 'NEUTRAL';

export interface EmailAuthResult {
  status: AuthStatus;
  label: string;
  summary: string;
  technicalDetails: string;
  recordFound?: string;
}

export interface ThreatSignal {
  id: string;
  title: string;
  category: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  scoreImpact: number;
  explanation: string;
  evidence: string;
  iconName: string;
}

export interface InfrastructureHop {
  id: number;
  step: string;
  label: string;
  ip: string;
  country: string;
  region: string;
  asn: string;
  isp: string;
  hostingType: 'Cloud' | 'VPS' | 'Enterprise Mail Gateway' | 'Internal Relay' | 'Residential' | 'MTA' | string;
  status: 'clean' | 'suspicious' | 'malicious';
  timestamp: string;
  latency: string;
  coordinates?: [number, number] | null; // [lat, lng]
  confidence?: number;
  isPrivate?: boolean;
  city?: string;
  // Rich server hop tracking & route intelligence fields
  hop_number?: number;
  ip_version?: 'IPv4' | 'IPv6' | string;
  hostname?: string;
  server_name?: string;
  mail_server_from?: string | null;
  mail_server_by?: string | null;
  country_code?: string;
  protocol?: string;
  header_source?: string;
  trust_classification?: string;
  role_category?: 'origin_side' | 'intermediate_relay' | 'trusted_receiving' | 'private_internal' | 'unverified_forged' | 'reserved_doc' | 'unknown' | string;
  role_explanation?: string;
  geoip_status?: string;
  is_geolocatable?: boolean;
  is_trusted?: boolean;
  raw_header?: string;
}

export interface EmailServerRoute {
  hops: InfrastructureHop[];
  totalHops: number;
  geolocatedHopsCount: number;
  privateHopsCount: number;
  firstSendingServer?: InfrastructureHop | null;
  finalReceivingServer?: InfrastructureHop | null;
  ingressBoundaryHop?: number;
  routeDisclaimer: string;
}

export interface GeoProvenance {
  provenance_type: 'live_provider' | 'curated_database' | 'cache' | 'mock_test' | 'non_routable_rfc' | 'unresolved_offline';
  provider_name: string;
  lookup_timestamp: string;
  is_live: boolean;
  is_curated: boolean;
  is_cached: boolean;
  accuracy_nature: string;
}

export interface IpGeolocationResult {
  ip: string;
  requested_ip?: string;
  resolved_ip?: string;
  country: string;
  country_code?: string;
  region: string;
  city: string;
  asn?: string;
  isp?: string;
  hostingType?: string;
  coordinates: [number, number] | null;
  status?: 'clean' | 'suspicious' | 'malicious' | 'unresolved' | string;
  confidence?: number;
  isPrivate?: boolean;
  isSimulated?: boolean;
  disclaimer?: string;
  note?: string;
  provider?: string;
  lookupTimestamp?: string;
  provenance?: GeoProvenance;
  has_provider_disagreement?: boolean;
  disagreement_details?: {
    country_mismatch?: boolean;
    location_mismatch?: boolean;
    distance_km?: number;
    primary_result?: {
      provider: string;
      country: string;
      country_code?: string;
      city: string;
      coordinates?: [number, number] | null;
      isp?: string;
      asn?: string;
    };
    secondary_result?: {
      provider: string;
      country: string;
      country_code?: string;
      city: string;
      coordinates?: [number, number] | null;
      isp?: string;
      asn?: string;
    };
    explanation?: string;
  } | null;
}

export interface ForensicTimelineEvent {
  id: string;
  timestamp: string;
  event: string;
  node: string;
  ip: string;
  status: 'normal' | 'flagged' | 'alert';
  details: string;
}

export interface ThreatIntelligenceIndicator {
  id?: string;
  indicator: string;
  type: 'Domain' | 'IP' | 'IPv4' | 'IPv6' | 'URL' | 'Attachment' | 'SHA-256' | string;
  reputation: 'Confirmed Malicious' | 'Suspicious' | 'Informational' | 'Benign Infrastructure' | 'Unknown' | 'Clean' | 'Malicious' | string;
  details: string;
  confidence: number;
  firstSeen: string;
  severity?: 'Critical' | 'High' | 'Medium' | 'Low' | string;
  source?: string;
  lastObserved?: string;
  evidence?: string;
  explanation?: string;
  caseId?: string;
  isDemo?: boolean;
  isLiveProvider?: boolean;
  stale?: boolean;
  metadata?: Record<string, any>;
}

export interface IOCCollection {
  domains: string[];
  ips: string[];
  urls: string[];
  attachments: {
    filename: string;
    size: string;
    sha256: string;
    fileType: string;
    verdict: string;
  }[];
}

export interface ExtractedIpCandidate {
  id: string;
  ip: string;
  ip_version: 'IPv4' | 'IPv6';
  source_header: string;
  original_header_value: string;
  header_position: number;
  mail_server_from?: string | null;
  mail_server_by?: string | null;
  timestamp?: string | null;
  protocol?: string | null;
  classification: string;
  is_public: boolean;
  is_private: boolean;
  is_origin_candidate: boolean;
  role: 'origin_candidate' | 'intermediate_relay' | 'perimeter_gateway' | 'client_private_nat' | 'client_origin_header' | string;
  trust_status?: 'trusted_recipient_mx' | 'authenticated_ingress_boundary' | 'untrusted_external_relay' | 'untrusted_pre_ingress' | 'suspicious_inconsistent' | 'non_routable_internal';
  confidence_level?: 'High' | 'Moderate' | 'Low' | 'Informational';
  supporting_evidence?: string[];
  contradicting_evidence?: string[];
  selection_status?: 'selected_origin' | 'evaluated_relay' | 'rejected_untrusted' | 'rejected_non_routable' | 'withheld_privacy';
  selection_reason?: string;
  tier_classification?: string;
  exclusion_explanation?: string | null;
  geolocation?: IpGeolocationResult | null;
  geo_provenance?: GeoProvenance;
  notes?: string | null;
}

export interface OriginIpAssessment {
  origin_ip?: string | null;
  is_identified: boolean;
  confidence: number;
  confidence_level?: 'High' | 'Moderate' | 'Low' | 'Informational';
  candidate_type: string;
  explanation: string;
  evidence_source: string;
  limitations: string[];
  supporting_evidence?: string[];
  contradicting_evidence?: string[];
  privacy_detection?: {
    is_hidden: boolean;
    provider?: string | null;
    privacy_mechanism?: string;
    sender_client_ip?: string | null;
    public_egress_ip?: string | null;
    intermediate_relays?: string[];
    destination_mx_ip?: string | null;
    explanation: string;
  };
  trust_boundary?: {
    has_boundary: boolean;
    boundary_hop_number: number;
    boundary_ingress_ip: string | null;
    trusted_recipient_server: string;
    connecting_peer_hostname: string;
    total_hops: number;
    untrusted_pre_ingress_count: number;
    inconsistencies: string[];
    boundary_explanation: string;
  };
  geolocation?: IpGeolocationResult | null;
  provenance?: GeoProvenance;
}

export interface OriginIntelligenceReport {
  generated_at: string;
  sender_identity: {
    from_address: string;
    display_name: string;
    domain: string;
    reply_to: string;
    return_path: string;
    is_reply_to_aligned: boolean;
  };
  origin_ip_candidate: string | null;
  confidence_level: 'High' | 'Moderate' | 'Low' | 'Informational';
  assessment_summary: string;
  mail_infrastructure_chain: {
    step: string;
    role: string;
    ip: string;
    hostname_from: string;
    hostname_by: string;
    location: string;
    asn: string;
    is_public: boolean;
  }[];
  sender_privacy: {
    is_hidden: boolean;
    provider?: string | null;
    privacy_mechanism?: string;
    sender_client_ip?: string | null;
    public_egress_ip?: string | null;
    intermediate_relays?: string[];
    destination_mx_ip?: string | null;
    explanation: string;
  };
  trust_boundary_analysis: {
    has_boundary: boolean;
    boundary_hop_number: number;
    boundary_ingress_ip: string | null;
    trusted_recipient_server: string;
    connecting_peer_hostname: string;
    total_hops: number;
    untrusted_pre_ingress_count: number;
    inconsistencies: string[];
    boundary_explanation: string;
  };
  geographical_assessment: {
    city: string;
    region: string;
    country: string;
    coordinates?: [number, number] | null;
    network_presence: string;
    accuracy_disclaimer: string;
  };
  isp_and_asn_info: {
    asn: string;
    isp: string;
    hosting_type: string;
    reverse_dns: string;
  };
  auth_findings: {
    spf?: EmailAuthResult;
    dkim?: EmailAuthResult;
    dmarc?: EmailAuthResult;
  };
  evidence_supporting: string[];
  limitations_and_uncertainties: string[];
}

export interface IntermediateHopDetail {
  hop_number: number;
  ip: string;
  mail_server_from?: string | null;
  mail_server_by?: string | null;
  timestamp?: string | null;
  city?: string;
  country?: string;
  coordinates?: [number, number] | null;
  asn?: string;
  isp?: string;
  is_public: boolean;
  role: string;
}

export interface EmailIpExtractionResponse {
  sender_email?: string | null;
  subject?: string | null;
  date?: string | null;
  message_id?: string | null;
  total_headers_inspected: number;
  total_candidates_found: number;
  public_candidates_count: number;
  private_candidates_count: number;
  origin_assessment: OriginIpAssessment;
  candidates: ExtractedIpCandidate[];
  intermediate_hops: IntermediateHopDetail[];
  trust_boundary?: OriginIpAssessment['trust_boundary'];
  sender_privacy?: OriginIpAssessment['privacy_detection'];
  intelligence_report?: OriginIntelligenceReport;
  warnings: string[];
  forensic_disclaimer: string;
  serverRoute?: EmailServerRoute;
  server_route?: EmailServerRoute;
}

export interface EmailInvestigationCase {
  caseId: string;
  email: string;
  date: string;
  receivedTime: string;
  subject: string;
  from: string;
  replyTo: string;
  returnPath: string;
  messageId: string;
  riskScore: number;
  verdict: ThreatVerdict;
  summary: string;
  status: 'Open' | 'Under Review' | 'Mitigated' | 'Closed';
  assignedAnalyst: string;
  source?: 'gmail' | 'direct_upload';
  auth: {
    spf: EmailAuthResult;
    dkim: EmailAuthResult;
    dmarc: EmailAuthResult;
  };
  signals: ThreatSignal[];
  infrastructureHops: InfrastructureHop[];
  serverRoute?: EmailServerRoute;
  primaryInfrastructure: {
    ip: string;
    country: string;
    region: string;
    city: string;
    asn: string;
    isp: string;
    hosting: string;
    reverseDns: string;
    coordinates?: [number, number] | null;
    confidence?: number;
  };
  timeline: ForensicTimelineEvent[];
  threatIntel: ThreatIntelligenceIndicator[];
  iocs: IOCCollection;
  recommendedActions: {
    id: number;
    action: string;
    priority: 'Critical' | 'High' | 'Medium' | 'Low';
    completed?: boolean;
  }[];
  rawHeaders: string;
  isSimulatedDemo?: boolean;
  geoMetadata?: {
    provider?: string;
    lookupTimestamp?: string;
    confidence?: number;
    isSimulated?: boolean;
  };
  extractedIps?: EmailIpExtractionResponse;
}

export interface AssistantMessage {
  id: string;
  sender: 'investigator' | 'ai';
  text: string;
  timestamp: string;
}

export interface GeneratedReport {
  reportId: string;
  caseId: string;
  title: string;
  threatLevel: ThreatVerdict;
  riskScore: number;
  createdAt: string;
  author: string;
  format: 'PDF' | 'JSON' | 'STIX 2.1' | 'CSV' | 'TXT';
  summary: string;
  content?: string;
  isDemo?: boolean;
  isoCreatedAt?: string;
}

export interface ValidatedIocItem {
  value: string;
  type: string;
  stixType: string;
  classification: 'Confirmed malicious' | 'Suspicious' | 'Informational' | 'Benign infrastructure';
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
  confidence: number;
  source: string;
  firstObserved: string;
  associatedTarget: string;
  reason: string;
  isRoutable?: boolean;
  asn?: string;
  location?: string;
}

export interface ValidatedIocPackage {
  header: {
    title: string;
    caseId: string;
    generatedAt: string;
    classification: string;
    confidenceLevel: string;
    verdict: string;
    riskScore: number;
  };
  summary: {
    totalValidatedIocs: number;
    maliciousIpCount: number;
    suspiciousDomainCount: number;
    maliciousUrlCount: number;
    fileHashCount: number;
    highConfidenceIndicators: number;
    overallSeverity: string;
  };
  indicators: {
    ips: ValidatedIocItem[];
    domains: ValidatedIocItem[];
    urls: ValidatedIocItem[];
    hashes: ValidatedIocItem[];
    all: ValidatedIocItem[];
  };
  threatContext: {
    associatedCampaigns: string;
    hostingAndAsn: string[];
    relatedIndicatorsCount: number;
    detectionEvidence: string[];
    analystNotes: string;
  };
}

export type GmailFolderType = 'spam' | 'genuine' | 'review';
export type GmailLocationType = 'inbox' | 'spam' | 'trash' | 'all';

export interface GmailAccount {
  id: string;
  userId?: string;
  email: string;
  scope: string;
  isActive: boolean;
  syncStatus: 'idle' | 'syncing' | 'paused' | 'error';
  lastSyncTime?: string | null;
  lastHistoryId?: string | null;
  createdAt?: string;
  updatedAt?: string;
}

export interface GmailAttachmentInfo {
  filename: string;
  mimeType: string;
  size: number;
  sha256?: string;
  attachmentId?: string;
}

export interface GmailSyncedMessage {
  id: string;
  gmailMessageId: string;
  threadId?: string;
  sender: string;
  recipient?: string;
  subject: string;
  snippet?: string;
  dateStr?: string;
  receivedTimestamp?: string;
  labelIds?: string[];
  isInbox?: boolean;
  isSpam?: boolean;
  isTrash?: boolean;
  isArchived?: boolean;
  analysisStatus?: 'pending' | 'processing' | 'completed' | 'failed';
  analysisTimestamp?: string | null;
  folder: 'spam' | 'genuine' | 'review';
  riskScore: number;
  verdict: ThreatVerdict;
  hasAttachments: boolean;
  attachments?: GmailAttachmentInfo[];
  caseId?: string | null;
  userOverride?: boolean;
  userCorrectedFolder?: 'spam' | 'genuine' | 'review' | null;
  correctionNotes?: string | null;
  sanitizedHtml?: string;
  bodyPlain?: string;
  rawHeaders?: string;
  caseData?: EmailInvestigationCase | null;
}

export interface GmailStatusResponse {
  connected: boolean;
  clientIdConfigured: boolean;
  account: GmailAccount | null;
  totalSynced: number;
  spamCount: number;
  genuineCount: number;
  reviewCount: number;
  inboxCount?: number;
  gmailSpamCount?: number;
  trashCount?: number;
  archivedCount?: number;
  pendingAnalysisCount?: number;
  failedAnalysisCount?: number;
  completedAnalysisCount?: number;
  syncStatus: 'idle' | 'syncing' | 'paused' | 'error' | 'auth_expired';
  lastSyncTime: string | null;
  nextSyncTime?: string | null;
  pollingIntervalSeconds?: number;
  errorMessage?: string | null;
  copyOnlyMode: boolean;
}

export interface GmailConnectResponse {
  authUrl: string;
  state: string;
  clientIdConfigured: boolean;
  redirectUri: string;
  scope: string;
  copyOnlyMode: boolean;
  privacyNotice: string;
}

export interface GmailSyncLog {
  id: string;
  syncType: string;
  status: string;
  messagesFound: number;
  messagesImported: number;
  spamCount: number;
  genuineCount: number;
  reviewCount: number;
  errorDetail?: string;
  startedAt: string;
  completedAt?: string;
}
