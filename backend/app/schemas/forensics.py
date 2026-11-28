from typing import List, Optional, Dict, Any, Tuple
from pydantic import BaseModel, Field

class EmailAuthResult(BaseModel):
    status: str  # 'PASS' | 'FAIL' | 'SUSPICIOUS' | 'NEUTRAL'
    label: str
    summary: str
    technicalDetails: str
    recordFound: Optional[str] = None
    verificationSource: Optional[str] = "live_dns"  # 'live_dns' | 'header_telemetry' | 'heuristic'

class ThreatSignal(BaseModel):
    id: str
    title: str
    category: str
    severity: str  # 'low' | 'medium' | 'high' | 'critical'
    scoreImpact: int
    explanation: str
    evidence: str
    iconName: str

class InfrastructureHop(BaseModel):
    id: int
    step: str
    label: str
    ip: str
    country: str
    region: str
    asn: str
    isp: str
    hostingType: str  # 'Cloud' | 'VPS' | 'Enterprise Mail Gateway' | 'Internal Relay' | 'Residential' | 'MTA'
    status: str  # 'clean' | 'suspicious' | 'malicious'
    timestamp: str
    latency: str
    coordinates: Optional[Tuple[float, float]] = None
    confidence: Optional[int] = None

class PrimaryInfrastructure(BaseModel):
    ip: str
    country: str
    region: str
    city: str
    asn: str
    isp: str
    hosting: str
    reverseDns: str
    coordinates: Optional[Tuple[float, float]] = None
    confidence: Optional[int] = None

class ForensicTimelineEvent(BaseModel):
    id: str
    timestamp: str
    event: str
    node: str
    ip: str
    status: str  # 'normal' | 'flagged' | 'alert'
    details: str

class ThreatIntelligenceIndicator(BaseModel):
    id: Optional[str] = None
    indicator: str
    type: str  # 'Domain' | 'IP' | 'IPv4' | 'IPv6' | 'URL' | 'Attachment' | 'SHA-256'
    reputation: str  # 'Confirmed Malicious' | 'Suspicious' | 'Informational' | 'Benign Infrastructure' | 'Unknown' | 'Clean' | 'Malicious'
    details: Optional[str] = ""
    confidence: Optional[int] = 85
    firstSeen: Optional[str] = None
    severity: Optional[str] = None
    source: Optional[str] = None
    lastObserved: Optional[str] = None
    evidence: Optional[str] = None
    explanation: Optional[str] = None
    caseId: Optional[str] = None
    isDemo: Optional[bool] = False
    isLiveProvider: Optional[bool] = False
    stale: Optional[bool] = False
    metadata: Optional[Dict[str, Any]] = None

class AttachmentIOC(BaseModel):
    filename: str
    size: str
    sha256: str
    fileType: str
    verdict: str

class IOCCollection(BaseModel):
    domains: List[str] = []
    ips: List[str] = []
    urls: List[str] = []
    attachments: List[AttachmentIOC] = []

class RecommendedAction(BaseModel):
    id: int
    action: str
    priority: str  # 'Critical' | 'High' | 'Medium' | 'Low'
    completed: Optional[bool] = False

class GeoProvenance(BaseModel):
    provenance_type: str = "curated_database"  # "live_provider" | "curated_database" | "cache" | "mock_test" | "non_routable_rfc"
    provider_name: str = "TRACE-X Curated Threat Intelligence"
    lookup_timestamp: str
    is_live: bool = False
    is_curated: bool = True
    is_cached: bool = False
    accuracy_nature: str = "Autonomous System (ASN) edge routing; not GPS"

class ExtractedIpCandidate(BaseModel):
    id: str
    ip: str
    ip_version: str  # "IPv4" | "IPv6"
    source_header: str  # "Received", "X-Originating-IP", "Authentication-Results", etc.
    original_header_value: str
    header_position: int
    mail_server_from: Optional[str] = None
    mail_server_by: Optional[str] = None
    timestamp: Optional[str] = None
    protocol: Optional[str] = None
    classification: str
    is_public: bool
    is_private: bool
    is_origin_candidate: bool
    role: str  # "origin_candidate" | "intermediate_relay" | "perimeter_gateway" | "client_private_nat" | "untrusted_source"
    trust_status: str = "untrusted_pre_ingress"  # "trusted_recipient_mx" | "authenticated_ingress_boundary" | "untrusted_external_relay" | "untrusted_pre_ingress" | "suspicious_inconsistent" | "non_routable_internal"
    confidence_level: str = "Informational"  # "High" | "Moderate" | "Low" | "Informational"
    supporting_evidence: List[str] = []
    contradicting_evidence: List[str] = []
    selection_status: str = "evaluated_relay"  # "selected_origin" | "evaluated_relay" | "rejected_untrusted" | "rejected_non_routable" | "withheld_privacy"
    selection_reason: Optional[str] = None
    geolocation: Optional[Dict[str, Any]] = None
    geo_provenance: Optional[GeoProvenance] = None
    notes: Optional[str] = None

class OriginIpAssessment(BaseModel):
    origin_ip: Optional[str] = None
    is_identified: bool
    confidence: int  # 0 to 100 numeric score
    confidence_level: str = "Informational"  # "High" | "Moderate" | "Low" | "Informational"
    candidate_type: str  # "Client Origin (X-Originating-IP)" | "First Public Relay (MTA Ingress)" | "Hidden (Enterprise Webmail)" | "Unresolved"
    explanation: str
    evidence_source: str
    limitations: List[str] = []
    supporting_evidence: List[str] = []
    contradicting_evidence: List[str] = []
    privacy_detection: Optional[Dict[str, Any]] = None
    trust_boundary: Optional[Dict[str, Any]] = None
    geolocation: Optional[Dict[str, Any]] = None
    provenance: Optional[GeoProvenance] = None

class OriginIntelligenceReport(BaseModel):
    generated_at: str
    sender_identity: Dict[str, Any]
    origin_ip_candidate: Optional[str] = None
    confidence_level: str = "Informational"
    assessment_summary: str
    mail_infrastructure_chain: List[Dict[str, Any]] = []
    sender_privacy: Dict[str, Any] = {}
    trust_boundary_analysis: Dict[str, Any] = {}
    geographical_assessment: Dict[str, Any] = {}
    isp_and_asn_info: Dict[str, Any] = {}
    auth_findings: Dict[str, Any] = {}
    evidence_supporting: List[str] = []
    limitations_and_uncertainties: List[str] = []

class EmailIpExtractionResponse(BaseModel):
    sender_email: Optional[str] = None
    subject: Optional[str] = None
    date: Optional[str] = None
    message_id: Optional[str] = None
    total_headers_inspected: int
    total_candidates_found: int
    public_candidates_count: int
    private_candidates_count: int
    origin_assessment: OriginIpAssessment
    candidates: List[ExtractedIpCandidate] = []
    intermediate_hops: List[Dict[str, Any]] = []
    trust_boundary: Optional[Dict[str, Any]] = None
    sender_privacy: Optional[Dict[str, Any]] = None
    intelligence_report: Optional[OriginIntelligenceReport] = None
    warnings: List[str] = []
    forensic_disclaimer: str

class GeoMetadata(BaseModel):
    provider: Optional[str] = "TRACE-X Telemetry Engine"
    lookupTimestamp: Optional[str] = None
    confidence: Optional[int] = 88
    isSimulated: Optional[bool] = False
    disclaimer: Optional[str] = "IP geolocation reflects ISP/infrastructure routing, not an attacker's verified physical address."

class EmailInvestigationCase(BaseModel):
    caseId: str
    email: str
    date: str
    receivedTime: str
    subject: str
    from_: str = Field(..., alias="from")
    replyTo: Optional[str] = ""
    returnPath: Optional[str] = ""
    messageId: Optional[str] = ""
    riskScore: int
    verdict: str  # 'Likely Safe' | 'Suspicious' | 'High Risk' | 'Critical Threat'
    summary: str
    status: str  # 'Open' | 'Under Review' | 'Mitigated' | 'Closed'
    assignedAnalyst: str = "Alex Carter (SOC Tier 2)"
    auth: Dict[str, EmailAuthResult]
    signals: List[ThreatSignal]
    infrastructureHops: List[InfrastructureHop]
    primaryInfrastructure: PrimaryInfrastructure
    timeline: List[ForensicTimelineEvent]
    threatIntel: List[ThreatIntelligenceIndicator]
    iocs: IOCCollection
    recommendedActions: List[RecommendedAction]
    rawHeaders: Optional[str] = ""
    isSimulatedDemo: Optional[bool] = False
    geoMetadata: Optional[GeoMetadata] = None
    extractedIps: Optional[EmailIpExtractionResponse] = None

    class Config:
        populate_by_name = True

class GeneratedReport(BaseModel):
    reportId: str
    caseId: str
    title: str
    threatLevel: str
    riskScore: int
    createdAt: str
    author: str
    format: str  # 'PDF' | 'JSON' | 'STIX 2.1'
    summary: str
    content: Optional[str] = None
    isDemo: Optional[bool] = False
    isoCreatedAt: Optional[str] = None

class ReportDetailResponse(BaseModel):
    report: GeneratedReport
    case: Optional[Dict[str, Any]] = None

class SyncFeedResponse(BaseModel):
    status: str  # 'OK' | 'NOT_CONFIGURED' | 'PARTIAL'
    message: str
    providers: Dict[str, str]
    localTelemetrySynced: int
    totalIndicators: int

class EvidenceItem(BaseModel):
    id: str
    investigation_id: str
    user_id: str
    evidence_type: str
    description: Optional[str] = None
    source: Optional[str] = None
    sha256_hash: str
    integrity_status: str  # 'verified' | 'unverified' | 'tampered' | 'pending'
    metadata: Dict[str, Any] = {}
    created_at: str

class VerificationResult(BaseModel):
    verified: bool
    status: Optional[str] = "VERIFIED"
    computedHash: Optional[str] = None
    expectedHash: Optional[str] = None
    recalculatedHash: Optional[str] = None
    originalHash: Optional[str] = None
    evidenceId: Optional[str] = None
    timestamp: str
    message: str
    forensicDisclaimer: Optional[str] = None

class VerifyHashRequest(BaseModel):
    evidenceId: Optional[str] = None
    expectedHash: str
    rawContent: Optional[str] = None

class CreateIndicatorRequest(BaseModel):
    indicator_type: str
    indicator_value: str
    risk_level: Optional[str] = None
    reputation: Optional[str] = None
    source: Optional[str] = "Manual Entry"
    evidence: Optional[str] = None
    details: Optional[str] = None
    confidence: Optional[int] = 85
    severity: Optional[str] = None
    case_id: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None

class UpdateStatusRequest(BaseModel):
    status: str

class HealthResponse(BaseModel):
    status: str
    timestamp: str
    service: str
    version: str
    database: str
    evidenceVault: str
    features: Dict[str, bool]

class ChatAction(BaseModel):
    label: str
    action: str

class ChatResponse(BaseModel):
    response: str
    conversation_id: str
    intent: str
    topic: str
    confidence: float
    mode: str
    provider: str
    suggested_questions: List[str] = []
    actions: List[ChatAction] = []
    disclaimer: Optional[str] = None
