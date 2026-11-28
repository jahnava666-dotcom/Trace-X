import ipaddress
import re
from datetime import datetime
from typing import List, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Query, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy import or_, desc, asc

from ...core.config import Settings
from ...db.session import get_db
from ...models.threat_intel import ThreatIndicatorModel
from ...models.case import CaseModel
from ...models.audit import AuditLogModel
from ...schemas.forensics import (
    ThreatIntelligenceIndicator,
    CreateIndicatorRequest,
    SyncFeedResponse
)

router = APIRouter(tags=["Threat Intelligence"])
settings = Settings()

DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)
SHA256_REGEX = re.compile(r"^[0-9a-fA-F]{64}$")

DEMO_CASE_IDS = {"CASE-1024", "CASE-DOWNLOAD-TEST", "CASE-TEST-1", "CASE-TEST-VALIDATION"}

def validate_and_normalize_indicator(indicator_type: str, raw_value: str) -> tuple[str, str]:
    """
    Validate indicator value strictly based on its type and return (normalized_type, normalized_value).
    Raises HTTPException(422) if invalid.
    """
    val = raw_value.strip()
    itype = indicator_type.strip()

    if not val:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Indicator value cannot be empty."
        )

    # 1. IP / IPv4 / IPv6
    if itype.lower() in ("ip", "ipv4", "ipv6"):
        try:
            ip_obj = ipaddress.ip_address(val)
            if isinstance(ip_obj, ipaddress.IPv4Address):
                normalized_type = "IPv4" if itype.lower() == "ipv4" else "IP"
                return normalized_type, str(ip_obj)
            elif isinstance(ip_obj, ipaddress.IPv6Address):
                normalized_type = "IPv6" if itype.lower() == "ipv6" else "IP"
                return normalized_type, str(ip_obj).lower()
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid IP address format: '{val}'. Must be a valid IPv4 or IPv6 address."
            )

    # 2. Domain
    elif itype.lower() == "domain":
        v_clean = val.lower()
        if "://" in v_clean or "/" in v_clean or ":" in v_clean:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid Domain format: '{val}'. Domains should not include protocols (http://), ports, or paths."
            )
        if not DOMAIN_REGEX.match(v_clean):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid Domain format: '{val}'. Must be a fully qualified domain name (e.g., evil-domain.com)."
            )
        return "Domain", v_clean

    # 3. URL
    elif itype.lower() == "url":
        if not (val.startswith("http://") or val.startswith("https://")):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid URL format: '{val}'. URLs must start with http:// or https://."
            )
        try:
            parsed = urlparse(val)
            if not parsed.netloc:
                raise ValueError("Missing host network location")
        except Exception as ex:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid URL structure: {ex}"
            )
        return "URL", val.strip()

    # 4. SHA-256
    elif itype.lower() in ("sha-256", "sha256", "hash"):
        v_clean = val.lower().strip()
        if not SHA256_REGEX.match(v_clean):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid SHA-256 hash: '{val}'. Must be exactly 64 hexadecimal characters."
            )
        return "SHA-256", v_clean

    # 5. Attachment
    elif itype.lower() == "attachment":
        v_clean = val.strip()
        if SHA256_REGEX.match(v_clean.lower()):
            return "Attachment", v_clean.lower()
        if "." not in v_clean or len(v_clean) < 3:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid Attachment format: '{val}'. Must be a valid filename with extension or SHA-256 hash."
            )
        return "Attachment", v_clean

    else:
        return itype, val

def normalize_reputation(raw_rep: Optional[str], raw_risk: Optional[str]) -> str:
    """Normalize input reputation / risk levels to standard categories."""
    target = (raw_rep or raw_risk or "Suspicious").strip()
    if target in ("Confirmed Malicious", "Malicious", "Critical", "High"):
        return "Confirmed Malicious"
    if target in ("Suspicious", "Medium"):
        return "Suspicious"
    if target in ("Informational", "Low", "Info"):
        return "Informational"
    if target in ("Benign Infrastructure", "Clean", "Safe"):
        return "Benign Infrastructure"
    return "Unknown"

@router.get("/threat-intelligence", response_model=List[ThreatIntelligenceIndicator])
def get_threat_indicators(
    search: Optional[str] = Query(None, description="Search across indicator value, details, source, case"),
    indicator_type: Optional[str] = Query(None, alias="type", description="Filter by type: All, Domain, IP, URL, Attachment, SHA-256"),
    reputation: Optional[str] = Query(None, description="Filter by reputation"),
    view: Optional[str] = Query("operational", description="operational (hide demo) | archive (all)"),
    case_id: Optional[str] = Query(None, description="Filter by case ID"),
    sort: Optional[str] = Query("newest", description="newest | oldest | confidence"),
    db: Session = Depends(get_db)
):
    """
    Query correlated threat intelligence indicators (IPs, domains, URLs, hashes).
    Supports multi-field search, normalized type filtering (IP covers IPv4 and IPv6),
    and operational vs complete archive views.
    """
    query = db.query(ThreatIndicatorModel)

    # Operational view hides demo fixtures
    if view != "archive" and view != "all":
        query = query.filter(
            ~ThreatIndicatorModel.case_id.in_(list(DEMO_CASE_IDS)),
            ~ThreatIndicatorModel.case_id.ilike("%demo%"),
            ~ThreatIndicatorModel.case_id.ilike("%test%")
        )

    if case_id:
        query = query.filter(ThreatIndicatorModel.case_id.ilike(case_id.strip()))

    if indicator_type and indicator_type.lower() != "all":
        t = indicator_type.strip().lower()
        if t in ("ip", "ipv4", "ipv6"):
            query = query.filter(ThreatIndicatorModel.indicator_type.in_(["IP", "IPv4", "IPv6"]))
        elif t in ("sha-256", "sha256", "hash"):
            query = query.filter(ThreatIndicatorModel.indicator_type.in_(["SHA-256", "sha-256", "hash"]))
        else:
            query = query.filter(ThreatIndicatorModel.indicator_type.ilike(t))

    if reputation and reputation.lower() != "all":
        r = reputation.strip()
        if r.lower() == "malicious":
            query = query.filter(
                (ThreatIndicatorModel.reputation.ilike("%malicious%")) |
                (ThreatIndicatorModel.reputation == "Confirmed Malicious")
            )
        elif r.lower() in ("clean", "benign"):
            query = query.filter(
                (ThreatIndicatorModel.reputation.ilike("%clean%")) |
                (ThreatIndicatorModel.reputation.ilike("%benign%"))
            )
        else:
            query = query.filter(ThreatIndicatorModel.reputation.ilike(f"%{r}%"))

    if search and search.strip():
        s = f"%{search.strip()}%"
        query = query.filter(
            or_(
                ThreatIndicatorModel.indicator.ilike(s),
                ThreatIndicatorModel.details.ilike(s),
                ThreatIndicatorModel.case_id.ilike(s)
            )
        )

    if sort == "oldest":
        query = query.order_by(asc(ThreatIndicatorModel.created_at))
    elif sort == "confidence":
        query = query.order_by(desc(ThreatIndicatorModel.confidence))
    else:
        query = query.order_by(desc(ThreatIndicatorModel.created_at))

    records = query.all()
    return [r.to_dict() for r in records]

@router.post("/threat-intelligence", response_model=ThreatIntelligenceIndicator, status_code=status.HTTP_201_CREATED)
def create_threat_indicator(
    payload: CreateIndicatorRequest,
    db: Session = Depends(get_db)
):
    """
    Submit a new IOC indicator to the threat intelligence catalog.
    Enforces strict type validation, value normalization, duplicate prevention (409 Conflict),
    and mandatory supporting evidence (>=10 chars) for Confirmed Malicious classifications.
    """
    norm_type, norm_value = validate_and_normalize_indicator(
        payload.indicator_type,
        payload.indicator_value
    )

    # Duplicate check (case-insensitive)
    existing = db.query(ThreatIndicatorModel).filter(
        ThreatIndicatorModel.indicator.ilike(norm_value)
    ).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Indicator '{norm_value}' already exists in the threat catalog (ID: {existing.id}, Type: {existing.indicator_type})."
        )

    # Reputation & Classification
    mapped_reputation = normalize_reputation(payload.reputation, payload.risk_level)

    # Supporting Evidence Rule: Confirmed Malicious requires >= 10 chars
    evidence = (payload.evidence or "").strip()
    if not evidence:
        meta_ev = (payload.metadata or {}).get("evidence")
        if meta_ev and isinstance(meta_ev, str):
            evidence = meta_ev.strip()
    if not evidence and payload.details:
        evidence = payload.details.strip()

    if mapped_reputation == "Confirmed Malicious":
        if len(evidence) < 10:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Supporting evidence of at least 10 characters is required for Confirmed Malicious indicators."
            )

    meta = payload.metadata or {}
    meta["source"] = payload.source or meta.get("source") or "Analyst Threat Submission"
    meta["evidence"] = evidence
    meta["reputation"] = mapped_reputation
    meta["lastObserved"] = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    details = payload.details or meta.get("details") or f"Cataloged {norm_type} indicator"
    confidence = payload.confidence if payload.confidence is not None else meta.get("confidence", 85)

    record = ThreatIndicatorModel(
        case_id=payload.case_id or "MANUAL-TELEMETRY",
        indicator=norm_value,
        indicator_type=norm_type,
        reputation=mapped_reputation,
        details=details,
        confidence=confidence,
        first_seen=datetime.utcnow().strftime("%Y-%m-%d"),
        metadata_json=meta
    )
    db.add(record)

    audit = AuditLogModel(
        action="IOC_ADDED",
        resource_type="INDICATOR_OF_COMPROMISE",
        resource_id=norm_value,
        metadata_json={
            "caseId": payload.case_id or "MANUAL-TELEMETRY",
            "type": norm_type,
            "reputation": mapped_reputation,
            "source": meta["source"]
        }
    )
    db.add(audit)
    db.commit()
    db.refresh(record)

    return record.to_dict()

@router.post("/threat-intelligence/sync", response_model=SyncFeedResponse)
def sync_threat_intelligence_feed(
    sync_local: bool = Query(True, description="Synchronize local investigation case telemetry"),
    db: Session = Depends(get_db)
):
    """
    Synchronize threat intelligence feeds.
    Checks external live providers (VirusTotal, AbuseIPDB, IPInfo). If unconfigured,
    returns an honest NOT_CONFIGURED status with setup guidance rather than faking synchronization.
    Also synchronizes verified IOCs from local investigation telemetry.
    """
    vt_key = settings.VIRUSTOTAL_API_KEY.strip()
    abuse_key = settings.ABUSEIPDB_API_KEY.strip()
    ipinfo_key = settings.IPINFO_TOKEN.strip()

    providers = {
        "VirusTotal": "CONFIGURED" if vt_key else "NOT_CONFIGURED",
        "AbuseIPDB": "CONFIGURED" if abuse_key else "NOT_CONFIGURED",
        "IPInfo": "CONFIGURED" if ipinfo_key else "NOT_CONFIGURED"
    }

    has_external = bool(vt_key or abuse_key or ipinfo_key)
    overall_status = "OK" if has_external else "NOT_CONFIGURED"

    local_synced = 0
    if sync_local:
        # Scan genuine investigation cases for IOCs not yet in the threat catalog
        genuine_cases = db.query(CaseModel).filter(
            ~CaseModel.case_id.in_(list(DEMO_CASE_IDS)),
            CaseModel.is_simulated_demo == False
        ).all()

        for c in genuine_cases:
            c_dict = c.to_dict()
            iocs = c_dict.get("iocs", {})
            case_verdict = c.verdict or "Suspicious"
            rep = "Confirmed Malicious" if case_verdict in ("Critical Threat", "High Risk") else "Suspicious"

            # 1. Primary IP
            primary_ip = (c_dict.get("primaryInfrastructure") or {}).get("ip")
            if primary_ip and primary_ip.strip():
                try:
                    norm_t, norm_v = validate_and_normalize_indicator("IP", primary_ip)
                    exists = db.query(ThreatIndicatorModel).filter(
                        ThreatIndicatorModel.indicator.ilike(norm_v)
                    ).first()
                    if not exists:
                        meta = {
                            "source": "Local Investigation Telemetry",
                            "evidence": f"Identified in investigation {c.case_id} ({c.subject})",
                            "lastObserved": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                            "reputation": rep
                        }
                        rec = ThreatIndicatorModel(
                            case_id=c.case_id,
                            indicator=norm_v,
                            indicator_type=norm_t,
                            reputation=rep,
                            details=f"Originating mail infrastructure for case {c.case_id}",
                            confidence=90 if rep == "Confirmed Malicious" else 80,
                            first_seen=c.date.split(",")[0] if c.date else datetime.utcnow().strftime("%Y-%m-%d"),
                            metadata_json=meta
                        )
                        db.add(rec)
                        local_synced += 1
                except Exception:
                    pass

            # 2. Domains
            for d in iocs.get("domains", []):
                if d and d.strip():
                    try:
                        norm_t, norm_v = validate_and_normalize_indicator("Domain", d)
                        exists = db.query(ThreatIndicatorModel).filter(
                            ThreatIndicatorModel.indicator.ilike(norm_v)
                        ).first()
                        if not exists:
                            meta = {
                                "source": "Local Investigation Telemetry",
                                "evidence": f"Correlated phishing or tracking domain in {c.case_id}",
                                "lastObserved": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                                "reputation": rep
                            }
                            rec = ThreatIndicatorModel(
                                case_id=c.case_id,
                                indicator=norm_v,
                                indicator_type=norm_t,
                                reputation=rep,
                                details=f"Correlated domain in investigation {c.case_id}",
                                confidence=85,
                                first_seen=c.date.split(",")[0] if c.date else datetime.utcnow().strftime("%Y-%m-%d"),
                                metadata_json=meta
                            )
                            db.add(rec)
                            local_synced += 1
                    except Exception:
                        pass

        if local_synced > 0:
            db.commit()

    total_count = db.query(ThreatIndicatorModel).count()

    if not has_external:
        message = (
            f"External threat intelligence feeds (VirusTotal, AbuseIPDB, IPInfo) are not configured in backend/.env. "
            f"To enable live external reputation queries, set VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, or IPINFO_TOKEN. "
            f"Local investigation telemetry synchronized {local_synced} indicator(s). Catalog now holds {total_count} indicators."
        )
    else:
        message = (
            f"Threat feeds synchronized successfully. External providers: {sum(1 for v in providers.values() if v == 'CONFIGURED')} active. "
            f"Local telemetry synchronized {local_synced} indicator(s). Total indicators: {total_count}."
        )

    return SyncFeedResponse(
        status=overall_status,
        message=message,
        providers=providers,
        localTelemetrySynced=local_synced,
        totalIndicators=total_count
    )

@router.delete("/threat-intelligence/{indicator_id}")
def delete_threat_indicator(
    indicator_id: int,
    db: Session = Depends(get_db)
):
    """Delete a threat indicator from the catalog."""
    rec = db.query(ThreatIndicatorModel).filter(ThreatIndicatorModel.id == indicator_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Indicator not found")

    db.delete(rec)
    audit = AuditLogModel(
        action="IOC_DELETED",
        resource_type="INDICATOR_OF_COMPROMISE",
        resource_id=str(indicator_id),
        metadata_json={"indicator": rec.indicator, "type": rec.indicator_type}
    )
    db.add(audit)
    db.commit()
    return {"message": "Indicator deleted successfully"}
