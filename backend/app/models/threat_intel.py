from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, JSON
from ..db.session import Base

class ThreatIndicatorModel(Base):
    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, autoincrement=True)
    case_id = Column(String(64), index=True, default="CASE-1024")
    indicator = Column(String(512), index=True, nullable=False)
    indicator_type = Column(String(32), nullable=False)  # 'Domain' | 'IP' | 'URL' | 'Attachment' | 'SHA-256'
    reputation = Column(String(32), default="Suspicious")  # 'Clean' | 'Suspicious' | 'Malicious'
    details = Column(Text, default="")
    confidence = Column(Integer, default=85)
    first_seen = Column(String(64), default="")
    metadata_json = Column(JSON, default=dict)
    
    created_at = Column(DateTime, default=datetime.utcnow)

    def to_dict(self):
        meta = self.metadata_json or {}
        is_demo = bool(
            self.case_id in ("CASE-1024", "CASE-DOWNLOAD-TEST", "CASE-TEST-1")
            or meta.get("is_demo")
            or meta.get("isDemo")
            or "demo" in (self.case_id or "").lower()
            or "test" in (self.case_id or "").lower()
        )
        rep = meta.get("reputation") or self.reputation or "Suspicious"
        if rep in ("Malicious", "Confirmed Malicious"):
            rep = "Confirmed Malicious"
        elif rep in ("Clean", "Benign Infrastructure"):
            rep = "Benign Infrastructure"

        sev = meta.get("severity")
        if not sev:
            if rep == "Confirmed Malicious":
                sev = "Critical"
            elif rep == "Suspicious":
                sev = "High"
            elif rep in ("Informational", "Benign Infrastructure"):
                sev = "Low"
            else:
                sev = "Medium"

        return {
            "id": str(self.id),
            "caseId": self.case_id or "",
            "indicator": self.indicator,
            "type": self.indicator_type,
            "reputation": rep,
            "severity": sev,
            "details": self.details or meta.get("details", ""),
            "confidence": self.confidence or meta.get("confidence", 85),
            "source": meta.get("source") or "TRACE-X Telemetry Engine",
            "firstSeen": self.first_seen or (self.created_at.strftime("%Y-%m-%d") if self.created_at else "2026-09-10"),
            "lastObserved": meta.get("lastObserved") or (self.created_at.strftime("%Y-%m-%d %H:%M:%S UTC") if self.created_at else "2026-11-28 12:00:00 UTC"),
            "evidence": meta.get("evidence") or self.details or "",
            "explanation": meta.get("explanation") or "",
            "isDemo": is_demo,
            "isLiveProvider": meta.get("isLiveProvider", False),
            "stale": meta.get("stale", False),
            "metadata": meta
        }
