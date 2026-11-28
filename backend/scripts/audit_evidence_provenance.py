import os
import sys
import json
import hashlib
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.db.session import SessionLocal
from app.models.evidence import EvidenceModel
from app.models.case import CaseModel
from app.models.audit import AuditLogModel

def run_audit():
    db = SessionLocal()
    try:
        evidence_records = db.query(EvidenceModel).order_by(EvidenceModel.created_at.asc()).all()
        cases = {c.case_id: c for c in db.query(CaseModel).all()}
        
        print("=" * 80)
        print(f"TRACE-X EVIDENCE VAULT READ-ONLY PROVENANCE AUDIT")
        print(f"Total Evidence Records in DB: {len(evidence_records)}")
        print("=" * 80)

        results = []

        for idx, ev in enumerate(evidence_records, 1):
            meta = ev.metadata_json or {}
            storage_path = Path(ev.storage_path) if ev.storage_path else None
            
            # File system check
            exists = storage_path.exists() if storage_path else False
            disk_size = storage_path.stat().st_size if exists else 0
            disk_sha256 = ""
            file_sample = b""
            if exists:
                with open(storage_path, "rb") as f:
                    file_bytes = f.read()
                    disk_sha256 = hashlib.sha256(file_bytes).hexdigest()
                    file_sample = file_bytes[:200]

            # Associated Case
            case = cases.get(ev.investigation_id) or cases.get(f"CASE-{ev.investigation_id}")
            case_subject = case.subject if case else "N/A"
            case_demo = case.is_simulated_demo if case else False

            # Associated Audit Events
            audit_events = db.query(AuditLogModel).filter(
                (AuditLogModel.resource_id == ev.id) |
                (AuditLogModel.metadata_json.like(f"%{ev.id}%"))
            ).order_by(AuditLogModel.id.asc()).all()

            audit_summary = []
            for a in audit_events:
                audit_summary.append({
                    "id": a.id,
                    "seq": a.sequence_number,
                    "action": a.action,
                    "user_id": a.user_id,
                    "created_at": a.created_at.isoformat() if a.created_at else None,
                    "provenance": a.provenance,
                    "schema": a.schema_version
                })

            res = {
                "index": idx,
                "id": ev.id,
                "case_id": ev.investigation_id,
                "case_subject": case_subject,
                "case_is_demo": case_demo,
                "registered_filename": meta.get("fileName") or ev.source,
                "declared_type": ev.evidence_type,
                "declared_mime": meta.get("mimeType"),
                "storage_path": str(storage_path) if storage_path else "NONE",
                "exists_on_disk": exists,
                "registered_size": meta.get("fileSize", 0),
                "disk_size": disk_size,
                "registered_sha256": ev.sha256_hash,
                "disk_sha256": disk_sha256,
                "hash_matches": ev.sha256_hash == disk_sha256 if exists else False,
                "created_at": ev.created_at.isoformat() if ev.created_at else None,
                "user_id": ev.user_id,
                "description": ev.description,
                "source": ev.source,
                "file_sample": file_sample.decode("latin1", errors="replace"),
                "audit_events": audit_summary
            }
            results.append(res)

        # Output detailed json dump for deep analysis
        out_path = BASE_DIR / "data" / "evidence_provenance_audit.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)

        print(f"\nAudit completed for {len(results)} records. Data written to {out_path.name}\n")

        for r in results:
            print(f"[{r['index']}] ID: {r['id']} | Case: {r['case_id']} | File: {r['registered_filename']}")
            print(f"    Declared Type: {r['declared_type']} | MIME: {r['declared_mime']}")
            print(f"    Storage Path:  {r['storage_path']}")
            print(f"    Exists: {r['exists_on_disk']} | Size: {r['disk_size']} bytes | Registered Size: {r['registered_size']} bytes")
            print(f"    Hash Match: {r['hash_matches']} | Disk SHA: {r['disk_sha256'][:16]}... | Reg SHA: {r['registered_sha256'][:16]}...")
            print(f"    Created: {r['created_at']} | Actor: {r['user_id']}")
            print(f"    Sample: {repr(r['file_sample'][:80])}")
            print(f"    Audit Events ({len(r['audit_events'])}): {[a['action'] + ' (#' + str(a['seq']) + ')' for a in r['audit_events']]}")
            print("-" * 80)

        # Inspect all physical files on disk in data/evidence_vault
        vault_dir = BASE_DIR / "data" / "evidence_vault"
        print("\n" + "=" * 80)
        print("PHYSICAL FILES IN VAULT DIRECTORY:")
        print("=" * 80)
        all_vault_files = list(vault_dir.rglob("*"))
        for vf in all_vault_files:
            if vf.is_file():
                rel = vf.relative_to(vault_dir)
                size = vf.stat().st_size
                with open(vf, "rb") as f:
                    vf_sha = hashlib.sha256(f.read()).hexdigest()
                print(f"  - {rel} ({size} bytes, SHA: {vf_sha[:16]}...)")

    finally:
        db.close()

if __name__ == "__main__":
    run_audit()
