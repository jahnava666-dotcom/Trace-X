import sqlite3
import json
from pathlib import Path
from datetime import datetime, timezone

def reclassify_indicators():
    repo_dir = Path(__file__).resolve().parent.parent.parent
    db_path = repo_dir / "backend" / "data" / "tracex.db"
    now_iso = datetime.now(timezone.utc).isoformat()

    conn = sqlite3.connect(db_path)
    c = conn.cursor()

    print("=" * 80)
    print("RECLASSIFYING TEST INDICATORS 751-756 IN DATABASE")
    print("=" * 80)

    # 1. Inspect existing state before update
    c.execute("SELECT id, indicator, indicator_type, case_id, reputation, details, metadata_json FROM threat_indicators WHERE id BETWEEN 751 AND 756 ORDER BY id ASC")
    existing_rows = c.fetchall()
    print(f"Retrieved {len(existing_rows)} records to reclassify.")

    reclassifications = {
        751: {
            "indicator": "198.51.100.88",
            "type": "IPv4",
            "case_id": "CASE-TEST-VALIDATION",
            "reputation": "Informational",
            "details": "RFC 5737 TEST-NET-2 documentation observable (198.51.100.0/24). Non-routable special-purpose block used in test validation.",
            "confidence": 60,
            "metadata": {
                "source": "Automated Acceptance Test",
                "originalSource": "SOC Triage",
                "evidence": "RFC 5737 TEST-NET-2 documentation test network (198.51.100.0/24) - non-routable special-purpose IP observable used during acceptance testing.",
                "reputation": "Informational",
                "provenance": "TEST_VALIDATION",
                "is_demo": True,
                "isDemo": True,
                "isRoutable": False,
                "routable": False,
                "special_purpose_classification": "RFC 5737 TEST-NET-2 (198.51.100.0/24) - Non-routable documentation network",
                "firstSeen": "2026-11-28",
                "lastObserved": "2026-11-28 18:31:45 UTC",
                "reclassifiedAt": now_iso,
                "reclassificationReason": "Reclassified from Suspicious to Informational. RFC 5737 documentation prefix must not receive live GeoIP attribution or malicious blocklist status."
            }
        },
        752: {
            "indicator": "2001:db8:3333:4444:5555:6666:7777:8888",
            "type": "IPv6",
            "case_id": "CASE-TEST-VALIDATION",
            "reputation": "Informational",
            "details": "RFC 3849 IPv6 documentation prefix observable (2001:db8::/32). Non-routable address used in test validation.",
            "confidence": 60,
            "metadata": {
                "source": "Automated Acceptance Test",
                "originalSource": "SOC Triage",
                "evidence": "RFC 3849 IPv6 documentation prefix (2001:db8::/32) - non-routable documentation address observable used during acceptance testing.",
                "reputation": "Informational",
                "provenance": "TEST_VALIDATION",
                "is_demo": True,
                "isDemo": True,
                "isRoutable": False,
                "routable": False,
                "special_purpose_classification": "RFC 3849 IPv6 Documentation Prefix (2001:db8::/32) - Non-routable documentation address",
                "firstSeen": "2026-11-28",
                "lastObserved": "2026-11-28 18:31:45 UTC",
                "reclassifiedAt": now_iso,
                "reclassificationReason": "Reclassified from Suspicious to Informational. RFC 3849 documentation prefix must not receive live GeoIP attribution or malicious blocklist status."
            }
        },
        753: {
            "indicator": "malware-drop-zone-audit.com",
            "type": "Domain",
            "case_id": "CASE-TEST-VALIDATION",
            "reputation": "Informational",
            "details": "Synthetic test domain observable used during test validation. Not verified adversary infrastructure.",
            "confidence": 60,
            "metadata": {
                "source": "Automated Acceptance Test",
                "originalSource": "Threat Intel Feeds",
                "evidence": "Synthetic domain observable created for automated test validation. No external or independent adversary telemetry exists.",
                "reputation": "Informational",
                "provenance": "TEST_VALIDATION",
                "is_demo": True,
                "isDemo": True,
                "special_purpose_classification": "Synthetic Test Vector - Domain observable used for automated test validation",
                "firstSeen": "2026-11-28",
                "lastObserved": "2026-11-28 18:31:45 UTC",
                "reclassifiedAt": now_iso,
                "reclassificationReason": "Reclassified from Confirmed Malicious to Informational. Synthetic domain without independent adversary threat intelligence."
            }
        },
        754: {
            "indicator": "https://malware-drop-zone-audit.com/login/auth.php",
            "type": "URL",
            "case_id": "CASE-TEST-VALIDATION",
            "reputation": "Informational",
            "details": "Synthetic test URL observable used during test validation. Not verified adversary infrastructure.",
            "confidence": 60,
            "metadata": {
                "source": "Automated Acceptance Test",
                "originalSource": "Threat Intel Feeds",
                "evidence": "Synthetic URL observable created for automated test validation. No live adversary credential harvest host exists.",
                "reputation": "Informational",
                "provenance": "TEST_VALIDATION",
                "is_demo": True,
                "isDemo": True,
                "special_purpose_classification": "Synthetic Test Vector - URL observable used for automated test validation",
                "firstSeen": "2026-11-28",
                "lastObserved": "2026-11-28 18:31:45 UTC",
                "reclassifiedAt": now_iso,
                "reclassificationReason": "Reclassified from Confirmed Malicious to Informational. Synthetic URL without independent adversary threat intelligence."
            }
        },
        755: {
            "indicator": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "type": "SHA-256",
            "case_id": "CASE-TEST-VALIDATION",
            "reputation": "Informational",
            "details": "Standard NIST SHA-256 test vector for ASCII string 'abc'. Not malware dropper payload.",
            "confidence": 60,
            "metadata": {
                "source": "Automated Acceptance Test",
                "originalSource": "Malware Sandbox",
                "evidence": "Standard NIST SHA-256 reference vector for input 'abc' (ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad). Reclassified to Informational NIST test observable.",
                "reputation": "Informational",
                "provenance": "TEST_VALIDATION",
                "is_demo": True,
                "isDemo": True,
                "special_purpose_classification": "NIST Test Vector - Standard SHA-256 test hash for ASCII string 'abc'",
                "firstSeen": "2026-11-28",
                "lastObserved": "2026-11-28 18:31:45 UTC",
                "reclassifiedAt": now_iso,
                "reclassificationReason": "Reclassified from Confirmed Malicious to Informational. Standard NIST SHA-256 reference test vector for 'abc'."
            }
        },
        756: {
            "indicator": "urgent_invoice_payload.pdf.exe",
            "type": "Attachment",
            "case_id": "CASE-TEST-VALIDATION",
            "reputation": "Informational",
            "details": "Synthetic double-extension attachment filename observable used in test validation.",
            "confidence": 60,
            "metadata": {
                "source": "Automated Acceptance Test",
                "originalSource": "SOC Analysis",
                "evidence": "Synthetic filename observable created for automated test validation. No physical malicious binary payload exists.",
                "reputation": "Informational",
                "provenance": "TEST_VALIDATION",
                "is_demo": True,
                "isDemo": True,
                "special_purpose_classification": "Synthetic Test Vector - Attachment filename observable used for automated test validation",
                "firstSeen": "2026-11-28",
                "lastObserved": "2026-11-28 18:31:45 UTC",
                "reclassifiedAt": now_iso,
                "reclassificationReason": "Reclassified from Confirmed Malicious to Informational. Synthetic filename observable without verified adversary payload."
            }
        }
    }

    # 2. Apply updates and create audit entries
    now_ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S.%f")
    for row in existing_rows:
        iid = row[0]
        cfg = reclassifications[iid]
        old_rep = row[4]
        old_case = row[3]

        c.execute("""
            UPDATE threat_indicators
            SET case_id = ?,
                reputation = ?,
                details = ?,
                confidence = ?,
                metadata_json = ?
            WHERE id = ?
        """, (
            cfg["case_id"],
            cfg["reputation"],
            cfg["details"],
            cfg["confidence"],
            json.dumps(cfg["metadata"]),
            iid
        ))

        # Insert audit log entry
        audit_meta = {
            "indicatorId": iid,
            "indicator": cfg["indicator"],
            "type": cfg["type"],
            "previousCaseId": old_case,
            "newCaseId": cfg["case_id"],
            "previousReputation": old_rep,
            "newReputation": cfg["reputation"],
            "provenance": "TEST_VALIDATION",
            "reason": cfg["metadata"]["reclassificationReason"]
        }
        c.execute("""
            INSERT INTO audit_trail (
                user_id, action, resource_type, resource_id, metadata_json, created_at, schema_version, provenance
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            "analyst-soc",
            "IOC_PROVENANCE_RECLASSIFIED",
            "INDICATOR_OF_COMPROMISE",
            cfg["indicator"],
            json.dumps(audit_meta),
            now_ts,
            "v2",
            "threat_audit"
        ))
        print(f"-> Reclassified ID {iid}: {cfg['indicator']} ({cfg['type']}) -> {cfg['reputation']} [{cfg['case_id']}]")

    conn.commit()
    conn.close()

    print("\nReclassification successfully committed to database!")

if __name__ == "__main__":
    reclassify_indicators()
