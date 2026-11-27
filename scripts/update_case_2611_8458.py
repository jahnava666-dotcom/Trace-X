import asyncio
import sqlite3
import json
import sys
import os

# Add backend directory to path
backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend"))
sys.path.insert(0, backend_dir)

from app.services.email_parser import parse_and_analyze_email

async def main():
    db_path = os.path.join(backend_dir, "data", "tracex.db")
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    cur.execute("SELECT raw_headers FROM investigation_cases WHERE case_id = ?", ("CASE-2611-8458",))
    row = cur.fetchone()
    if not row or not row[0]:
        print("CASE-2611-8458 not found or has no raw_headers!")
        return

    raw_headers = row[0]
    print(f"Loaded raw headers for CASE-2611-8458 ({len(raw_headers)} chars)")

    # Re-analyze with updated engine
    analysis = await parse_and_analyze_email(content=None, raw_text=raw_headers)

    primary_infra = analysis.get("primaryInfrastructure")
    hops = analysis.get("infrastructureHops")
    extracted_ips = analysis.get("extractedIps")

    print("\nUpdated Analysis Results:")
    print("Primary Infrastructure:", json.dumps(primary_infra, indent=2))
    print(f"Hops count: {len(hops)}")
    for h in hops:
        print(f"  - {h.get('step')}: IP={h.get('ip')} | Coords={h.get('coordinates')} | Status={h.get('status')}")

    # Ensure coordinates are None for primary infrastructure
    assert primary_infra.get("coordinates") is None, "Primary infrastructure coordinates MUST be None when privacy protected!"
    assert primary_infra.get("privacyProtected") is True, "privacyProtected must be True!"

    # Update database row
    cur.execute("""
        UPDATE investigation_cases
        SET primary_infrastructure = ?,
            infrastructure_hops = ?,
            geo_metadata = ?,
            auth = ?,
            signals = ?,
            timeline = ?
        WHERE case_id = ?
    """, (
        json.dumps(primary_infra),
        json.dumps(hops),
        json.dumps(analysis.get("geoMetadata")),
        json.dumps(analysis.get("auth")),
        json.dumps(analysis.get("signals")),
        json.dumps(analysis.get("timeline")),
        "CASE-2611-8458"
    ))

    conn.commit()
    conn.close()
    print("\nSuccessfully updated CASE-2611-8458 in database!")

if __name__ == "__main__":
    asyncio.run(main())
