import json
import sqlite3
import sys
import os
import asyncio

# Ensure backend directory is in python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.services.email_parser import parse_and_analyze_email

DB_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "tracex.db"))

async def migrate():
    print(f"Connecting to database at: {DB_PATH}")
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT case_id, raw_headers, infrastructure_hops, primary_infrastructure, geo_metadata 
        FROM investigation_cases 
        WHERE case_id = 'CASE-2611-8458'
    """)
    row = cursor.fetchone()

    if not row:
        print("CASE-2611-8458 not found!")
        return

    case_id, raw_headers, hops_str, primary_str, geo_meta_str = row
    print(f"Found {case_id}")
    print(f"Raw headers length: {len(raw_headers or '')}")

    if not raw_headers:
        print("No raw headers found on CASE-2611-8458!")
        return

    # Re-parse raw headers with the updated Email Route Intelligence parser
    print("Re-parsing raw headers with parse_and_analyze_email...")
    result = await parse_and_analyze_email(content=b"", raw_text=raw_headers)

    hops = result.get("infrastructureHops") or result.get("infrastructure_hops") or []
    primary_infra = result.get("primaryInfrastructure") or result.get("primary_infrastructure") or {}
    geo_meta = result.get("geoMetadata") or result.get("geo_metadata") or {}
    server_route = result.get("serverRoute") or result.get("server_route") or {}

    print(f"Extracted {len(hops)} hops:")
    for h in hops:
        print(f"  Hop {h.get('hop_number')}: {h.get('ip')} [{h.get('role_category')}] - {h.get('role_explanation')}")
        print(f"    Coords: {h.get('coordinates')} | isPrivate: {h.get('isPrivate')}")

    print("Primary Infrastructure:")
    print(f"  IP: {primary_infra.get('ip')}")
    print(f"  Coords: {primary_infra.get('coordinates')}")
    print(f"  Privacy: {primary_infra.get('privacyProtected')}")

    # Ensure geo_metadata holds serverRoute
    if "serverRoute" not in geo_meta and server_route:
        geo_meta["serverRoute"] = server_route

    # Update database record
    cursor.execute("""
        UPDATE investigation_cases
        SET infrastructure_hops = ?,
            primary_infrastructure = ?,
            geo_metadata = ?,
            updated_at = datetime('now')
        WHERE case_id = ?
    """, (
        json.dumps(hops),
        json.dumps(primary_infra),
        json.dumps(geo_meta),
        case_id
    ))

    conn.commit()
    print("Successfully updated CASE-2611-8458 in database!")

    # Verify updated record
    cursor.execute("SELECT infrastructure_hops, geo_metadata FROM investigation_cases WHERE case_id = ?", (case_id,))
    v_hops_str, v_geo_str = cursor.fetchone()
    v_hops = json.loads(v_hops_str)
    v_geo = json.loads(v_geo_str)
    print(f"Verification: {len(v_hops)} hops in DB, serverRoute present in geoMetadata: {'serverRoute' in v_geo}")
    print("Done.")

if __name__ == "__main__":
    asyncio.run(migrate())

