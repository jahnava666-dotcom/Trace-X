import os
import sys
import sqlite3
import json

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from app.services.ioc_service import (
    validate_and_classify_iocs,
    generate_stix21_bundle,
    generate_ioc_csv,
    generate_ioc_txt
)

db_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'data', 'tracex.db'))
conn = sqlite3.connect(db_path)
c = conn.cursor()

row = c.execute("""
    SELECT case_id, from_address, subject, verdict, risk_score, iocs, infrastructure_hops, primary_infrastructure, signals 
    FROM investigation_cases 
    WHERE case_id = 'CASE-2611-183867-14DA'
""").fetchone()

if not row:
    print("CASE-2611-183867-14DA not found!")
    sys.exit(1)

case_data = {
    "caseId": row[0],
    "from": row[1],
    "subject": row[2],
    "verdict": row[3],
    "riskScore": row[4],
    "iocs": json.loads(row[5]) if row[5] else {},
    "infrastructureHops": json.loads(row[6]) if row[6] else [],
    "primaryInfrastructure": json.loads(row[7]) if row[7] else {},
    "signals": json.loads(row[8]) if row[8] else []
}

pkg = validate_and_classify_iocs(case_data)
print("--- IOC VALIDATION REPORT FOR CASE-2611-183867-14DA ---")
print("Header:", pkg["header"])
print("Summary:", pkg["summary"])

print("\n--- IP ADDRESSES ---")
for ip in pkg["indicators"]["ips"]:
    print(f"IP: {ip['value']} | Classification: {ip['classification']} | Severity: {ip['severity']} | Reason: {ip['reason']}")
    # Assert rule: 127.0.0.1 must NOT be reported as malicious external IOC
    if ip['value'] == '127.0.0.1':
        assert ip['classification'] != 'Confirmed malicious', "FAIL: 127.0.0.1 was marked malicious!"
        assert ip['classification'] == 'Benign infrastructure', f"FAIL: 127.0.0.1 had unexpected classification {ip['classification']}"
        print(">>> RULE PASSED: 127.0.0.1 is correctly classified as Benign infrastructure!")

print("\n--- DOMAINS ---")
for d in pkg["indicators"]["domains"]:
    print(f"Domain: {d['value']} | Classification: {d['classification']} | Severity: {d['severity']} | Reason: {d['reason']}")
    # Assert rule: gmail.com must NOT automatically become a malicious domain
    if d['value'] == 'gmail.com':
        assert d['classification'] != 'Confirmed malicious', "FAIL: gmail.com was marked malicious!"
        assert d['classification'] == 'Benign infrastructure', f"FAIL: gmail.com had unexpected classification {d['classification']}"
        print(">>> RULE PASSED: gmail.com is correctly classified as Benign infrastructure!")

# Test STIX 2.1
stix = generate_stix21_bundle(pkg)
print("\n--- STIX 2.1 BUNDLE ---")
print("Bundle type:", stix["type"])
print("Objects count:", len(stix["objects"]))
assert stix["type"] == "bundle"
assert all("spec_version" in obj and obj["spec_version"] == "2.1" for obj in stix["objects"] if obj["type"] != "bundle")
print(">>> RULE PASSED: STIX 2.1 bundle structure is valid!")

# Test CSV
csv_text = generate_ioc_csv(pkg)
print("\n--- CSV PREVIEW ---")
print("\n".join(csv_text.strip().split("\n")[:4]))
assert "Indicator Type" in csv_text and "Indicator Value" in csv_text
print(">>> RULE PASSED: CSV generated!")

# Test TXT
txt_text = generate_ioc_txt(pkg)
print("\n--- TXT PREVIEW ---")
print("\n".join(txt_text.strip().split("\n")[:12]))
assert "TRACE-X THREAT INTELLIGENCE" in txt_text
print(">>> RULE PASSED: TXT generated!")

print("\nALL IOC VALIDATION TESTS PASSED CLEANLY FOR CASE-2611-183867-14DA!")

# Test Malicious Case: CASE-1024
row1024 = c.execute("""
    SELECT case_id, from_address, subject, verdict, risk_score, iocs, infrastructure_hops, primary_infrastructure, signals 
    FROM investigation_cases 
    WHERE case_id = 'CASE-1024'
""").fetchone()

if row1024:
    case_1024_data = {
        "caseId": row1024[0],
        "from": row1024[1],
        "subject": row1024[2],
        "verdict": row1024[3],
        "riskScore": row1024[4],
        "iocs": json.loads(row1024[5]) if row1024[5] else {},
        "infrastructureHops": json.loads(row1024[6]) if row1024[6] else [],
        "primaryInfrastructure": json.loads(row1024[7]) if row1024[7] else {},
        "signals": json.loads(row1024[8]) if row1024[8] else []
    }
    pkg_1024 = validate_and_classify_iocs(case_1024_data)
    print("\n--- CASE-1024 (Critical Threat Case) ---")
    print("Classification:", pkg_1024["header"]["classification"])
    print("Summary:", pkg_1024["summary"])
    assert pkg_1024["summary"]["maliciousIpCount"] > 0 or pkg_1024["summary"]["suspiciousDomainCount"] > 0
    assert pkg_1024["header"]["classification"].startswith("TLP:AMBER+STRICT")
    print(">>> RULE PASSED: CASE-1024 is accurately classified as TLP:AMBER+STRICT with malicious indicators identified!")
