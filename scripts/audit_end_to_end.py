import sys
import json
import requests

BASE_URL = "http://127.0.0.1:8000"

def run_audit():
    print("=== TRACE-X END-TO-END AUDIT START ===")
    session = requests.Session()
    
    # 1. Health Check
    print("\n[1] Checking Health...")
    r = session.get(f"{BASE_URL}/api/health")
    assert r.status_code == 200, f"Health check failed: {r.status_code}"
    health = r.json()
    print(f"Health OK: status={health.get('status')}, db={health.get('database')}")

    # 2. Baseline Stats
    print("\n[2] Checking Baseline Dashboard Stats...")
    r = session.get(f"{BASE_URL}/api/cases/stats")
    assert r.status_code == 200, f"Stats failed: {r.status_code}"
    stats_before = r.json()
    print(f"Stats Before: Analyzed={stats_before['analyzedCount']}, Threats={stats_before['threatsCount']}, High={stats_before['highRiskCount']}, Critical={stats_before['criticalCount']}")

    # 3. Analyze Email (Actual RFC-822 test email)
    print("\n[3] Ingesting and Analyzing New Forensic Email...")
    raw_email = (
        "Received: from mail-relay.cyber-threat-feed.com (198.51.100.22) by mx.acme-corp.com with ESMTPS id xyz987;\n"
        "    Thu, 26 Nov 2026 18:40:00 +0000\n"
        "Received: from 10.0.2.15 by mail-relay.cyber-threat-feed.com with HTTP;\n"
        "    Thu, 26 Nov 2026 18:39:55 +0000\n"
        "From: \"Payroll Notification\" <payroll@urgent-salary-update.org>\n"
        "To: victim@acme-corp.com\n"
        "Reply-To: phish-collector@bullet-transit.net\n"
        "Subject: Urgent: Mandatory Direct Deposit Verification for November 2026\n"
        "Date: Thu, 26 Nov 2026 18:39:50 +0000\n"
        "Message-ID: <20261126183950.audit771@urgent-salary-update.org>\n"
        "Authentication-Results: mx.acme-corp.com; spf=fail (IP 198.51.100.22); dkim=fail; dmarc=fail (p=reject)\n"
        "Content-Type: text/plain; charset=utf-8\n"
        "\n"
        "Please review your direct deposit instructions immediately at https://urgent-salary-update.org/login to prevent salary payment disruption within 24 hours.\n"
    )

    r = session.post(
        f"{BASE_URL}/api/analyze-email",
        data={"rawText": raw_email}
    )
    assert r.status_code == 200, f"Analyze email failed: {r.status_code} - {r.text}"
    case_result = r.json()
    new_case_id = case_result["caseId"]
    print(f"Analysis Succeeded: Case ID = {new_case_id}")
    print(f"Verdict: {case_result['verdict']} | Risk Score: {case_result['riskScore']}")
    print(f"Extracted Sender: {case_result['from']}")
    print(f"SPF Status: {case_result['auth']['spf']['status']} | DMARC Status: {case_result['auth']['dmarc']['status']}")

    # 4. Check Stats Incremented
    print("\n[4] Verifying Stats Incremented...")
    r = session.get(f"{BASE_URL}/api/cases/stats")
    assert r.status_code == 200
    stats_after = r.json()
    print(f"Stats After: Analyzed={stats_after['analyzedCount']} (delta = {stats_after['analyzedCount'] - stats_before['analyzedCount']})")
    assert stats_after["analyzedCount"] == stats_before["analyzedCount"] + 1, "Analyzed count did not increment by 1!"

    # 5. Global Search Verification
    print("\n[5] Testing Global Search Across Fields...")
    # Search by Case ID
    r = session.get(f"{BASE_URL}/api/search?q={new_case_id}")
    assert r.status_code == 200
    search_data = r.json()
    assert any(c["caseId"] == new_case_id for c in search_data["cases"]), f"Case {new_case_id} not found by ID search"
    print(f"Search by Case ID ({new_case_id}): PASS (Found {len(search_data['cases'])} case matches)")

    # Search by Sender Email
    r = session.get(f"{BASE_URL}/api/search?q=urgent-salary-update.org")
    assert r.status_code == 200
    search_domain = r.json()
    assert any(c["caseId"] == new_case_id for c in search_domain["cases"]), "Case not found by domain search"
    print(f"Search by Domain (urgent-salary-update.org): PASS")

    # Search by IP
    r = session.get(f"{BASE_URL}/api/search?q=198.51.100.22")
    assert r.status_code == 200
    search_ip = r.json()
    assert search_ip["totalMatches"] > 0, "No matches found for IP 198.51.100.22"
    print(f"Search by IP (198.51.100.22): PASS")

    # 6. Evidence Vault & Integrity Hash
    print("\n[6] Verifying Evidence Vault & Cryptographic Hashes...")
    r = session.get(f"{BASE_URL}/api/evidence?investigation_id={new_case_id}")
    assert r.status_code == 200
    evidence_items = r.json()
    assert len(evidence_items) > 0, f"No evidence stored for case {new_case_id}"
    evidence_item = evidence_items[0]
    expected_hash = evidence_item["sha256_hash"]
    print(f"Evidence Vault: Found item {evidence_item['id']} with SHA-256 = {expected_hash}")

    # Verify SHA-256 verification API endpoint
    r = session.post(
        f"{BASE_URL}/api/evidence/verify",
        json={"evidenceId": evidence_item["id"], "expectedHash": expected_hash}
    )
    assert r.status_code == 200
    verif = r.json()
    assert verif["verified"] == True, f"SHA-256 verification failed: {verif}"
    print(f"SHA-256 Cryptographic Verification: PASS (Verified = {verif['verified']})")

    # Tampered Hash Check
    fake_hash = "0000000000000000000000000000000000000000000000000000000000000000"
    r = session.post(
        f"{BASE_URL}/api/evidence/verify",
        json={"evidenceId": evidence_item["id"], "expectedHash": fake_hash}
    )
    assert r.status_code == 200
    tampered_verif = r.json()
    assert tampered_verif["verified"] == False, "Tampered hash incorrectly marked as verified!"
    print(f"Tampered Hash Rejection: PASS (Verified = False)")

    # 7. Notifications Check
    print("\n[7] Verifying Notifications Telemetry...")
    r = session.get(f"{BASE_URL}/api/notifications")
    assert r.status_code == 200
    notifs = r.json()
    assert len(notifs) > 0
    print(f"Notifications: PASS ({len(notifs)} real alerts retrieved)")

    # 8. Report Generation
    print("\n[8] Testing Forensic Report Generation...")
    r = session.post(
        f"{BASE_URL}/api/reports/generate",
        json={"caseId": new_case_id, "format": "PDF"}
    )
    assert r.status_code == 200
    rep = r.json()
    print(f"Report Generated: ID = {rep.get('reportId')}, Format = {rep.get('format')}")

    # 9. AI Chat Assistant
    print("\n[9] Testing AI Forensic Chat Assistant...")
    r = session.post(
        f"{BASE_URL}/api/chat",
        json={
            "message": "What are the DMARC and SPF results for this case?",
            "conversation_id": f"audit-{new_case_id}",
            "context": {
                "current_page": "results",
                "case_id": new_case_id,
                "case_data": case_result
            }
        }
    )
    assert r.status_code == 200
    chat_resp = r.json()
    assert "response" in chat_resp or "answer" in chat_resp
    print(f"AI Assistant: PASS (Provider = {chat_resp.get('provider')}, Mode = {chat_resp.get('mode')})")

    # 10. Negative Test Cases & Input Validation
    print("\n[10] Testing Negative Validation Cases...")
    # Empty payload
    r = session.post(f"{BASE_URL}/api/analyze-email", data={})
    assert r.status_code == 400 or r.status_code == 422
    print("Negative Test (Empty Email Body): PASS (Correctly rejected)")

    # Non-existent case
    r = session.get(f"{BASE_URL}/api/cases/CASE-NONEXISTENT-9999")
    assert r.status_code == 404
    print("Negative Test (Non-existent Case ID): PASS (HTTP 404)")

    # Invalid status patch
    r = session.patch(f"{BASE_URL}/api/cases/{new_case_id}/status", json={"status": "INVALID_STATUS"})
    assert r.status_code == 400
    print("Negative Test (Invalid Status Enum): PASS (HTTP 400)")

    print("\n=== TRACE-X END-TO-END AUDIT PASSED ALL 10 PHASES ===")

if __name__ == "__main__":
    try:
        run_audit()
    except Exception as e:
        print(f"\nAUDIT FAILED: {e}", file=sys.stderr)
        sys.exit(1)
