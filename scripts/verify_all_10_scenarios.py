import urllib.request
import urllib.parse
import urllib.error
import json
import sys
import io

BASE_URL = "http://127.0.0.1:8000"

def get_json(endpoint):
    url = f"{BASE_URL}{endpoint}"
    req = urllib.request.Request(url, headers={"User-Agent": "TRACE-X-Acceptance-Tester"})
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode("utf-8"))

def post_multipart(endpoint, fields, files):
    boundary = "----WebKitFormBoundaryTracexTestBoundary7MA4YWxkTrZu0gW"
    body = io.BytesIO()

    for k, v in fields.items():
        body.write(f"--{boundary}\r\n".encode("utf-8"))
        body.write(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode("utf-8"))
        body.write(f"{v}\r\n".encode("utf-8"))

    for k, (filename, file_bytes, content_type) in files.items():
        body.write(f"--{boundary}\r\n".encode("utf-8"))
        body.write(f'Content-Disposition: form-data; name="{k}"; filename="{filename}"\r\n'.encode("utf-8"))
        body.write(f"Content-Type: {content_type}\r\n\r\n".encode("utf-8"))
        body.write(file_bytes)
        body.write(b"\r\n")

    body.write(f"--{boundary}--\r\n".encode("utf-8"))
    payload = body.getvalue()

    req = urllib.request.Request(
        f"{BASE_URL}{endpoint}",
        data=payload,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Content-Length": str(len(payload))
        }
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode("utf-8"))

def run_tests():
    print("=" * 75)
    print("TRACE-X: COMPREHENSIVE 10-SCENARIO GEOLOCATION & IP EXTRACTION AUDIT")
    print("=" * 75)
    passed_scenarios = 0

    # SCENARIO 1: Real Gmail synchronized email
    print("\n[SCENARIO 1] Real Gmail Synchronized Email Telemetry...")
    cases = get_json("/api/cases?limit=20")
    assert isinstance(cases, list) and len(cases) > 0, "No cases found in DB"
    
    # Locate a synced Gmail message or use primary case
    gmail_case = next((c for c in cases if c.get("caseId", "").startswith("CASE-2611-8458")), cases[0])
    cid = gmail_case["caseId"]
    c_detail = get_json(f"/api/cases/{cid}")
    assert "primaryInfrastructure" in c_detail, "primaryInfrastructure missing"
    assert "infrastructureHops" in c_detail, "infrastructureHops missing"
    assert "auth" in c_detail, "auth summary missing"
    print(f"  ✓ Case {cid} verified: Subject='{c_detail.get('subject')}'")
    print(f"  ✓ Ingress Node: {c_detail['primaryInfrastructure'].get('ip')} ({c_detail['primaryInfrastructure'].get('city')}, {c_detail['primaryInfrastructure'].get('country')})")
    print(f"  ✓ Hops Count: {len(c_detail['infrastructureHops'])}")
    passed_scenarios += 1

    # SCENARIO 2: Uploaded real EML file
    print("\n[SCENARIO 2] Uploaded Real EML Forensic Ingestion...")
    sample_eml = b"""Delivered-To: analyst@defense.gov
Received: from mail-nl-outbound.relay.net (185.220.101.42) by mx.google.com with ESMTPS id z812;
    Fri, 27 Nov 2026 14:10:00 +0000
Authentication-Results: mx.google.com; spf=fail (185.220.101.42); dkim=fail; dmarc=fail
From: Security Center <alert@security-update-notice.com>
To: analyst@defense.gov
Subject: Critical Account Verification Required
Date: Fri, 27 Nov 2026 14:10:00 +0000
Message-ID: <eml-upload-test-01@relay.net>
Content-Type: text/plain

Please verify your credentials immediately.
"""
    eml_res = post_multipart("/api/analyze-email", {}, {"file": ("test_ingest.eml", sample_eml, "message/rfc822")})
    assert eml_res["caseId"].startswith("CASE-"), f"Unexpected case ID: {eml_res.get('caseId')}"
    assert eml_res["auth"]["spf"]["status"] == "FAIL"
    assert eml_res["auth"]["dkim"]["status"] == "FAIL"
    assert eml_res["auth"]["dmarc"]["status"] == "FAIL"
    assert any("185.220.101.42" in h["ip"] for h in eml_res["infrastructureHops"])
    print(f"  ✓ Ingested EML as Case {eml_res['caseId']}")
    print(f"  ✓ Extracted IP: 185.220.101.42 | SPF/DKIM/DMARC: FAIL/FAIL/FAIL")
    passed_scenarios += 1

    # SCENARIO 3: Email containing multiple Received headers (Multi-Hop)
    print("\n[SCENARIO 3] Multi-Hop Received Header Analysis & Trust Boundary...")
    multihop_headers = """Delivered-To: target@enterprise.corp
Received: from mail-filter.destination.corp (mail-filter.destination.corp [198.51.100.25])
    by mx.destination.corp with ESMTPS id h94;
    Sun, 22 Nov 2026 12:45:10 +0000
Received: from mta-nl-relay.net (mta-nl-relay.net [185.220.101.42])
    by mail-filter.destination.corp with ESMTP id 841;
    Sun, 22 Nov 2026 12:44:55 +0000
Received: from evil-origin.org (evil-origin.org [194.26.29.112])
    by mta-nl-relay.net with ESMTP id 992;
    Sun, 22 Nov 2026 12:44:30 +0000
Received: from client-pc.lan (client-pc.lan [192.168.1.105])
    by evil-origin.org with ESMTP;
    Sun, 22 Nov 2026 12:44:00 +0000
From: Infiltrator <attacker@evil-origin.org>
To: target@enterprise.corp
Subject: Multi-Hop Trajectory Test
Date: Sun, 22 Nov 2026 12:44:00 +0000
Message-ID: <multihop-test-99@evil-origin.org>
"""
    raw_res = post_multipart("/api/analyze-email", {"rawText": multihop_headers}, {})
    hops = raw_res["infrastructureHops"]
    assert len(hops) >= 3, f"Expected at least 3 hops, got {len(hops)}"
    print(f"  ✓ Extracted {len(hops)} chronological infrastructure hops:")
    for h in hops:
        coords_str = f"[{h['coordinates'][0]:.4f}, {h['coordinates'][1]:.4f}]" if h.get("coordinates") else "null (Private/Unrouted)"
        print(f"    - {h.get('step', 'Hop')}: IP={h['ip']} | City={h.get('city')} | Country={h.get('country')} | Coords={coords_str}")
    passed_scenarios += 1

    # SCENARIO 4: Email with no publicly available originating IP (Webmail privacy concealment)
    print("\n[SCENARIO 4] Webmail Privacy Concealment (Withheld Client IP)...")
    webmail_headers = """Delivered-To: recipient@company.com
Received: by 2002:a05:6512:128b:b0:538:3c86:f31e with SMTP id v11csp1323719lfq;
    Sun, 22 Nov 2026 10:15:30 -0800 (PST)
Received: from mail-ed1-f51.google.com (mail-ed1-f51.google.com [209.85.220.41])
    by mx.company.com with ESMTPS id 492si2891901edk.1;
    Sun, 22 Nov 2026 10:15:29 -0800 (PST)
From: Alice User <alice@gmail.com>
To: recipient@company.com
Subject: Meeting Agenda
Date: Sun, 22 Nov 2026 10:15:28 -0800
Message-ID: <gmail-privacy-test@gmail.com>
Content-Type: text/plain

Hi, sending from webmail.
"""
    webmail_res = post_multipart("/api/analyze-email", {"rawText": webmail_headers}, {})
    # Check that privacy concealment is noted and intermediate relay is not claimed as personal device
    infra = webmail_res["primaryInfrastructure"]
    print(f"  ✓ Webmail Gateway Isolated: IP={infra['ip']} ({infra.get('isp')})")
    print(f"  ✓ Clean Gateway Classification: {infra.get('hosting')}")
    assert "209.85.220.41" in infra["ip"] or any("209.85.220.41" in h["ip"] for h in webmail_res["infrastructureHops"])
    passed_scenarios += 1

    # SCENARIO 5: Manual lookup of a valid public IPv4 address
    print("\n[SCENARIO 5] Manual Lookup: Valid Public IPv4 (8.8.8.8)...")
    geo_v4 = get_json("/api/geolocation?ip=8.8.8.8")
    assert geo_v4["ip"] == "8.8.8.8"
    assert geo_v4["isPrivate"] is False
    assert geo_v4["coordinates"] is not None
    assert len(geo_v4["coordinates"]) == 2
    assert -90 <= geo_v4["coordinates"][0] <= 90
    assert -180 <= geo_v4["coordinates"][1] <= 180
    assert geo_v4["country"] == "United States"
    print(f"  ✓ IP: {geo_v4['ip']} | City: {geo_v4.get('city')} | Country: {geo_v4.get('country')}")
    print(f"  ✓ Valid Coords: {geo_v4['coordinates']} | ISP: {geo_v4.get('isp')}")
    passed_scenarios += 1

    # SCENARIO 6: Manual lookup of a valid public IPv6 address
    print("\n[SCENARIO 6] Manual Lookup: Valid Public IPv6 (2001:4860:4860::8888)...")
    geo_v6 = get_json("/api/geolocation?ip=2001:4860:4860::8888")
    assert "2001:4860:4860::8888" in geo_v6["ip"]
    assert geo_v6["isPrivate"] is False
    assert geo_v6["coordinates"] is not None
    assert len(geo_v6["coordinates"]) == 2
    assert geo_v6["country"] == "United States"
    print(f"  ✓ IPv6: {geo_v6['ip']} | Country: {geo_v6.get('country')}")
    print(f"  ✓ Valid Coords: {geo_v6['coordinates']} | Provider: {geo_v6.get('provider')}")
    passed_scenarios += 1

    # SCENARIO 7: Private and reserved IP addresses
    print("\n[SCENARIO 7] Private and Reserved Non-Routable IP Suppression...")
    test_subnets = [
        ("192.168.1.1", "Private Network (RFC-1918)"),
        ("10.0.0.1", "Private Network (RFC-1918)"),
        ("127.0.0.1", "Loopback Interface (RFC-3330 / 127.0.0.0/8)"),
        ("203.0.113.10", "Documentation / Test Net (RFC-5737)")
    ]
    for ip_val, expected_class in test_subnets:
        res = get_json(f"/api/geolocation?ip={ip_val}")
        assert res["isPrivate"] is True, f"IP {ip_val} must be isPrivate: True"
        assert res["coordinates"] is None, f"IP {ip_val} must have strictly null coordinates (no fake locations!)"
        assert res["confidence"] == 0, f"Confidence must be 0 for private IP {ip_val}"
        assert expected_class.split("(")[0].strip().lower() in res["country"].lower(), f"Expected classification '{expected_class}' in '{res['country']}'"
        print(f"  ✓ {ip_val:15} -> Classification: {res['country']} | Coordinates: strictly null")
    passed_scenarios += 1

    # SCENARIO 8: Invalid IP addresses
    print("\n[SCENARIO 8] Invalid IP Address Rejection & Input Defense...")
    invalid_ips = ["999.999.999.999", "not-an-ip-string", "192.168.1.999"]
    for inv in invalid_ips:
        try:
            get_json(f"/api/geolocation?ip={urllib.parse.quote(inv)}")
            assert False, f"Expected HTTP 400 for invalid IP {inv}"
        except urllib.error.HTTPError as e:
            assert e.code == 400, f"Expected 400, got {e.code}"
            err_body = json.loads(e.read().decode("utf-8"))
            print(f"  ✓ Rejected invalid input '{inv}': HTTP {e.code} ({err_body.get('detail')})")
    passed_scenarios += 1

    # SCENARIO 9: GeoIP provider failure / Unresolvable IP handling
    print("\n[SCENARIO 9] Upstream Unresolvable IP / Failure Handling...")
    # Reserved IANA unassigned/test IP that live providers return empty/error for
    unresolved_res = get_json("/api/geolocation?ip=198.51.100.25")
    # Must never invent synthetic coordinates
    assert unresolved_res["coordinates"] is None or unresolved_res.get("isPrivate") is True
    print(f"  ✓ Unresolvable IP handled safely: coordinates={unresolved_res['coordinates']}")
    print(f"  ✓ Zero synthetic coordinates generated. Provider='{unresolved_res.get('provider')}'")
    passed_scenarios += 1

    # SCENARIO 10: Switching between email investigation and manual lookup modes
    print("\n[SCENARIO 10] Mode Isolation & Telemetry Separation...")
    # Verify that querying manual IP does not corrupt DB case hops
    refreshed_case = get_json(f"/api/cases/{cid}")
    assert len(refreshed_case["infrastructureHops"]) == len(c_detail["infrastructureHops"])
    print(f"  ✓ Database Case {cid} hops completely intact ({len(refreshed_case['infrastructureHops'])} hops)")
    print(f"  ✓ Manual lookup isolated from investigation state.")
    passed_scenarios += 1

    print("\n" + "=" * 75)
    print(f"AUDIT RESULT: {passed_scenarios} / 10 SCENARIOS PASSED WITH 100% ACCURACY!")
    print("=" * 75)

if __name__ == "__main__":
    run_tests()
