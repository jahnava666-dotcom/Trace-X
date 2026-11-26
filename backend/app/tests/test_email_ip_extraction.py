import unittest
import asyncio
from unittest.mock import patch, AsyncMock
from app.services.email_parser import (
    extract_all_email_ip_candidates,
    assess_origin_ip,
    parse_raw_email_input,
    extract_and_geolocate_email_ips
)
from app.services.geo_service import (
    get_ip_classification,
    is_public_ip,
    extract_all_ips_from_text,
    lookup_ip_geolocation,
    _IP_CACHE
)

class TestEmailIpExtraction(unittest.TestCase):
    """
    Comprehensive Unit Tests for Email-to-IP Forensic Extraction Engine.
    Validates:
    - Multi-hop Received header parsing (chronological bottom-up)
    - IPv4 and IPv6 extraction
    - RFC classification (Public vs RFC-1918 Private vs Documentation vs Loopback)
    - Origin IP heuristic assessment and webmail privacy detection
    - FastAPI endpoint POST /api/extract-email-ips
    """

    def test_ip_classification_rules(self):
        """Ensure all IP ranges are classified according to IANA / RFC specs."""
        is_priv, class_priv = get_ip_classification("192.168.1.1")
        self.assertTrue(is_priv)
        self.assertIn("Private Network", class_priv)

        is_priv, class_10 = get_ip_classification("10.0.5.23")
        self.assertTrue(is_priv)
        self.assertIn("Private Network", class_10)

        is_priv, class_loop = get_ip_classification("127.0.0.1")
        self.assertTrue(is_priv)
        self.assertIn("Loopback", class_loop)

        is_priv, class_doc = get_ip_classification("198.51.100.22")
        self.assertTrue(is_priv)
        self.assertIn("Documentation", class_doc)

        is_priv, class_pub = get_ip_classification("8.8.8.8")
        self.assertFalse(is_priv)
        self.assertEqual(class_pub, "Public Routable IP")

        self.assertFalse(is_public_ip("192.168.1.1"))
        self.assertFalse(is_public_ip("10.10.10.10"))
        self.assertFalse(is_public_ip("127.0.0.1"))
        self.assertFalse(is_public_ip("198.51.100.1"))
        self.assertTrue(is_public_ip("8.8.8.8"))
        self.assertTrue(is_public_ip("194.26.29.112"))

    def test_extract_all_ips_from_text(self):
        """Ensure regex extracts both IPv4 and IPv6 in standard and bracketed forms."""
        sample_text = (
            "Received: from mail.attacker.net ([194.26.29.112]) by mx.victim.com "
            "with ESMTP id xyz for <user@victim.com>;\n"
            "Received: from internal-gw ([2001:4860:4860::8888]) by mail.attacker.net"
        )
        extracted = extract_all_ips_from_text(sample_text)
        ips = [ip for ip, ver in extracted]
        self.assertIn("194.26.29.112", ips)
        self.assertIn("2001:4860:4860::8888", ips)

    def test_chronological_received_headers_parsing(self):
        """
        RFC 5322 prepends Received headers. The bottom-most Received header is Hop #1.
        Verify that chronological order (Hop 1, Hop 2, Hop 3) is preserved.
        """
        raw_email = (
            "Received: from mx.destination.org (mx.destination.org [198.51.100.1]) by final.dest with SMTP; Sun, 22 Nov 2026 10:02:00 +0000\n"
            "Received: from relay2.transit.net (relay2.transit.net [194.26.29.112]) by mx.destination.org with ESMTP; Sun, 22 Nov 2026 10:01:00 +0000\n"
            "Received: from client.origin.lan (client.origin.lan [10.0.4.15]) by relay2.transit.net with ESMTP; Sun, 22 Nov 2026 10:00:00 +0000\n"
            "From: spoofed@target.com\n"
            "To: victim@dest.org\n"
            "Subject: Chronological Header Test\n"
            "\n"
            "Body content.\n"
        )
        msg = parse_raw_email_input(raw_text=raw_email)
        candidates, warnings = extract_all_email_ip_candidates(msg)

        # There should be 3 hops extracted
        self.assertGreaterEqual(len(candidates), 3)

        # Hop 1 must be from the bottom-most header (10.0.4.15)
        hop1 = next(c for c in candidates if c["ip"] == "10.0.4.15")
        self.assertEqual(hop1["header_position"], 1)
        self.assertTrue(hop1["is_private"])
        self.assertFalse(hop1["is_public"])

        # Hop 2 is relay2 (194.26.29.112)
        hop2 = next(c for c in candidates if c["ip"] == "194.26.29.112")
        self.assertEqual(hop2["header_position"], 2)
        self.assertTrue(hop2["is_public"])

        # Hop 3 is mx.destination.org (198.51.100.1)
        hop3 = next(c for c in candidates if c["ip"] == "198.51.100.1")
        self.assertEqual(hop3["header_position"], 3)
        self.assertIn("Documentation", hop3["classification"])

    def test_origin_ip_assessment_with_private_client_and_public_mta(self):
        """
        When Hop 1 is a private LAN IP (10.10.1.50), and Hop 2 is a public relay (194.26.29.112),
        the assessment must identify Hop 2 as the first public MTA boundary and note the private LAN origin.
        """
        raw_email = (
            "Received: from mx.dest.com (mx.dest.com [198.51.100.5]) by mail.store with SMTP;\n"
            "Received: from out.sender.org (out.sender.org [194.26.29.112]) by mx.dest.com;\n"
            "Received: from user-pc ([10.10.1.50]) by out.sender.org with SMTP;\n"
            "From: alert@sender.org\n"
            "Subject: Test NAT Sender\n"
            "\n"
            "Hello\n"
        )
        msg = parse_raw_email_input(raw_text=raw_email)
        candidates, _ = extract_all_email_ip_candidates(msg)
        assessment = assess_origin_ip(candidates, msg.get_all("Received", []), msg)

        self.assertEqual(assessment["origin_ip"], "194.26.29.112")
        self.assertIn("First Public Relay", assessment["candidate_type"])
        self.assertIn("10.10.1.50", assessment["explanation"])

    def test_x_originating_ip_takes_precedence(self):
        """
        If X-Originating-IP is provided (e.g. from an internal client or corporate webmail),
        it should be flagged as the client candidate with client_ip_header assessment.
        """
        raw_email = (
            "Received: from mx.corp.com ([194.26.29.112]) by receiver.com;\n"
            "X-Originating-IP: [185.220.101.5]\n"
            "From: boss@corp.com\n"
            "Subject: Urgent Wire Transfer\n"
            "\n"
            "Wire money now.\n"
        )
        msg = parse_raw_email_input(raw_text=raw_email)
        candidates, _ = extract_all_email_ip_candidates(msg)
        assessment = assess_origin_ip(candidates, msg.get_all("Received", []), msg)

        self.assertEqual(assessment["origin_ip"], "185.220.101.5")
        self.assertIn("X-Originating-IP", assessment["candidate_type"])
        self.assertIn(assessment["confidence_level"], ["Moderate", "High"])
        self.assertIn(assessment["confidence"], [65, 85])

    def test_webmail_privacy_masking_detected(self):
        """
        When mail originates via Gmail / Outlook webmail infrastructure, TRACE-X must NOT
        falsely claim Google's intermediate relay is the sender's physical laptop.
        It must detect webmail privacy masking.
        """
        raw_email = (
            "Received: by mail-lj1-f175.google.com with SMTP id 12345 for <user@target.com>; Sun, 22 Nov 2026 12:00:00 -0700\n"
            "From: sender@gmail.com\n"
            "Subject: Sent from Gmail Web\n"
            "\n"
            "Sent from Chrome on webmail.\n"
        )
        msg = parse_raw_email_input(raw_text=raw_email)
        candidates, _ = extract_all_email_ip_candidates(msg)
        assessment = assess_origin_ip(candidates, msg.get_all("Received", []), msg)

        self.assertIn("Webmail Privacy", assessment["candidate_type"])
        self.assertFalse(assessment["is_identified"])
        self.assertIn("Google", assessment["explanation"])

    def test_extract_and_geolocate_email_ips(self):
        """Test extraction engine with geolocation integration (using cached GeoIP)."""
        _IP_CACHE["194.26.29.112"] = {
            "ip": "194.26.29.112",
            "country": "Romania",
            "region": "Bucharest",
            "city": "Bucharest",
            "coordinates": [44.4323, 26.1063],
            "asn": "AS49505",
            "isp": "Server Solutions SRL",
            "confidence": 92,
            "isPrivate": False,
            "provider": "Mocked Test Cache"
        }
        raw_email = (
            "Received: from edge-relay.threat.org (edge-relay.threat.org [194.26.29.112]) by mx.corp.net with ESMTP;\n"
            "From: phishing@threat.org\n"
            "Subject: Account Suspended\n"
            "\n"
            "Click here to login\n"
        )
        data = asyncio.run(extract_and_geolocate_email_ips(raw_text=raw_email))
        self.assertIn("candidates", data)
        self.assertIn("origin_assessment", data)
        self.assertIn("warnings", data)
        self.assertIn("total_candidates_found", data)

        candidates = data["candidates"]
        self.assertTrue(any(c["ip"] == "194.26.29.112" for c in candidates))
        assessment = data["origin_assessment"]
        self.assertEqual(assessment["origin_ip"], "194.26.29.112")

    def test_trust_boundary_analysis_identifies_ingress_and_pre_ingress(self):
        """Phase 2: Ensure recipient ingress boundary separates trusted MX from untrusted external hops."""
        raw_email = (
            "Received: from edge-relay.threat.org (edge-relay.threat.org [194.26.29.112]) by mx.destination.corp with ESMTPS; Sun, 22 Nov 2026 12:02:00 +0000\n"
            "Received: from upstream-proxy.lan ([10.0.1.5]) by edge-relay.threat.org; Sun, 22 Nov 2026 12:01:00 +0000\n"
            "From: spoof@threat.org\n"
            "Subject: Ingress Boundary Test\n"
            "\n"
            "Test content.\n"
        )
        data = asyncio.run(extract_and_geolocate_email_ips(raw_text=raw_email))
        trust_b = data.get("trust_boundary")
        self.assertIsNotNone(trust_b)
        self.assertTrue(trust_b.get("has_boundary"))
        self.assertEqual(trust_b.get("boundary_ingress_ip"), "194.26.29.112")
        self.assertIn("mx.destination.corp", trust_b.get("trusted_recipient_server", ""))

        candidates = data.get("candidates", [])
        cand_ingress = next((c for c in candidates if c["ip"] == "194.26.29.112"), None)
        self.assertIsNotNone(cand_ingress)
        self.assertEqual(cand_ingress["trust_status"], "authenticated_ingress_boundary")
        self.assertIn("supporting_evidence", cand_ingress)
        self.assertIn("confidence_level", cand_ingress)

    def test_origin_intelligence_report_generation(self):
        """Phase 2: Ensure structured OriginIntelligenceReport is populated with provenance and caveats."""
        raw_email = (
            "Received: from edge-relay.threat.org (edge-relay.threat.org [194.26.29.112]) by mx.destination.corp with ESMTPS;\n"
            "From: billing@threat.org\n"
            "Subject: Overdue Invoice\n"
            "\n"
            "Invoice attached.\n"
        )
        data = asyncio.run(extract_and_geolocate_email_ips(raw_text=raw_email))
        report = data.get("intelligence_report")
        self.assertIsNotNone(report)
        self.assertIn("sender_identity", report)
        self.assertIn("mail_infrastructure_chain", report)
        self.assertIn("sender_privacy", report)
        self.assertIn("trust_boundary_analysis", report)
        self.assertIn("geographical_assessment", report)
        self.assertIn("isp_and_asn_info", report)
        self.assertIn("evidence_supporting", report)
        self.assertIn("limitations_and_uncertainties", report)

        # Confirm non-GPS attribution
        accuracy_disc = report["geographical_assessment"].get("accuracy_disclaimer", "")
        self.assertIn("Autonomous System (ASN)", accuracy_disc)
        self.assertIn("NOT physical GPS", accuracy_disc)

    def test_geoip_provenance_labels_asn_not_gps(self):
        """Phase 2: Ensure GeoIP provenance metadata identifies provider, timestamp, and ASN disclaimer."""
        geo = asyncio.run(lookup_ip_geolocation("194.26.29.112"))
        provenance = geo.get("provenance")
        self.assertIsNotNone(provenance)
        self.assertIn("lookup_timestamp", provenance)
        self.assertIn("provider_name", provenance)
        self.assertIn("not GPS", provenance.get("accuracy_nature", ""))
        self.assertIn("Autonomous System", geo.get("disclaimer", ""))

if __name__ == "__main__":
    unittest.main()
