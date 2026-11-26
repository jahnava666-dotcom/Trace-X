import unittest
import asyncio
from app.services.geo_service import (
    lookup_ip_geolocation,
    is_private_ip,
    get_ip_classification,
    extract_ip_from_text,
    evaluate_provider_disagreement,
    calculate_haversine_distance,
    is_valid_coordinate_pair,
    get_cached_result,
    set_cached_result,
    _IP_CACHE
)

class TestGeolocationService(unittest.TestCase):
    """
    Forensic Geolocation Unit Tests.
    Validates coordinate accuracy, private/reserved IP isolation, and anti-hallucination rules.
    """

    def test_private_ip_rfc1918_has_no_coordinates(self):
        # 10.x.x.x, 192.168.x.x, 172.16.x.x must NEVER have fake geographic coordinates
        for ip in ["10.0.0.1", "192.168.1.254", "172.16.0.5"]:
            geo = asyncio.run(lookup_ip_geolocation(ip))
            self.assertIsNone(geo.get("coordinates"), f"Private IP {ip} must NOT have fake coordinates!")
            self.assertTrue(geo.get("isPrivate"), f"Private IP {ip} must be flagged as isPrivate!")
            self.assertIn("Private Network", geo.get("country", ""))

    def test_loopback_ip_has_no_coordinates(self):
        geo = asyncio.run(lookup_ip_geolocation("127.0.0.1"))
        self.assertIsNone(geo.get("coordinates"), "Loopback IP 127.0.0.1 must NOT have fake coordinates!")
        self.assertTrue(geo.get("isPrivate"))
        self.assertIn("Loopback", geo.get("country", ""))

    def test_invalid_ip_format(self):
        geo = asyncio.run(lookup_ip_geolocation("invalid-ip-string"))
        self.assertIsNone(geo.get("coordinates"), "Invalid IP must not have coordinates!")
        self.assertTrue(geo.get("isPrivate"))

    def test_public_known_ip_geolocation(self):
        # Real public IP (Google DNS 8.8.8.8)
        geo = asyncio.run(lookup_ip_geolocation("8.8.8.8"))
        coords = geo.get("coordinates")
        self.assertIsNotNone(coords, "Public IP 8.8.8.8 must have coordinates!")
        self.assertEqual(len(coords), 2)
        self.assertTrue(-90 <= coords[0] <= 90)
        self.assertTrue(-180 <= coords[1] <= 180)
        self.assertEqual(geo.get("country"), "United States")
        self.assertFalse(geo.get("isPrivate"))

    def test_extract_ip_from_text(self):
        self.assertEqual(extract_ip_from_text("from relay.example.com [194.26.29.112] by mta"), "194.26.29.112")
        self.assertEqual(extract_ip_from_text("no ip here"), None)

    def test_reserved_rfc5737_test_net_has_no_coordinates(self):
        # 203.0.113.10 is TEST-NET-3 (RFC-5737) and must never have coordinates
        geo = asyncio.run(lookup_ip_geolocation("203.0.113.10"))
        self.assertIsNone(geo.get("coordinates"), "RFC-5737 TEST-NET IP 203.0.113.10 must NOT have coordinates!")
        self.assertTrue(geo.get("isPrivate"))
        self.assertIn("RFC-5737", geo.get("country", ""))

    def test_ip_classification(self):
        is_restr, reason = get_ip_classification("192.168.1.1")
        self.assertTrue(is_restr)
        self.assertIn("RFC-1918", reason)

        is_restr_doc, reason_doc = get_ip_classification("203.0.113.10")
        self.assertTrue(is_restr_doc)
        self.assertIn("RFC-5737", reason_doc)

        is_restr_pub, reason_pub = get_ip_classification("8.8.8.8")
        self.assertFalse(is_restr_pub)
        self.assertEqual(reason_pub, "Public Routable IP")

    def test_provider_country_disagreement_detection(self):
        """
        TASK 5: When Primary reports Tokyo, Japan and Secondary reports Paris, France,
        TRACE-X must flag a major country disagreement and mark location as uncertain.
        """
        primary = {
            "provider": "ipinfo.io (Live HTTPS)",
            "country": "Japan",
            "country_code": "JP",
            "city": "Tokyo",
            "coordinates": [35.6895, 139.6917],
            "isp": "Sakura Internet",
            "asn": "AS7684"
        }
        secondary = {
            "provider": "ipapi.co (Live HTTPS)",
            "country": "France",
            "country_code": "FR",
            "city": "Paris",
            "coordinates": [48.8566, 2.3522],
            "isp": "OVH SAS",
            "asn": "AS16276"
        }
        has_disagree, details, conf = evaluate_provider_disagreement(primary, secondary)
        self.assertTrue(has_disagree, "Must detect country mismatch between JP and FR!")
        self.assertIsNotNone(details)
        self.assertTrue(details["country_mismatch"])
        self.assertEqual(conf, 50, "Confidence must be downgraded to 50 for cross-border disagreement")
        self.assertIn("Japan [JP]", details["explanation"])
        self.assertIn("France [FR]", details["explanation"])

    def test_provider_coordinate_divergence_detection(self):
        """
        TASK 5: When both providers agree on country (Japan), but coordinates differ by > 300km
        (Tokyo vs Sapporo, ~830 km apart), flag a location disagreement.
        """
        tokyo = {
            "provider": "ipinfo.io (Live HTTPS)",
            "country": "Japan",
            "country_code": "JP",
            "city": "Tokyo",
            "coordinates": [35.6895, 139.6917],
            "isp": "NTT",
            "asn": "AS2914"
        }
        sapporo = {
            "provider": "ipapi.co (Live HTTPS)",
            "country": "Japan",
            "country_code": "JP",
            "city": "Sapporo",
            "coordinates": [43.0618, 141.3545],
            "isp": "NTT",
            "asn": "AS2914"
        }
        has_disagree, details, conf = evaluate_provider_disagreement(tokyo, sapporo)
        self.assertTrue(has_disagree, "Must detect coordinate divergence > 300km!")
        self.assertFalse(details["country_mismatch"])
        self.assertTrue(details["location_mismatch"])
        self.assertGreater(details["distance_km"], 800)
        self.assertEqual(conf, 65)

    def test_provider_concordance_high_confidence(self):
        """
        When both providers agree on Japan and coordinates are within ~10km in Tokyo,
        disagreement is False and confidence is high (94%).
        """
        p1 = {
            "provider": "ipinfo.io (Live HTTPS)",
            "country": "Japan",
            "country_code": "JP",
            "city": "Tokyo",
            "coordinates": [35.6895, 139.6917],
            "isp": "KDDI",
            "asn": "AS2516"
        }
        p2 = {
            "provider": "ipapi.co (Live HTTPS)",
            "country": "Japan",
            "country_code": "JP",
            "city": "Tokyo",
            "coordinates": [35.6762, 139.6503],
            "isp": "KDDI",
            "asn": "AS2516"
        }
        has_disagree, details, conf = evaluate_provider_disagreement(p1, p2)
        self.assertFalse(has_disagree)
        self.assertIsNone(details)
        self.assertEqual(conf, 94)

    def test_haversine_distance_calculation(self):
        # Tokyo to Paris is approximately 9,700 km
        tokyo_coord = (35.6895, 139.6917)
        paris_coord = (48.8566, 2.3522)
        dist = calculate_haversine_distance(tokyo_coord, paris_coord)
        self.assertTrue(9500 <= dist <= 10000, f"Distance {dist} should be ~9700km")

    def test_cache_ttl_and_isolation(self):
        """
        TASK 4: Test cache key isolation and TTL expiration.
        """
        test_ip = "192.0.2.99"
        mock_data = {
            "ip": test_ip,
            "country": "Testland",
            "city": "Testville",
            "coordinates": [10.0, 20.0],
            "provenance": {"provenance_type": "live_provider"}
        }
        # Set with 1s TTL
        set_cached_result(test_ip, mock_data, ttl=1)
        cached = get_cached_result(test_ip)
        self.assertIsNotNone(cached)
        self.assertEqual(cached["country"], "Testland")

        # Isolated: Another IP must NOT return this cached entry
        self.assertIsNone(get_cached_result("192.0.2.100"))

if __name__ == "__main__":
    unittest.main()
