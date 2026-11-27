import re
import math
import time
import ipaddress
import asyncio
import httpx
from datetime import datetime, timezone
from typing import Dict, Any, Tuple, Optional, List
from ..core.security import GEOLOCATION_DISCLAIMER

# Strict Curated CIDR Database (Used ONLY when live upstream providers are unavailable)
# Uses exact ipaddress.ip_network containment — NEVER naive string prefix matching.
CURATED_CIDR_RANGES = [
    (ipaddress.ip_network("185.220.101.0/24"), {
        "country": "Netherlands", "country_code": "NL", "region": "North Holland", "city": "Amsterdam",
        "asn": "AS208294 (Relay B.V.)", "isp": "Bulletproof VPS Transit", "coords": [52.3676, 4.9041],
        "hosting": "Bulletproof VPS", "status": "malicious"
    }),
    (ipaddress.ip_network("109.201.133.0/24"), {
        "country": "Romania", "country_code": "RO", "region": "Bucharest", "city": "Bucharest",
        "asn": "AS208598 (Host Sailor Ltd)", "isp": "HostSailor Dedicated", "coords": [44.4268, 26.1025],
        "hosting": "MTA", "status": "suspicious"
    }),
    (ipaddress.ip_network("194.26.29.0/24"), {
        "country": "Germany", "country_code": "DE", "region": "Hesse", "city": "Frankfurt",
        "asn": "AS51167 (Contabo GmbH)", "isp": "Contabo Cloud VPS", "coords": [50.1109, 8.6821],
        "hosting": "VPS", "status": "suspicious"
    }),
    (ipaddress.ip_network("104.16.0.0/12"), {
        "country": "United States", "country_code": "US", "region": "California", "city": "San Francisco",
        "asn": "AS13335 (Cloudflare Inc.)", "isp": "Cloudflare Global Edge", "coords": [37.7749, -122.4194],
        "hosting": "Cloud", "status": "clean"
    }),
    (ipaddress.ip_network("142.250.0.0/15"), {
        "country": "United States", "country_code": "US", "region": "California", "city": "Mountain View",
        "asn": "AS15169 (Google LLC)", "isp": "Google Cloud / Workspace", "coords": [37.3861, -122.0839],
        "hosting": "Enterprise Mail Gateway", "status": "clean"
    }),
]

# Legacy KNOWN_RANGES list preserved for backward compatibility with external test imports
KNOWN_RANGES = [
    ("185.220.101.", {"country": "Netherlands", "region": "North Holland", "city": "Amsterdam", "asn": "AS208294 (Relay B.V.)", "isp": "Bulletproof VPS Transit", "coords": (52.3676, 4.9041), "hosting": "Bulletproof VPS", "status": "malicious"}),
    ("109.201.133.", {"country": "Romania", "region": "Bucharest", "city": "Bucharest", "asn": "AS208598 (Host Sailor Ltd)", "isp": "HostSailor Dedicated", "coords": (44.4268, 26.1025), "hosting": "MTA", "status": "suspicious"}),
    ("194.26.29.", {"country": "Germany", "region": "Hesse", "city": "Frankfurt", "asn": "AS51167 (Contabo GmbH)", "isp": "Contabo Cloud VPS", "coords": (50.1109, 8.6821), "hosting": "VPS", "status": "suspicious"}),
]

COUNTRY_NAMES = {
    "US": "United States", "GB": "United Kingdom", "DE": "Germany", "AU": "Australia",
    "RO": "Romania", "NL": "Netherlands", "FR": "France", "CA": "Canada",
    "JP": "Japan", "IN": "India", "SG": "Singapore", "CH": "Switzerland",
    "SE": "Sweden", "ES": "Spain", "IT": "Italy", "BR": "Brazil", "IE": "Ireland",
    "KR": "South Korea", "TW": "Taiwan", "HK": "Hong Kong", "CN": "China"
}

# In-memory IP cache with TTL expiration
# Keys are normalized IP strings
_IP_CACHE: Dict[str, Any] = {}
CACHE_TTL_SUCCESS = 3600    # 1 hour TTL for verified live results
CACHE_TTL_DISPUTED = 1800   # 30 mins TTL for disputed results

def calculate_haversine_distance(coord1: Tuple[float, float], coord2: Tuple[float, float]) -> float:
    """Calculate distance in kilometers between two (latitude, longitude) coordinates."""
    lat1, lon1 = coord1
    lat2, lon2 = coord2
    R = 6371.0  # Earth radius in kilometers
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = math.sin(dlat / 2)**2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2)**2
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    return round(R * c, 2)

def is_valid_coordinate_pair(coords: Any) -> bool:
    """Validate that coordinates are valid non-zero latitude and longitude."""
    if not isinstance(coords, (list, tuple)) or len(coords) < 2:
        return False
    lat, lon = coords[0], coords[1]
    if not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
        return False
    if lat == 0.0 and lon == 0.0:
        return False
    return -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0

def get_ip_classification(ip_str: str) -> Tuple[bool, str]:
    """
    Check if an IP string is private, loopback, multicast, link-local, documentation, or reserved.
    Returns (is_restricted, classification_reason).
    """
    try:
        ip = ipaddress.ip_address(ip_str.strip().strip("[]"))
        if ip.is_loopback:
            return True, "Loopback Interface (RFC-3330 / 127.0.0.0/8)"
        # Check RFC-5737 Documentation ranges first (TEST-NET-1, TEST-NET-2, TEST-NET-3)
        if (ip in ipaddress.ip_network("192.0.2.0/24") or 
            ip in ipaddress.ip_network("198.51.100.0/24") or 
            ip in ipaddress.ip_network("203.0.113.0/24")):
            return True, "Documentation / Test Net (RFC-5737)"
        if (ip in ipaddress.ip_network("10.0.0.0/8") or 
            ip in ipaddress.ip_network("172.16.0.0/12") or 
            ip in ipaddress.ip_network("192.168.0.0/16")):
            return True, "Private Network (RFC-1918)"
        if ip.is_link_local:
            return True, "Link-Local Subnet (RFC-3927 / 169.254.0.0/16)"
        if ip.is_multicast:
            return True, "Multicast Address Space (RFC-5771)"
        if ip.is_reserved:
            return True, "IETF Reserved Address Space"
        if not ip.is_global or ip.is_private:
            return True, "Special-Use Non-Routable IP (RFC-6890)"
        return False, "Public Routable IP"
    except ValueError:
        return True, "Invalid IP Address Format"

def is_private_ip(ip_str: str) -> bool:
    """Check if an IP string is private, loopback, or invalid."""
    is_restricted, _ = get_ip_classification(ip_str)
    return is_restricted

def is_public_ip(ip_str: str) -> bool:
    """Check if an IP string is a globally routable public IP."""
    is_restricted, _ = get_ip_classification(ip_str)
    return not is_restricted

def extract_all_ips_from_text(text: str) -> List[Tuple[str, str]]:
    """
    Extract all distinct valid IPv4 and IPv6 addresses from a string in order of occurrence.
    Returns list of (ip_string, 'IPv4' | 'IPv6').
    """
    results: List[Tuple[str, str]] = []
    seen = set()

    # Normalize common wrappers like [IPv6:...] or ipv6:...
    normalized = text.replace("IPv6:", "").replace("ipv6:", "")

    # 1. IPv4 extraction
    for match in re.finditer(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b", normalized):
        cand = match.group(0).strip()
        if cand not in seen:
            try:
                ipaddress.IPv4Address(cand)
                results.append((cand, "IPv4"))
                seen.add(cand)
            except ValueError:
                pass

    # 2. IPv6 extraction from brackets, client-ip=, or standard/compressed colon patterns
    v6_candidates = re.findall(r"\[([0-9a-fA-F:]+)\]|client-ip=([0-9a-fA-F:]+)|\b([0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){1,7})\b", normalized)
    for token_tuple in v6_candidates:
        cand = next((t for t in token_tuple if t), "").strip()
        if ":" in cand and cand not in seen:
            try:
                ip_obj = ipaddress.IPv6Address(cand)
                results.append((str(ip_obj), "IPv6"))
                seen.add(cand)
            except ValueError:
                pass

    return results

def extract_ip_from_text(text: str) -> Optional[str]:
    """Extract first valid IPv4 or IPv6 address from string or validate direct IP input."""
    if not text:
        return None
    raw = text.strip().strip("[]'\"")
    # 1. Direct validation of pure IP address input
    try:
        ip_obj = ipaddress.ip_address(raw)
        return str(ip_obj)
    except ValueError:
        pass

    # 2. Extract IPv4 from text
    match_v4 = re.search(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", text)
    if match_v4:
        cand = match_v4.group(0)
        try:
            ipaddress.IPv4Address(cand)
            return cand
        except ValueError:
            pass

    # 3. Extract IPv6 from text
    all_ips = extract_all_ips_from_text(text)
    if all_ips:
        return all_ips[0][0]

    return None

def get_cached_result(ip_normalized: str) -> Optional[Dict[str, Any]]:
    """Retrieve non-expired result from cache."""
    if ip_normalized not in _IP_CACHE:
        return None
    entry = _IP_CACHE[ip_normalized]
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Structured cache wrapper with expiration
    if isinstance(entry, dict) and "cached_data" in entry and "expires_at" in entry:
        if time.time() < entry["expires_at"]:
            result = dict(entry["cached_data"])
            result["provenance"] = {
                "provenance_type": "cache",
                "provider_name": result.get("provider", "In-Memory Forensic Cache"),
                "lookup_timestamp": result.get("lookupTimestamp", now_utc),
                "is_live": False,
                "is_curated": "Curated" in result.get("provider", ""),
                "is_cached": True,
                "accuracy_nature": "Autonomous System (ASN) edge network routing; not GPS coordinates"
            }
            return result
        else:
            # Stale entry expired
            _IP_CACHE.pop(ip_normalized, None)
            return None

    # Direct dict fallback (supports test fixtures mocking _IP_CACHE)
    if isinstance(entry, dict) and "ip" in entry:
        result = dict(entry)
        if "disclaimer" not in result or not result["disclaimer"]:
            result["disclaimer"] = "IP geolocation reflects Autonomous System (ASN) edge network routing, NOT physical GPS coordinates of an individual device."
        result["provenance"] = {
            "provenance_type": "cache",
            "provider_name": result.get("provider", "In-Memory Forensic Cache"),
            "lookup_timestamp": result.get("lookupTimestamp", now_utc),
            "is_live": False,
            "is_curated": "Curated" in result.get("provider", ""),
            "is_cached": True,
            "accuracy_nature": "Autonomous System (ASN) edge network routing; not GPS coordinates"
        }
        return result

    return None

def set_cached_result(ip_normalized: str, data: Dict[str, Any], ttl: int = CACHE_TTL_SUCCESS) -> None:
    """Store resolved IP with explicit TTL. Never cache failed lookups as permanent successes."""
    if not data or data.get("provenance", {}).get("provenance_type") == "unresolved_offline":
        return
    _IP_CACHE[ip_normalized] = {
        "cached_data": data,
        "expires_at": time.time() + ttl,
        "ip": ip_normalized
    }

async def query_ipinfo(ip_clean: str) -> Optional[Dict[str, Any]]:
    """Query Primary Provider: IPinfo HTTPS API."""
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(2.5, connect=1.2)) as client:
            resp = await client.get(
                f"https://ipinfo.io/{ip_clean}/json",
                headers={"User-Agent": "TRACE-X-Forensic-Platform/2.0"}
            )
            if resp.status_code == 200:
                data = resp.json()
                # Validation Requirement: Ensure returned IP matches requested IP
                returned_ip = data.get("ip", "").strip()
                if returned_ip and returned_ip != ip_clean:
                    return None
                if not data.get("error"):
                    loc = data.get("loc")
                    coords = None
                    if loc and "," in loc:
                        parts = loc.split(",")
                        try:
                            lat = float(parts[0].strip())
                            lon = float(parts[1].strip())
                            if is_valid_coordinate_pair([lat, lon]):
                                coords = [lat, lon]
                        except ValueError:
                            pass

                    country_code = (data.get("country") or "").upper()
                    country_name = COUNTRY_NAMES.get(country_code, country_code or "Unknown Country")
                    org_str = data.get("org") or "Unknown Organization"

                    return {
                        "ip": ip_clean,
                        "country": country_name,
                        "country_code": country_code,
                        "region": data.get("region") or "Unknown Region",
                        "city": data.get("city") or "Unknown City",
                        "asn": org_str,
                        "isp": org_str,
                        "hostingType": "Cloud" if data.get("anycast") else "ISP Infrastructure",
                        "coordinates": coords,
                        "status": "clean",
                        "confidence": 92 if coords else 20,
                        "isPrivate": False,
                        "provider": "ipinfo.io (Live HTTPS)"
                    }
    except Exception:
        pass
    return None

async def query_ipapi(ip_clean: str) -> Optional[Dict[str, Any]]:
    """Query Secondary Provider: ipapi.co HTTPS API."""
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(2.5, connect=1.2)) as client:
            resp = await client.get(
                f"https://ipapi.co/{ip_clean}/json/",
                headers={"User-Agent": "TRACE-X-Forensic-Platform/2.0"}
            )
            if resp.status_code == 200:
                data = resp.json()
                # Check for rate limiting or provider error
                if data.get("error") or data.get("reason") == "RateLimited":
                    return None
                # Validation Requirement: Ensure returned IP matches requested IP
                returned_ip = data.get("ip", "").strip()
                if returned_ip and returned_ip != ip_clean:
                    return None

                lat = data.get("latitude")
                lon = data.get("longitude")
                coords = None
                if lat is not None and lon is not None:
                    try:
                        c_pair = [float(lat), float(lon)]
                        if is_valid_coordinate_pair(c_pair):
                            coords = c_pair
                    except ValueError:
                        pass

                country_code = (data.get("country_code") or data.get("country") or "").upper()
                country_name = data.get("country_name") or COUNTRY_NAMES.get(country_code, country_code or "Unknown Country")
                org_str = data.get("org") or data.get("asn") or "Unknown Organization"
                asn_val = data.get("asn")
                full_asn = f"{asn_val} ({org_str})" if asn_val and asn_val not in org_str else org_str

                return {
                    "ip": ip_clean,
                    "country": country_name,
                    "country_code": country_code,
                    "region": data.get("region") or "Unknown Region",
                    "city": data.get("city") or "Unknown City",
                    "asn": full_asn,
                    "isp": org_str,
                    "hostingType": "Cloud / Hosting" if "cloud" in org_str.lower() or "google" in org_str.lower() else "ISP Infrastructure",
                    "coordinates": coords,
                    "status": "clean",
                    "confidence": 90 if coords else 25,
                    "isPrivate": False,
                    "provider": "ipapi.co (Live HTTPS)"
                }
    except Exception:
        pass
    return None

def evaluate_provider_disagreement(primary: Dict[str, Any], secondary: Dict[str, Any]) -> Tuple[bool, Optional[Dict[str, Any]], int]:
    """
    Compare primary (ipinfo) and secondary (ipapi) provider findings.
    Flags major country disagreements or substantial geographic coordinate divergence.
    Never averages coordinates across discordant cities or countries.
    """
    country_mismatch = False
    location_mismatch = False
    distance_km = None
    explanation_parts = []

    c1 = (primary.get("country_code") or "").upper()
    c2 = (secondary.get("country_code") or "").upper()
    if c1 and c2 and c1 != c2:
        country_mismatch = True
        explanation_parts.append(
            f"Major Country Disagreement: {primary['provider']} reports {primary['country']} [{c1}], but {secondary['provider']} reports {secondary['country']} [{c2}]."
        )

    coords1 = primary.get("coordinates")
    coords2 = secondary.get("coordinates")
    if is_valid_coordinate_pair(coords1) and is_valid_coordinate_pair(coords2):
        distance_km = calculate_haversine_distance(coords1, coords2)
        if distance_km > 300.0:
            location_mismatch = True
            explanation_parts.append(
                f"Substantial Coordinate Divergence: Providers differ by {distance_km:,.1f} km ({primary.get('city', 'Unknown')} vs {secondary.get('city', 'Unknown')})."
            )

    has_disagreement = country_mismatch or location_mismatch

    if country_mismatch:
        adjusted_confidence = 50  # Marked uncertain due to cross-border disagreement
    elif location_mismatch:
        adjusted_confidence = 65  # Reduced confidence due to substantial inter-city divergence
    else:
        adjusted_confidence = 94  # High confidence: Corroborated by independent providers

    details = None
    if has_disagreement:
        details = {
            "country_mismatch": country_mismatch,
            "location_mismatch": location_mismatch,
            "distance_km": distance_km,
            "primary_result": {
                "provider": primary["provider"],
                "country": primary["country"],
                "country_code": c1,
                "city": primary.get("city", "Unknown"),
                "coordinates": coords1,
                "isp": primary.get("isp"),
                "asn": primary.get("asn")
            },
            "secondary_result": {
                "provider": secondary["provider"],
                "country": secondary["country"],
                "country_code": c2,
                "city": secondary.get("city", "Unknown"),
                "coordinates": coords2,
                "isp": secondary.get("isp"),
                "asn": secondary.get("asn")
            },
            "explanation": " ".join(explanation_parts) + " Location marked as disputed between independent GeoIP registries."
        }

    return has_disagreement, details, adjusted_confidence

async def lookup_ip_geolocation(ip_str: str) -> Dict[str, Any]:
    """
    Look up IP geolocation with prioritized live provider strategy, disagreement detection,
    and fallback to strictly validated CIDR database.
    Never invents coordinates for private, reserved, or unresolvable IP addresses.
    Always includes confidence and forensic legal disclaimer.
    """
    ip_clean = ip_str.strip().strip("[]")
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # 1. Handle private, loopback, reserved, documentation, or invalid IP
    is_restricted, classification = get_ip_classification(ip_clean)
    if is_restricted:
        return {
            "ip": ip_clean,
            "requested_ip": ip_clean,
            "resolved_ip": ip_clean,
            "country": classification,
            "country_code": "RFC",
            "region": "Non-Routable Subnet",
            "city": "Internal Routing",
            "asn": "Private Network (No Public BGP)",
            "isp": "Local Relay / Private Subnet",
            "hostingType": "Internal Relay",
            "coordinates": None,  # NEVER invent coordinates for private or reserved IPs
            "status": "clean",
            "confidence": 0,
            "isPrivate": True,
            "isSimulated": False,
            "provider": "IETF RFC Specification",
            "lookupTimestamp": now_utc,
            "has_provider_disagreement": False,
            "disagreement_details": None,
            "disclaimer": "IP geolocation reflects Autonomous System (ASN) edge network routing, NOT physical GPS coordinates of an individual device.",
            "note": f"{classification}: This IP address cannot be geolocated on public maps.",
            "provenance": {
                "provenance_type": "non_routable_rfc",
                "provider_name": "IETF RFC Specification",
                "lookup_timestamp": now_utc,
                "is_live": False,
                "is_curated": False,
                "is_cached": False,
                "accuracy_nature": "Non-routable RFC subnet; zero geographic coordinates"
            }
        }

    # 2. Check in-memory TTL cache
    cached = get_cached_result(ip_clean)
    if cached is not None:
        return cached

    # 3. Live Providers: Query Primary (ipinfo.io) and Secondary (ipapi.co)
    primary_task = asyncio.create_task(query_ipinfo(ip_clean))
    secondary_task = asyncio.create_task(query_ipapi(ip_clean))
    primary_res, secondary_res = await asyncio.gather(primary_task, secondary_task, return_exceptions=True)

    if isinstance(primary_res, Exception):
        primary_res = None
    if isinstance(secondary_res, Exception):
        secondary_res = None

    # Case A: Both primary and secondary returned live responses -> Compare & detect disagreement
    if primary_res is not None and secondary_res is not None:
        has_disagreement, details, conf = evaluate_provider_disagreement(primary_res, secondary_res)
        geo_data = {
            **primary_res,
            "requested_ip": ip_clean,
            "resolved_ip": ip_clean,
            "confidence": conf,
            "lookupTimestamp": now_utc,
            "has_provider_disagreement": has_disagreement,
            "disagreement_details": details,
            "disclaimer": "IP geolocation reflects Autonomous System (ASN) edge network routing, NOT physical GPS coordinates of an individual device.",
            "provenance": {
                "provenance_type": "live_provider",
                "provider_name": f"{primary_res['provider']} (Cross-verified with {secondary_res['provider']})",
                "lookup_timestamp": now_utc,
                "is_live": True,
                "is_curated": False,
                "is_cached": False,
                "accuracy_nature": "Autonomous System (ASN) edge network routing; not GPS coordinates"
            }
        }
        ttl = CACHE_TTL_DISPUTED if has_disagreement else CACHE_TTL_SUCCESS
        set_cached_result(ip_clean, geo_data, ttl=ttl)
        return geo_data

    # Case B: Primary succeeded, secondary unavailable/rate-limited -> Use primary
    if primary_res is not None:
        geo_data = {
            **primary_res,
            "requested_ip": ip_clean,
            "resolved_ip": ip_clean,
            "lookupTimestamp": now_utc,
            "has_provider_disagreement": False,
            "disagreement_details": None,
            "disclaimer": "IP geolocation reflects Autonomous System (ASN) edge network routing, NOT physical GPS coordinates of an individual device.",
            "provenance": {
                "provenance_type": "live_provider",
                "provider_name": primary_res["provider"],
                "lookup_timestamp": now_utc,
                "is_live": True,
                "is_curated": False,
                "is_cached": False,
                "accuracy_nature": "Autonomous System (ASN) edge network routing; not GPS coordinates"
            }
        }
        set_cached_result(ip_clean, geo_data, ttl=CACHE_TTL_SUCCESS)
        return geo_data

    # Case C: Primary unavailable, secondary succeeded -> Use secondary fallback
    if secondary_res is not None:
        geo_data = {
            **secondary_res,
            "requested_ip": ip_clean,
            "resolved_ip": ip_clean,
            "provider": f"{secondary_res['provider']} (Fallback - Primary Unavailable)",
            "lookupTimestamp": now_utc,
            "has_provider_disagreement": False,
            "disagreement_details": None,
            "disclaimer": "IP geolocation reflects Autonomous System (ASN) edge network routing, NOT physical GPS coordinates of an individual device.",
            "provenance": {
                "provenance_type": "live_provider",
                "provider_name": f"{secondary_res['provider']} (Fallback - Primary Unavailable)",
                "lookup_timestamp": now_utc,
                "is_live": True,
                "is_curated": False,
                "is_cached": False,
                "accuracy_nature": "Autonomous System (ASN) edge network routing; not GPS coordinates"
            }
        }
        set_cached_result(ip_clean, geo_data, ttl=CACHE_TTL_SUCCESS)
        return geo_data

    # 4. Strict Curated Database Fallback (Used ONLY when live providers are offline)
    try:
        ip_obj = ipaddress.ip_address(ip_clean)
        for network, info in CURATED_CIDR_RANGES:
            if ip_obj in network:
                geo_data = {
                    "ip": ip_clean,
                    "requested_ip": ip_clean,
                    "resolved_ip": ip_clean,
                    "country": info["country"],
                    "country_code": info.get("country_code", "XX"),
                    "region": info["region"],
                    "city": info["city"],
                    "asn": info["asn"],
                    "isp": info["isp"],
                    "hostingType": info["hosting"],
                    "coordinates": list(info["coords"]),
                    "status": info["status"],
                    "confidence": 80,
                    "isPrivate": False,
                    "isSimulated": False,
                    "provider": "TRACE-X Curated CIDR Database (Offline Fallback)",
                    "lookupTimestamp": now_utc,
                    "has_provider_disagreement": False,
                    "disagreement_details": None,
                    "disclaimer": "IP geolocation reflects Autonomous System (ASN) edge network routing, NOT physical GPS coordinates of an individual device.",
                    "note": "Resolved from curated offline threat intelligence database because live upstream providers were unreachable.",
                    "provenance": {
                        "provenance_type": "curated_database",
                        "provider_name": "TRACE-X Curated CIDR Database (Offline Fallback)",
                        "lookup_timestamp": now_utc,
                        "is_live": False,
                        "is_curated": True,
                        "is_cached": False,
                        "accuracy_nature": "Autonomous System (ASN) edge network routing; not GPS coordinates"
                    }
                }
                set_cached_result(ip_clean, geo_data, ttl=CACHE_TTL_SUCCESS)
                return geo_data
    except ValueError:
        pass

    # 5. Genuine Unresolved Result (Never invent coordinates or fabricate cities)
    geo_data = {
        "ip": ip_clean,
        "requested_ip": ip_clean,
        "resolved_ip": ip_clean,
        "country": "Unknown Country",
        "country_code": "UN",
        "region": "Unresolved Region",
        "city": "Unresolved City",
        "asn": "Unregistered ASN",
        "isp": "Public Network Node",
        "hostingType": "Unknown",
        "coordinates": None,  # NEVER invent coordinates
        "status": "clean",
        "confidence": 0,
        "isPrivate": False,
        "isSimulated": False,
        "provider": "Unresolved (Live Upstream Unavailable)",
        "lookupTimestamp": now_utc,
        "has_provider_disagreement": False,
        "disagreement_details": None,
        "disclaimer": "IP geolocation reflects Autonomous System (ASN) edge network routing, NOT physical GPS coordinates of an individual device.",
        "note": "Public IP could not be geolocated by upstream IP intelligence providers. Zero synthetic coordinates created.",
        "provenance": {
            "provenance_type": "unresolved_offline",
            "provider_name": "Unresolved (Live Upstream Unavailable)",
            "lookup_timestamp": now_utc,
            "is_live": False,
            "is_curated": False,
            "is_cached": False,
            "accuracy_nature": "Unresolved address; zero geographic coordinates"
        }
    }
    return geo_data
