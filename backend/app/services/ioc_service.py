import io
import csv
import json
import uuid
import ipaddress
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

# Well-known public email providers, major tech infrastructure, and CDNs
BENIGN_DOMAINS = {
    "gmail.com", "google.com", "googlemail.com", "googleusercontent.com",
    "microsoft.com", "outlook.com", "office365.com", "live.com", "hotmail.com", "msn.com",
    "yahoo.com", "ymail.com", "myyahoo.com",
    "apple.com", "icloud.com", "me.com",
    "amazon.com", "amazonaws.com", "aws.amazon.com",
    "github.com", "gitlab.com", "bitbucket.org",
    "linkedin.com", "twitter.com", "x.com", "facebook.com", "instagram.com",
    "canva.com", "pinterest.com", "unstop.com", "thesmartbridge.com",
    "futureskillsprime.in", "nxtwave.in", "communications.sbi.co.in"
}

# Known legitimate mail provider ASN prefixes or names
BENIGN_ASN_KEYWORDS = ["google", "microsoft", "amazon", "cloudflare", "fastly", "akamai"]


def is_ip_private_or_non_routable(ip_str: str) -> tuple[bool, str]:
    """Check if IP is loopback, RFC 1918 private, link-local, reserved, or documentation."""
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        if ip.is_loopback:
            return True, "Loopback address (RFC 1122 / RFC 4291) - Local host interface only. Excluded from malicious blocklists."
        if ip.version == 4 and (ip in ipaddress.ip_network("198.51.100.0/24") or ip in ipaddress.ip_network("192.0.2.0/24") or ip in ipaddress.ip_network("203.0.113.0/24")):
            return True, "Documentation / Test network (RFC 5737 TEST-NET) - Non-routable special-purpose block."
        if ip.version == 6 and ip in ipaddress.ip_network("2001:db8::/32"):
            return True, "IPv6 Documentation prefix (RFC 3849) - Non-routable documentation address."
        if ip.is_private:
            return True, "Private / internal subnet (RFC 1918 / RFC 4193) - Non-routable across public internet."
        if not ip.is_global:
            return True, "Special-purpose / non-globally routable address (RFC 6890)."
        if ip.is_reserved:
            return True, "Reserved / special-use address (RFC 6890 / RFC 1112)."
        if ip.is_link_local:
            return True, "Link-local address (RFC 3927 / RFC 4291)."
        if ip.is_multicast:
            return True, "Multicast address (RFC 5771)."
        return False, ""
    except ValueError:
        return False, "Invalid IP format"


def validate_and_classify_iocs(case_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validate, filter, and classify all observed indicators of compromise from an investigation case.
    Strictly prevents benign infrastructure, loopback, private subnets, and reputable mail providers
    from being misclassified as malicious external threats.
    """
    case_id = case_data.get("caseId", "CASE-UNKNOWN")
    verdict = case_data.get("verdict", "Suspicious")
    risk_score = case_data.get("riskScore", 0)
    now_iso = datetime.now(timezone.utc).isoformat() + "Z"
    case_date = case_data.get("date") or now_iso

    raw_iocs = case_data.get("iocs") or {}
    hops = case_data.get("infrastructureHops") or []
    primary_infra = case_data.get("primaryInfrastructure") or {}
    signals = case_data.get("signals") or []
    threat_intel = case_data.get("threatIntel") or []

    # Build maps of known context from hops and signals
    hop_ips = {h.get("ip"): h for h in hops if h.get("ip")}
    malicious_signal_text = " ".join([
        f"{s.get('title', '')} {s.get('explanation', '')} {s.get('evidence', '')}"
        for s in signals
    ]).lower()

    validated_ips: List[Dict[str, Any]] = []
    validated_domains: List[Dict[str, Any]] = []
    validated_urls: List[Dict[str, Any]] = []
    validated_hashes: List[Dict[str, Any]] = []

    # 1. PROCESS IP ADDRESSES
    raw_ips = list(dict.fromkeys(raw_iocs.get("ips", [])))
    # Also collect IPs from infrastructure hops if not present
    for h in hops:
        hip = h.get("ip")
        if hip and hip not in raw_ips and hip != "Original sender IP unavailable":
            raw_ips.append(hip)

    for ip_val in raw_ips:
        ip_clean = str(ip_val).strip()
        if not ip_clean or ip_clean == "Original sender IP unavailable":
            continue

        is_non_routable, non_routable_reason = is_ip_private_or_non_routable(ip_clean)
        hop_info = hop_ips.get(ip_clean) or {}
        asn = hop_info.get("asn") or primary_infra.get("asn", "")
        isp = hop_info.get("isp") or primary_infra.get("isp", "")
        role_cat = hop_info.get("role_category") or ""

        # Determine IP Version
        ip_version = "ipv6-addr" if ":" in ip_clean else "ipv4-addr"

        if is_non_routable:
            validated_ips.append({
                "value": ip_clean,
                "type": "IP Address",
                "stixType": ip_version,
                "classification": "Benign infrastructure",
                "severity": "Informational",
                "confidence": 98,
                "source": "RFC 5322 Received Header" if hop_info else "Case Artifact",
                "firstObserved": hop_info.get("timestamp") or case_date,
                "associatedTarget": case_data.get("from", "N/A"),
                "reason": non_routable_reason,
                "isRoutable": False,
                "asn": asn or "Private / Non-BGP",
                "location": "Internal Subnet"
            })
            continue

        # Check if known legitimate provider infrastructure
        is_legit_mta = any(k in (asn + " " + isp).lower() for k in BENIGN_ASN_KEYWORDS)
        if is_legit_mta or role_cat == "intermediate_relay" and ("google" in asn.lower() or "google" in isp.lower()):
            validated_ips.append({
                "value": ip_clean,
                "type": "IP Address",
                "stixType": ip_version,
                "classification": "Benign infrastructure",
                "severity": "Informational",
                "confidence": 95,
                "source": f"Transit MTA ({hop_info.get('server_name') or 'Public Gateway'})",
                "firstObserved": hop_info.get("timestamp") or case_date,
                "associatedTarget": case_data.get("from", "N/A"),
                "reason": f"Enterprise mail transfer agent operated by {isp or asn or 'legitimate cloud provider'}. Authorized mail delivery transit, not adversary infrastructure.",
                "isRoutable": True,
                "asn": asn,
                "location": f"{hop_info.get('city', '')}, {hop_info.get('country', '')}".strip(", ")
            })
            continue

        # Evaluate threat signals for this public IP
        is_explicitly_malicious = (
            ip_clean in malicious_signal_text or
            verdict in ("Critical Threat", "High Risk") and (primary_infra.get("ip") == ip_clean or hop_info.get("status") == "malicious")
        )

        if is_explicitly_malicious:
            validated_ips.append({
                "value": ip_clean,
                "type": "IP Address",
                "stixType": ip_version,
                "classification": "Confirmed malicious",
                "severity": "High" if verdict == "High Risk" else "Critical",
                "confidence": 88,
                "source": "Sender Edge Ingress MTA",
                "firstObserved": hop_info.get("timestamp") or case_date,
                "associatedTarget": case_data.get("from", "N/A"),
                "reason": f"Originating MTA flagged with critical threat indicators and domain spoofing activity ({asn}).",
                "isRoutable": True,
                "asn": asn,
                "location": f"{hop_info.get('city', '')}, {hop_info.get('country', '')}".strip(", ")
            })
        elif hop_info.get("status") == "suspicious" or verdict == "Suspicious":
            validated_ips.append({
                "value": ip_clean,
                "type": "IP Address",
                "stixType": ip_version,
                "classification": "Suspicious",
                "severity": "Medium",
                "confidence": 65,
                "source": "Unverified Pre-Ingress Relay",
                "firstObserved": hop_info.get("timestamp") or case_date,
                "associatedTarget": case_data.get("from", "N/A"),
                "reason": f"External transit relay observed without cryptographic authentication alignment ({asn}).",
                "isRoutable": True,
                "asn": asn,
                "location": f"{hop_info.get('city', '')}, {hop_info.get('country', '')}".strip(", ")
            })
        else:
            validated_ips.append({
                "value": ip_clean,
                "type": "IP Address",
                "stixType": ip_version,
                "classification": "Informational",
                "severity": "Low",
                "confidence": 60,
                "source": "Public Routing Observation",
                "firstObserved": hop_info.get("timestamp") or case_date,
                "associatedTarget": case_data.get("from", "N/A"),
                "reason": f"Public routable IP observed during mail transmission with no active blacklisting records ({asn}).",
                "isRoutable": True,
                "asn": asn,
                "location": f"{hop_info.get('city', '')}, {hop_info.get('country', '')}".strip(", ")
            })

    # 2. PROCESS DOMAINS
    raw_domains = list(dict.fromkeys(raw_iocs.get("domains", [])))
    for d_val in raw_domains:
        d_clean = str(d_val).strip().lower()
        if not d_clean:
            continue

        if d_clean in BENIGN_DOMAINS:
            validated_domains.append({
                "value": d_clean,
                "type": "Domain",
                "stixType": "domain-name",
                "classification": "Benign infrastructure",
                "severity": "Informational",
                "confidence": 98,
                "source": "Sender Identity Envelope",
                "firstObserved": case_date,
                "associatedTarget": case_data.get("from", "N/A"),
                "reason": "Major public email service provider and technology infrastructure domain. Legitimate delivery service, not an attacker-controlled asset."
            })
            continue

        # Check if domain was flagged in threat signals
        is_spoofed_or_phish = any(
            d_clean in s.get("evidence", "").lower() or d_clean in s.get("title", "").lower() or d_clean in s.get("explanation", "").lower()
            for s in signals if s.get("severity") in ("critical", "high")
        )

        if is_spoofed_or_phish or verdict in ("Critical Threat", "High Risk"):
            validated_domains.append({
                "value": d_clean,
                "type": "Domain",
                "stixType": "domain-name",
                "classification": "Confirmed malicious",
                "severity": "Critical",
                "confidence": 92,
                "source": "Sender Domain / Phishing Landing Analysis",
                "firstObserved": case_date,
                "associatedTarget": case_data.get("from", "N/A"),
                "reason": "Domain identified as malicious sender origin, typosquatted banking portal, or credential harvesting landing site."
            })
        elif verdict == "Suspicious":
            validated_domains.append({
                "value": d_clean,
                "type": "Domain",
                "stixType": "domain-name",
                "classification": "Suspicious",
                "severity": "Medium",
                "confidence": 70,
                "source": "Unverified Return-Path Domain",
                "firstObserved": case_date,
                "associatedTarget": case_data.get("from", "N/A"),
                "reason": "Domain lacks authentic SPF/DKIM alignment or exhibits anomalous domain age."
            })
        else:
            validated_domains.append({
                "value": d_clean,
                "type": "Domain",
                "stixType": "domain-name",
                "classification": "Informational",
                "severity": "Low",
                "confidence": 55,
                "source": "Header Observation",
                "firstObserved": case_date,
                "associatedTarget": case_data.get("from", "N/A"),
                "reason": "Referenced third-party domain without malicious reputation telemetry."
            })

    # 3. PROCESS URLS
    raw_urls = list(dict.fromkeys(raw_iocs.get("urls", [])))
    for u_val in raw_urls:
        u_clean = str(u_val).strip()
        if not u_clean:
            continue

        is_malicious_url = any(
            u_clean in s.get("evidence", "") or "malicious url" in s.get("title", "").lower() or "phishing" in s.get("title", "").lower()
            for s in signals
        ) or verdict in ("Critical Threat", "High Risk")

        if is_malicious_url:
            validated_urls.append({
                "value": u_clean,
                "type": "URL",
                "stixType": "url",
                "classification": "Confirmed malicious",
                "severity": "Critical",
                "confidence": 94,
                "source": "Email Body Link Extraction",
                "firstObserved": case_date,
                "associatedTarget": case_data.get("subject", "Email Artifact"),
                "reason": "Deceptive hyperlink redirecting to external credential harvesting or malware staging landing page."
            })
        else:
            validated_urls.append({
                "value": u_clean,
                "type": "URL",
                "stixType": "url",
                "classification": "Suspicious",
                "severity": "Medium",
                "confidence": 68,
                "source": "Email Body Link Extraction",
                "firstObserved": case_date,
                "associatedTarget": case_data.get("subject", "Email Artifact"),
                "reason": "External tracking or verification URL embedded in unsolicited communication."
            })

    # 4. PROCESS FILE HASHES & ATTACHMENTS
    raw_attachments = raw_iocs.get("attachments", [])
    for att in raw_attachments:
        sha256 = att.get("sha256", "").strip()
        filename = att.get("filename", "unknown_attachment")
        file_verdict = str(att.get("verdict", "")).lower()

        if not sha256:
            continue

        is_malicious_file = file_verdict in ("malicious", "threat") or any(
            filename.lower() in s.get("evidence", "").lower() or "attachment" in s.get("title", "").lower()
            for s in signals if s.get("severity") in ("critical", "high")
        )

        if is_malicious_file:
            validated_hashes.append({
                "value": sha256,
                "type": "File Hash (SHA-256)",
                "stixType": "file",
                "classification": "Confirmed malicious",
                "severity": "Critical",
                "confidence": 96,
                "source": f"Attachment: {filename}",
                "firstObserved": case_date,
                "associatedTarget": filename,
                "reason": f"Cryptographic payload hash for flagged malicious attachment ({filename}). High entropy or known malware dropper signature."
            })
        elif file_verdict in ("suspicious", "review"):
            validated_hashes.append({
                "value": sha256,
                "type": "File Hash (SHA-256)",
                "stixType": "file",
                "classification": "Suspicious",
                "severity": "Medium",
                "confidence": 72,
                "source": f"Attachment: {filename}",
                "firstObserved": case_date,
                "associatedTarget": filename,
                "reason": f"Encrypted archive or unverified script payload ({filename}) requiring sandboxed detonation."
            })
        else:
            validated_hashes.append({
                "value": sha256,
                "type": "File Hash (SHA-256)",
                "stixType": "file",
                "classification": "Informational",
                "severity": "Low",
                "confidence": 90,
                "source": f"Attachment: {filename}",
                "firstObserved": case_date,
                "associatedTarget": filename,
                "reason": f"Standard document attachment hash ({filename}). Preserved for forensic chain-of-custody verification."
            })

    # Consolidate all validated items
    all_validated = validated_ips + validated_domains + validated_urls + validated_hashes

    # Compute Summary Statistics
    malicious_ips = sum(1 for i in validated_ips if i["classification"] == "Confirmed malicious")
    suspicious_domains = sum(1 for d in validated_domains if d["classification"] in ("Confirmed malicious", "Suspicious"))
    malicious_urls = sum(1 for u in validated_urls if u["classification"] == "Confirmed malicious")
    hash_count = len(validated_hashes)
    high_confidence_count = sum(1 for item in all_validated if item["confidence"] >= 80)

    # Compute overall Intelligence Classification
    if any(item["classification"] == "Confirmed malicious" for item in all_validated):
        intel_classification = "TLP:AMBER+STRICT — ACTIONABLE THREAT INTELLIGENCE"
        overall_severity = "High"
    elif any(item["classification"] == "Suspicious" for item in all_validated):
        intel_classification = "TLP:AMBER — SUSPICIOUS ACTIVITY REPORT"
        overall_severity = "Medium"
    else:
        intel_classification = "TLP:CLEAR — BENIGN / INFORMATIONAL TELEMETRY"
        overall_severity = "Informational"

    # Threat Context
    campaign_name = "N/A - Standard Delivery Transmission"
    for s in signals:
        if "phish" in s.get("title", "").lower() or "spoof" in s.get("title", "").lower():
            campaign_name = f"Suspected Targeted Social Engineering / Credential Phishing ({s.get('title')})"
            break

    asn_set = set()
    for h in hops:
        if h.get("asn"):
            asn_set.add(h.get("asn"))
    if primary_infra.get("asn"):
        asn_set.add(primary_infra.get("asn"))

    return {
        "header": {
            "title": "TRACE-X Threat Intelligence",
            "caseId": case_id,
            "generatedAt": now_iso,
            "classification": intel_classification,
            "confidenceLevel": f"{round(sum(i['confidence'] for i in all_validated) / max(len(all_validated), 1))}%" if all_validated else "N/A",
            "verdict": verdict,
            "riskScore": risk_score
        },
        "summary": {
            "totalValidatedIocs": len(all_validated),
            "maliciousIpCount": malicious_ips,
            "suspiciousDomainCount": suspicious_domains,
            "maliciousUrlCount": malicious_urls,
            "fileHashCount": hash_count,
            "highConfidenceIndicators": high_confidence_count,
            "overallSeverity": overall_severity
        },
        "indicators": {
            "ips": validated_ips,
            "domains": validated_domains,
            "urls": validated_urls,
            "hashes": validated_hashes,
            "all": all_validated
        },
        "threatContext": {
            "associatedCampaigns": campaign_name,
            "hostingAndAsn": list(asn_set) if asn_set else ["Private Subnet / No BGP Broadcast"],
            "relatedIndicatorsCount": len(all_validated),
            "detectionEvidence": [s.get("title") for s in signals[:5]],
            "analystNotes": (
                "Automated IOC curation pipeline executed. Private subnets (RFC 1918), loopback addresses (127.0.0.1), "
                "and verified service provider gateways (Google LLC) are classified as delivery infrastructure and filtered "
                "from external adversary blocking collections."
            )
        }
    }


def generate_stix21_bundle(ioc_package: Dict[str, Any]) -> Dict[str, Any]:
    """Generate a structurally compliant OASIS STIX 2.1 JSON bundle from validated IOC package."""
    header = ioc_package.get("header", {})
    indicators = ioc_package.get("indicators", {}).get("all", [])
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    bundle_uuid = str(uuid.uuid4())
    identity_uuid = str(uuid.uuid4())
    report_uuid = str(uuid.uuid4())

    stix_objects = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": f"identity--{identity_uuid}",
            "created": now_iso,
            "modified": now_iso,
            "name": "TRACE-X Threat Intelligence Lab",
            "identity_class": "organization",
            "sectors": ["cybersecurity", "defense"]
        }
    ]

    indicator_refs = []
    for ind in indicators:
        val = ind.get("value")
        stype = ind.get("stixType")
        cl = ind.get("classification")
        conf = ind.get("confidence", 75)
        ind_uuid = str(uuid.uuid4())
        ind_ref = f"indicator--{ind_uuid}"
        indicator_refs.append(ind_ref)

        # Build valid STIX pattern
        if stype == "ipv4-addr":
            pattern = f"[ipv4-addr:value = '{val}']"
        elif stype == "ipv6-addr":
            pattern = f"[ipv6-addr:value = '{val}']"
        elif stype == "domain-name":
            pattern = f"[domain-name:value = '{val}']"
        elif stype == "url":
            # Escape quotes in URL
            clean_url = val.replace("'", "%27")
            pattern = f"[url:value = '{clean_url}']"
        elif stype == "file":
            pattern = f"[file:hashes.'SHA-256' = '{val}']"
        else:
            pattern = f"[network-traffic:dst_ref.value = '{val}']"

        ind_types = ["malicious-activity"] if cl == "Confirmed malicious" else ["anomalous-activity"] if cl == "Suspicious" else ["benign"]

        stix_objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_ref,
            "created_by_ref": f"identity--{identity_uuid}",
            "created": now_iso,
            "modified": now_iso,
            "name": f"[{cl}] {ind.get('type')}: {val}",
            "description": f"{ind.get('reason')} (Source: {ind.get('source')})",
            "indicator_types": ind_types,
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": now_iso,
            "confidence": conf
        })

    # STIX Report Object
    stix_objects.append({
        "type": "report",
        "spec_version": "2.1",
        "id": f"report--{report_uuid}",
        "created_by_ref": f"identity--{identity_uuid}",
        "created": now_iso,
        "modified": now_iso,
        "name": f"{header.get('title')} — Case {header.get('caseId')}",
        "description": f"Curated Indicators of Compromise for {header.get('caseId')}. Classification: {header.get('classification')}",
        "published": now_iso,
        "report_types": ["threat-report", "indicator-list"],
        "object_refs": [f"identity--{identity_uuid}"] + indicator_refs
    })

    return {
        "type": "bundle",
        "id": f"bundle--{bundle_uuid}",
        "objects": stix_objects
    }


def generate_ioc_csv(ioc_package: Dict[str, Any]) -> str:
    """Generate RFC-4180 CSV export of validated indicators."""
    indicators = ioc_package.get("indicators", {}).get("all", [])
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)

    writer.writerow([
        "Indicator Type",
        "Indicator Value",
        "Threat Classification",
        "Severity",
        "Confidence Score (%)",
        "Source Evidence",
        "Associated Target",
        "First Observed",
        "Classification Reason"
    ])

    for ind in indicators:
        writer.writerow([
            ind.get("type", "Unknown"),
            ind.get("value", ""),
            ind.get("classification", "Informational"),
            ind.get("severity", "Low"),
            ind.get("confidence", 0),
            ind.get("source", ""),
            ind.get("associatedTarget", ""),
            ind.get("firstObserved", ""),
            ind.get("reason", "")
        ])

    return output.getvalue()


def generate_ioc_txt(ioc_package: Dict[str, Any]) -> str:
    """Generate clean plain text firewall/SIEM consumable list."""
    header = ioc_package.get("header", {})
    summary = ioc_package.get("summary", {})
    indicators = ioc_package.get("indicators", {})

    lines = [
        "================================================================================",
        "TRACE-X THREAT INTELLIGENCE — INDICATORS OF COMPROMISE (IOC) EXPORT",
        "================================================================================",
        f"Case Reference     : {header.get('caseId')}",
        f"Generated At       : {header.get('generatedAt')}",
        f"Classification     : {header.get('classification')}",
        f"Confidence Level   : {header.get('confidenceLevel')}",
        f"Total Validated    : {summary.get('totalValidatedIocs')}",
        f"Confirmed Malicious: {summary.get('maliciousIpCount')} IPs | {summary.get('maliciousUrlCount')} URLs",
        "--------------------------------------------------------------------------------",
        "THREAT INTELLIGENCE SUMMARY & CONTEXT:",
        f"  Campaign: {ioc_package.get('threatContext', {}).get('associatedCampaigns')}",
        f"  Hosting : {', '.join(ioc_package.get('threatContext', {}).get('hostingAndAsn', []))}",
        "================================================================================",
        "",
        "[1. IP ADDRESSES]"
    ]

    for ip in indicators.get("ips", []):
        lines.append(f"  • {ip.get('value')} [{ip.get('classification')}] (Severity: {ip.get('severity')}, Conf: {ip.get('confidence')}%) - {ip.get('reason')}")

    lines.extend([
        "",
        "[2. DOMAINS]"
    ])
    for d in indicators.get("domains", []):
        lines.append(f"  • {d.get('value')} [{d.get('classification')}] (Severity: {d.get('severity')}, Conf: {d.get('confidence')}%) - {d.get('reason')}")

    lines.extend([
        "",
        "[3. URLS]"
    ])
    for u in indicators.get("urls", []):
        lines.append(f"  • {u.get('value')} [{u.get('classification')}] (Severity: {u.get('severity')}, Conf: {u.get('confidence')}%) - {u.get('reason')}")

    lines.extend([
        "",
        "[4. FILE HASHES (SHA-256)]"
    ])
    for h in indicators.get("hashes", []):
        lines.append(f"  • {h.get('value')} [{h.get('classification')}] (Payload: {h.get('associatedTarget')}) - {h.get('reason')}")

    lines.extend([
        "",
        "================================================================================",
        "TRACE-X Forensics Lab — Validated Cyber Threat Intelligence",
        "================================================================================"
    ])

    return "\n".join(lines)
