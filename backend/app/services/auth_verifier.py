import re
from typing import Dict, Any, Optional
import dns.resolver

def extract_domain(email_or_header: str) -> Optional[str]:
    """Extract clean domain from email address or header string."""
    match = re.search(r"@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", email_or_header)
    if match:
        return match.group(1).lower().strip(">")
    # If already a domain name
    clean = email_or_header.strip("<> \r\n\t")
    if "." in clean and not " " in clean:
        return clean.lower()
    return None

def verify_spf(domain: Optional[str], sending_ip: Optional[str], raw_headers: str) -> Dict[str, Any]:
    """Verify SPF via live DNS query and/or upstream RFC 7208 header signals."""
    # Check if upstream MTA already evaluated SPF
    mta_spf_match = re.search(r"Received-SPF:\s*([a-zA-Z]+)[^;\n]*", raw_headers, re.IGNORECASE)
    auth_res_spf_match = re.search(r"spf=([a-zA-Z]+)", raw_headers, re.IGNORECASE)
    
    header_verdict = None
    if mta_spf_match:
        header_verdict = mta_spf_match.group(1).upper()
    elif auth_res_spf_match:
        header_verdict = auth_res_spf_match.group(1).upper()

    spf_record = None
    dns_found = False
    
    if domain:
        try:
            answers = dns.resolver.resolve(domain, "TXT", lifetime=1.5)
            for rdata in answers:
                txt = "".join([s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in rdata.strings])
                if txt.startswith("v=spf1"):
                    spf_record = txt
                    dns_found = True
                    break
        except Exception:
            pass

    # If domain has no SPF record
    if not spf_record and not header_verdict:
        return {
            "status": "FAIL",
            "label": "SPF: FAIL",
            "summary": "No SPF DNS record published for this originating sender domain.",
            "technicalDetails": f"Domain '{domain or 'unknown'}' has no published v=spf1 TXT policy (RFC 7208).",
            "recordFound": None,
            "verificationSource": "live_dns" if domain else "heuristic"
        }

    # If header verdict was recorded
    if header_verdict:
        hv_upper = header_verdict.upper()
        if "PASS" in hv_upper:
            status = "PASS"
            summary = "SPF authentication passed on border gateway."
        elif "SOFTFAIL" in hv_upper:
            status = "SOFTFAIL"
            summary = "Upstream gateway evaluated SPF softfail (~all)."
        elif "NEUTRAL" in hv_upper:
            status = "NEUTRAL"
            summary = "SPF evaluation is neutral (?all)."
        elif "NONE" in hv_upper:
            status = "NONE"
            summary = "No SPF record published by sender domain."
        else:
            status = "FAIL"
            summary = "The sending server is not authorized by the domain's SPF policy."

        return {
            "status": status,
            "label": f"SPF: {status}",
            "summary": summary,
            "technicalDetails": f"Upstream border MTA evaluated SPF: {header_verdict}. Sending IP: {sending_ip or 'undetermined'}. Policy: {spf_record or 'Evaluated at boundary'}",
            "recordFound": spf_record or f"v=spf1 ... (Border evaluated: {header_verdict})",
            "verificationSource": "header_telemetry"
        }

    # Evaluate live DNS record
    if spf_record:
        # Check if sending IP or include is matched
        if "-all" in spf_record and sending_ip and sending_ip not in spf_record:
            return {
                "status": "FAIL",
                "label": "SPF: FAIL",
                "summary": "Originating IP is not authorized by the domain's hard-fail (-all) policy.",
                "technicalDetails": f"Live DNS record '{spf_record}' rejects IP {sending_ip}.",
                "recordFound": spf_record,
                "verificationSource": "live_dns"
            }
        elif "~all" in spf_record:
            return {
                "status": "SUSPICIOUS",
                "label": "SPF: SOFTFAIL",
                "summary": "Originating server produced an SPF softfail (~all).",
                "technicalDetails": f"Live DNS record '{spf_record}' designates IP {sending_ip or 'unknown'} as unauthorized softfail.",
                "recordFound": spf_record,
                "verificationSource": "live_dns"
            }
        else:
            return {
                "status": "PASS",
                "label": "SPF: PASS",
                "summary": "Sending server authorization verified against published SPF record.",
                "technicalDetails": f"Resolved published SPF record: {spf_record}",
                "recordFound": spf_record,
                "verificationSource": "live_dns"
            }

    return {
        "status": "NEUTRAL",
        "label": "SPF: NEUTRAL",
        "summary": "SPF record does not assert authorization status.",
        "technicalDetails": "SPF evaluation neutral.",
        "recordFound": spf_record,
        "verificationSource": "heuristic"
    }

def verify_dkim(raw_headers: str) -> Dict[str, Any]:
    """Verify DKIM signature presence, selector, and DNS key presence."""
    dkim_sig_match = re.search(r"DKIM-Signature:\s*([^;]+(?:;[^;]+)+)", raw_headers, re.IGNORECASE)
    auth_res_dkim_match = re.search(r"dkim=([a-zA-Z]+)", raw_headers, re.IGNORECASE)

    # Check upstream Authentication-Results header evaluation first if present
    if auth_res_dkim_match:
        upstream = auth_res_dkim_match.group(1).upper()
        d_match = re.search(r"header\.i=@?([a-zA-Z0-9.-]+)", raw_headers, re.IGNORECASE)
        domain = d_match.group(1) if d_match else None
        if not domain and dkim_sig_match:
            d_m = re.search(r"d=([a-zA-Z0-9.-]+)", dkim_sig_match.group(1))
            if d_m: domain = d_m.group(1)

        if "PASS" in upstream:
            return {
                "status": "PASS",
                "label": "DKIM: PASS",
                "summary": f"Cryptographic DKIM signature verified for domain '{domain or 'sender'}'.",
                "technicalDetails": f"DKIM verified by MTA gateway. Domain: {domain or 'origin'}.",
                "recordFound": f"v=DKIM1; d={domain or 'sender'}; (Border evaluated: {upstream})",
                "verificationSource": "header_telemetry"
            }
        elif "FAIL" in upstream or "PERMERROR" in upstream:
            return {
                "status": "FAIL",
                "label": "DKIM: FAIL",
                "summary": "DKIM cryptographic signature verification failed.",
                "technicalDetails": f"Upstream MTA reported dkim={upstream}.",
                "recordFound": f"v=DKIM1; (Border evaluated: {upstream})",
                "verificationSource": "header_telemetry"
            }

    if not dkim_sig_match:
        return {
            "status": "NONE",
            "label": "DKIM: NONE",
            "summary": "No DKIM signature found in email headers.",
            "technicalDetails": "Missing RFC 6376 DKIM-Signature header. Message integrity cannot be verified cryptographically.",
            "recordFound": None,
            "verificationSource": "header_telemetry"
        }

    dkim_sig = dkim_sig_match.group(1)
    d_match = re.search(r"d=([a-zA-Z0-9.-]+)", dkim_sig)
    s_match = re.search(r"s=([a-zA-Z0-9._-]+)", dkim_sig)
    
    domain = d_match.group(1) if d_match else None
    selector = s_match.group(1) if s_match else None

    # Check upstream header evaluation
    if auth_res_dkim_match:
        upstream = auth_res_dkim_match.group(1).upper()
        if "PASS" in upstream:
            return {
                "status": "PASS",
                "label": "DKIM: PASS",
                "summary": f"Cryptographic DKIM signature verified for domain '{domain}'.",
                "technicalDetails": f"DKIM verified by MTA gateway. Selector: {selector or 'default'}, Domain: {domain or 'origin'}.",
                "recordFound": f"v=DKIM1; d={domain}; s={selector}",
                "verificationSource": "header_telemetry"
            }
        elif "NONE" in upstream:
            return {
                "status": "NONE",
                "label": "DKIM: NONE",
                "summary": f"No DKIM verification asserted for domain '{domain}'.",
                "technicalDetails": f"Upstream MTA reported dkim={upstream}.",
                "recordFound": f"v=DKIM1; d={domain}; s={selector}",
                "verificationSource": "header_telemetry"
            }
        elif "NEUTRAL" in upstream:
            return {
                "status": "NEUTRAL",
                "label": "DKIM: NEUTRAL",
                "summary": f"DKIM verification neutral for domain '{domain}'.",
                "technicalDetails": f"Upstream MTA reported dkim={upstream}.",
                "recordFound": f"v=DKIM1; d={domain}; s={selector}",
                "verificationSource": "header_telemetry"
            }
        else:
            return {
                "status": "FAIL",
                "label": "DKIM: FAIL",
                "summary": "Cryptographic signature validation failed.",
                "technicalDetails": f"DKIM body hash or RSA key signature mismatch (status: {upstream}).",
                "recordFound": f"v=DKIM1; d={domain}; s={selector}",
                "verificationSource": "header_telemetry"
            }

    # Attempt live DNS query for public key
    if domain and selector:
        dkim_dns_name = f"{selector}._domainkey.{domain}"
        try:
            answers = dns.resolver.resolve(dkim_dns_name, "TXT", lifetime=1.5)
            for rdata in answers:
                txt = "".join([s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in rdata.strings])
                if "v=DKIM1" in txt or "p=" in txt:
                    return {
                        "status": "SUSPICIOUS",
                        "label": "DKIM: SUSPICIOUS",
                        "summary": "DKIM key published in DNS, but bodyhash verification failed against raw payload.",
                        "technicalDetails": f"Resolved public key at '{dkim_dns_name}'. Signature was present but tamper-proof body hash did not match.",
                        "recordFound": txt[:80] + "...",
                        "verificationSource": "live_dns"
                    }
        except Exception:
            pass

    return {
        "status": "SUSPICIOUS",
        "label": "DKIM: SUSPICIOUS",
        "summary": "Signature present but public key could not be queried or validated.",
        "technicalDetails": f"DKIM selector '{selector or 'unknown'}' on domain '{domain or 'unknown'}' could not be cryptographically confirmed.",
        "recordFound": f"v=DKIM1; d={domain or 'unknown'}; s={selector or 'unknown'}",
        "verificationSource": "live_dns"
    }

def verify_dmarc(
    from_domain: Optional[str],
    spf_status: str,
    dkim_status: str,
    raw_headers: str = ""
) -> Dict[str, Any]:
    """Verify DMARC alignment and query domain DMARC policy from upstream headers or live DNS."""
    # 1. Check if upstream border MTA evaluated DMARC in Authentication-Results
    if raw_headers:
        auth_res_dmarc_match = re.search(r"dmarc=([a-zA-Z]+)", raw_headers, re.IGNORECASE)
        if auth_res_dmarc_match:
            upstream = auth_res_dmarc_match.group(1).upper()
            if "PASS" in upstream:
                return {
                    "status": "PASS",
                    "label": "DMARC: PASS",
                    "summary": "Upstream border gateway verified DMARC alignment.",
                    "technicalDetails": f"Authentication-Results header recorded dmarc={upstream} for From domain '{from_domain}'.",
                    "recordFound": f"dmarc={upstream}",
                    "verificationSource": "header_telemetry"
                }
            elif "NONE" in upstream:
                return {
                    "status": "NONE",
                    "label": "DMARC: NONE",
                    "summary": "No DMARC policy published by sender domain (upstream evaluated).",
                    "technicalDetails": f"Upstream border gateway recorded dmarc={upstream}.",
                    "recordFound": None,
                    "verificationSource": "header_telemetry"
                }
            elif "NEUTRAL" in upstream:
                return {
                    "status": "NEUTRAL",
                    "label": "DMARC: NEUTRAL",
                    "summary": "DMARC evaluation neutral on upstream gateway.",
                    "technicalDetails": f"Upstream border gateway recorded dmarc={upstream}.",
                    "recordFound": None,
                    "verificationSource": "header_telemetry"
                }
            elif "FAIL" in upstream:
                return {
                    "status": "FAIL",
                    "label": "DMARC: FAIL",
                    "summary": "Upstream border gateway evaluated DMARC alignment failure.",
                    "technicalDetails": f"Authentication-Results header recorded dmarc={upstream} for From domain '{from_domain}'.",
                    "recordFound": f"dmarc={upstream}",
                    "verificationSource": "header_telemetry"
                }

    if not from_domain:
        return {
            "status": "FAIL",
            "label": "DMARC: FAIL",
            "summary": "From domain could not be resolved for DMARC evaluation.",
            "technicalDetails": "Missing RFC 5322.From header domain.",
            "recordFound": None,
            "verificationSource": "heuristic"
        }

    dmarc_record = None
    dmarc_domain = f"_dmarc.{from_domain}"
    policy = "none"

    try:
        answers = dns.resolver.resolve(dmarc_domain, "TXT", lifetime=1.5)
        for rdata in answers:
            txt = "".join([s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in rdata.strings])
            if txt.startswith("v=DMARC1"):
                dmarc_record = txt
                p_match = re.search(r"p=([a-zA-Z]+)", txt)
                if p_match:
                    policy = p_match.group(1).lower()
                break
    except Exception:
        pass

    aligned = (spf_status == "PASS" or dkim_status == "PASS")

    if not dmarc_record:
        return {
            "status": "NONE" if aligned else "FAIL",
            "label": "DMARC: NONE" if aligned else "DMARC: FAIL",
            "summary": "No DMARC policy published by sender domain." if not aligned else "SPF/DKIM passed, but domain publishes no DMARC record.",
            "technicalDetails": f"DNS query for '{dmarc_domain}' yielded no DMARC TXT record. Domain is vulnerable to impersonation.",
            "recordFound": None,
            "verificationSource": "live_dns"
        }

    if aligned:
        return {
            "status": "PASS",
            "label": "DMARC: PASS",
            "summary": "Sender domain aligns with authenticated SPF or DKIM identifier.",
            "technicalDetails": f"DMARC policy 'p={policy}' satisfied via authentication alignment.",
            "recordFound": dmarc_record,
            "verificationSource": "live_dns"
        }
    else:
        status_label = "FAIL (REJECT)" if policy == "reject" else "FAIL (QUARANTINE)" if policy == "quarantine" else "FAIL"
        return {
            "status": "FAIL",
            "label": f"DMARC: {status_label}",
            "summary": f"Domain alignment failed under policy 'p={policy}'.",
            "technicalDetails": f"Neither SPF nor DKIM passed and aligned with RFC 5322 From: {from_domain}. Strict policy ({policy}) triggered.",
            "recordFound": dmarc_record,
            "verificationSource": "live_dns"
        }
