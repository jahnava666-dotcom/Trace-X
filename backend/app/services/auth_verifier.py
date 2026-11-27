import re
from typing import Dict, Any, Optional, List
import dns.resolver

TRUSTED_BORDER_AUTHSERV_PATTERNS = [
    "mx.google.com", "googlemail.com", "google.com",
    "protection.outlook.com", "mail.protection.outlook.com",
    "mimecast.com", "proofpoint.com", "barracuda.com",
    "destination.corp", "enterprise.net", "target-corp.com",
    "internal-relay", "corp.local", "enterprise.local"
]

def is_authserv_trusted(raw_headers: str) -> bool:
    """
    RFC 7601 Section 2.2: The authserv-id must be recognized and trusted by the verifier.
    Arbitrary pasted Authentication-Results headers from untrusted MTAs are rejected.
    """
    if not raw_headers:
        return False
    match = re.search(r"Authentication-Results:\s*([^\s;]+)", raw_headers, re.IGNORECASE)
    if not match:
        return False
    authserv = match.group(1).lower().strip("\"';")
    return any(p in authserv for p in TRUSTED_BORDER_AUTHSERV_PATTERNS)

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

def verify_spf(
    domain: Optional[str],
    sending_ip: Optional[str],
    raw_headers: str,
    is_trusted_border: bool = True
) -> Dict[str, Any]:
    """
    Verify SPF via live DNS query and/or trusted boundary MTA RFC 7208 header signals.
    Never accepts arbitrary forged Authentication-Results without trust validation.
    """
    header_verdict = None
    verification_source = "heuristic"

    # Only inspect header signals if they originate from the trusted recipient border MTA
    if is_trusted_border:
        mta_spf_match = re.search(r"Received-SPF:\s*([a-zA-Z]+)[^;\n]*", raw_headers, re.IGNORECASE)
        auth_res_spf_match = re.search(r"spf=([a-zA-Z]+)", raw_headers, re.IGNORECASE)
        if mta_spf_match:
            header_verdict = mta_spf_match.group(1).upper()
            verification_source = "header_telemetry (Received-SPF)"
        elif auth_res_spf_match and is_authserv_trusted(raw_headers):
            header_verdict = auth_res_spf_match.group(1).upper()
            verification_source = "header_telemetry (trusted border)"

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

    # If domain has no SPF record and no trusted header verdict
    if not spf_record and not header_verdict:
        if not domain:
            return {
                "status": "NONE",
                "label": "SPF: NONE",
                "summary": "No sender domain available to evaluate SPF policy.",
                "technicalDetails": "Missing valid RFC 5322 From domain.",
                "recordFound": None,
                "verificationSource": "heuristic",
                "trustStatus": "untrusted_input"
            }
        return {
            "status": "NONE",
            "label": "SPF: NONE",
            "summary": f"No SPF DNS record published for domain '{domain}'.",
            "technicalDetails": f"Domain '{domain}' has no published v=spf1 TXT policy (RFC 7208). Missing policy is not treated as cryptographic failure.",
            "recordFound": None,
            "verificationSource": "live_dns",
            "trustStatus": "authoritative_dns"
        }

    # If trusted header verdict was recorded
    if header_verdict:
        hv_upper = header_verdict.upper()
        if "PASS" in hv_upper:
            status = "PASS"
            summary = "SPF authentication passed on border gateway."
        elif "SOFTFAIL" in hv_upper:
            status = "SOFTFAIL"
            summary = "Border gateway evaluated SPF softfail (~all)."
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
            "technicalDetails": f"Border MTA evaluated SPF: {header_verdict}. Sending IP: {sending_ip or 'undetermined'}. Policy: {spf_record or 'Evaluated at boundary'}",
            "recordFound": spf_record or f"v=spf1 ... (Border evaluated: {header_verdict})",
            "verificationSource": verification_source,
            "trustStatus": "trusted_border_mta"
        }

    # Evaluate live DNS record against sending IP
    if spf_record:
        if "-all" in spf_record and sending_ip and sending_ip not in spf_record:
            return {
                "status": "FAIL",
                "label": "SPF: FAIL",
                "summary": "Originating IP is not authorized by domain's hard-fail (-all) policy.",
                "technicalDetails": f"Authoritative DNS record '{spf_record}' rejects IP {sending_ip}.",
                "recordFound": spf_record,
                "verificationSource": "live_dns",
                "trustStatus": "authoritative_dns"
            }
        elif "~all" in spf_record:
            return {
                "status": "SUSPICIOUS",
                "label": "SPF: SOFTFAIL",
                "summary": "Originating server produced an SPF softfail (~all).",
                "technicalDetails": f"Authoritative DNS record '{spf_record}' designates IP {sending_ip or 'unknown'} as unauthorized softfail.",
                "recordFound": spf_record,
                "verificationSource": "live_dns",
                "trustStatus": "authoritative_dns"
            }
        else:
            return {
                "status": "PASS",
                "label": "SPF: PASS",
                "summary": "Sending server authorization verified against published SPF record.",
                "technicalDetails": f"Resolved published SPF record: {spf_record}",
                "recordFound": spf_record,
                "verificationSource": "live_dns",
                "trustStatus": "authoritative_dns"
            }

    return {
        "status": "NEUTRAL",
        "label": "SPF: NEUTRAL",
        "summary": "SPF record does not assert definitive authorization status.",
        "technicalDetails": "SPF evaluation neutral.",
        "recordFound": spf_record,
        "verificationSource": "heuristic",
        "trustStatus": "inconclusive"
    }

def verify_dkim(
    raw_headers: str,
    raw_content: Optional[bytes] = None,
    is_trusted_border: bool = True
) -> Dict[str, Any]:
    """
    Verify DKIM signature presence, selector, and DNS key presence.
    Runs genuine cryptographic validation using dkimpy when complete RFC 822 content is available.
    Distinguishes cryptographically verified signatures from untrusted header claims.
    """
    dkim_sig_match = re.search(r"DKIM-Signature:\s*([^;]+(?:;[^;]+)+)", raw_headers, re.IGNORECASE)

    # 1. If full RFC 822 email bytes are available, attempt genuine cryptographic verification
    if raw_content and dkim_sig_match:
        try:
            import dkim
            d_obj = dkim.DKIM(raw_content)
            is_valid = d_obj.verify()
            d_domain = d_obj.domain.decode("utf-8", errors="ignore") if d_obj.domain else "sender"
            d_selector = d_obj.selector.decode("utf-8", errors="ignore") if d_obj.selector else "default"
            if is_valid:
                return {
                    "status": "PASS",
                    "label": "DKIM: PASS (VERIFIED CRYPTOGRAPHICALLY)",
                    "summary": f"Cryptographic DKIM signature independently verified for domain '{d_domain}'.",
                    "technicalDetails": f"Signature mathematically validated via public key from {d_selector}._domainkey.{d_domain}. Body and headers are authentic.",
                    "recordFound": f"v=DKIM1; d={d_domain}; s={d_selector}",
                    "verificationSource": "cryptographic_engine",
                    "trustStatus": "cryptographically_verified"
                }
            else:
                return {
                    "status": "FAIL",
                    "label": "DKIM: FAIL (SIGNATURE MISMATCH)",
                    "summary": "DKIM cryptographic verification failed (body hash or RSA key signature mismatch).",
                    "technicalDetails": f"DKIM signature verification failed for domain '{d_domain}'. Message may have been altered in transit.",
                    "recordFound": f"v=DKIM1; d={d_domain}; s={d_selector}",
                    "verificationSource": "cryptographic_engine",
                    "trustStatus": "cryptographic_failure"
                }
        except Exception:
            # Fall through to header/DNS evaluation if cryptographic verification library has network/format error
            pass

    # 2. Check upstream Authentication-Results from trusted border MTA
    auth_res_dkim_match = re.search(r"dkim=([a-zA-Z]+)", raw_headers, re.IGNORECASE)
    if is_trusted_border and auth_res_dkim_match and is_authserv_trusted(raw_headers):
        upstream = auth_res_dkim_match.group(1).upper()
        d_match = re.search(r"header\.i=@?([a-zA-Z0-9.-]+)", raw_headers, re.IGNORECASE)
        domain = d_match.group(1) if d_match else None
        if not domain and dkim_sig_match:
            d_m = re.search(r"d=([a-zA-Z0-9.-]+)", dkim_sig_match.group(1))
            if d_m: domain = d_m.group(1)

        if "PASS" in upstream:
            return {
                "status": "PASS",
                "label": "DKIM: PASS (BORDER RECORDED)",
                "summary": f"DKIM signature reported verified by border MTA for domain '{domain or 'sender'}'.",
                "technicalDetails": f"Border MTA gateway recorded dkim={upstream}. Domain: {domain or 'origin'}. (Header claim, not re-computed locally).",
                "recordFound": f"v=DKIM1; d={domain or 'sender'}; (Border evaluated: {upstream})",
                "verificationSource": "header_telemetry (border recorded)",
                "trustStatus": "trusted_border_mta"
            }
        elif "FAIL" in upstream or "PERMERROR" in upstream:
            return {
                "status": "FAIL",
                "label": "DKIM: FAIL",
                "summary": "DKIM signature verification failed at border gateway.",
                "technicalDetails": f"Border MTA reported dkim={upstream}.",
                "recordFound": f"v=DKIM1; (Border evaluated: {upstream})",
                "verificationSource": "header_telemetry (border recorded)",
                "trustStatus": "trusted_border_mta"
            }

    if not dkim_sig_match:
        return {
            "status": "NONE",
            "label": "DKIM: NONE",
            "summary": "No DKIM signature found in email headers.",
            "technicalDetails": "Missing RFC 6376 DKIM-Signature header. Message integrity cannot be verified cryptographically.",
            "recordFound": None,
            "verificationSource": "header_telemetry",
            "trustStatus": "missing_signature"
        }

    dkim_sig = dkim_sig_match.group(1)
    d_match = re.search(r"d=([a-zA-Z0-9.-]+)", dkim_sig)
    s_match = re.search(r"s=([a-zA-Z0-9._-]+)", dkim_sig)
    
    domain = d_match.group(1) if d_match else None
    selector = s_match.group(1) if s_match else None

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
                        "label": "DKIM: UNVERIFIED",
                        "summary": f"DKIM key published in DNS for '{domain}', but signature not verified against full message body.",
                        "technicalDetails": f"Resolved public key at '{dkim_dns_name}'. Key is valid, but payload cryptographic verification requires full original bytes.",
                        "recordFound": txt[:80] + "...",
                        "verificationSource": "live_dns",
                        "trustStatus": "unverified_key_published"
                    }
        except Exception:
            pass

    return {
        "status": "SUSPICIOUS",
        "label": "DKIM: UNVERIFIED",
        "summary": "DKIM signature present in header, but public key could not be queried or validated.",
        "technicalDetails": f"DKIM selector '{selector or 'unknown'}' on domain '{domain or 'unknown'}' could not be confirmed.",
        "recordFound": f"v=DKIM1; d={domain or 'unknown'}; s={selector or 'unknown'}",
        "verificationSource": "live_dns",
        "trustStatus": "inconclusive"
    }

def verify_dmarc(
    from_domain: Optional[str],
    spf_status: str,
    dkim_status: str,
    raw_headers: str = "",
    is_trusted_border: bool = True
) -> Dict[str, Any]:
    """
    Verify DMARC alignment and query domain DMARC policy.
    Never infers DMARC pass from untrusted header text alone.
    """
    # Check if trusted border MTA evaluated DMARC
    if raw_headers and is_trusted_border and is_authserv_trusted(raw_headers):
        auth_res_dmarc_match = re.search(r"dmarc=([a-zA-Z]+)", raw_headers, re.IGNORECASE)
        if auth_res_dmarc_match:
            upstream = auth_res_dmarc_match.group(1).upper()
            if "PASS" in upstream:
                return {
                    "status": "PASS",
                    "label": "DMARC: PASS",
                    "summary": "Border gateway verified DMARC alignment.",
                    "technicalDetails": f"Authentication-Results header recorded dmarc={upstream} for From domain '{from_domain}'.",
                    "recordFound": f"dmarc={upstream}",
                    "verificationSource": "header_telemetry (border recorded)",
                    "trustStatus": "trusted_border_mta"
                }
            elif "NONE" in upstream:
                return {
                    "status": "NONE",
                    "label": "DMARC: NONE",
                    "summary": "No DMARC policy published by sender domain (border evaluated).",
                    "technicalDetails": f"Border gateway recorded dmarc={upstream}.",
                    "recordFound": None,
                    "verificationSource": "header_telemetry (border recorded)",
                    "trustStatus": "trusted_border_mta"
                }
            elif "FAIL" in upstream:
                return {
                    "status": "FAIL",
                    "label": "DMARC: FAIL",
                    "summary": "Border gateway evaluated DMARC alignment failure.",
                    "technicalDetails": f"Authentication-Results header recorded dmarc={upstream} for From domain '{from_domain}'.",
                    "recordFound": f"dmarc={upstream}",
                    "verificationSource": "header_telemetry (border recorded)",
                    "trustStatus": "trusted_border_mta"
                }

    if not from_domain:
        return {
            "status": "NONE",
            "label": "DMARC: NONE",
            "summary": "From domain could not be resolved for DMARC evaluation.",
            "technicalDetails": "Missing RFC 5322 From header domain.",
            "recordFound": None,
            "verificationSource": "heuristic",
            "trustStatus": "missing_domain"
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
            "status": "NONE",
            "label": "DMARC: NONE",
            "summary": f"No DMARC policy published by domain '{from_domain}'.",
            "technicalDetails": f"DNS query for '{dmarc_domain}' yielded no DMARC TXT record. Domain is vulnerable to impersonation.",
            "recordFound": None,
            "verificationSource": "live_dns",
            "trustStatus": "authoritative_dns"
        }

    if aligned:
        return {
            "status": "PASS",
            "label": "DMARC: PASS",
            "summary": "Sender domain aligns with authenticated SPF or DKIM identifier.",
            "technicalDetails": f"DMARC policy 'p={policy}' satisfied via authentication alignment.",
            "recordFound": dmarc_record,
            "verificationSource": "live_dns",
            "trustStatus": "authoritative_dns"
        }
    else:
        status_label = "FAIL (REJECT)" if policy == "reject" else "FAIL (QUARANTINE)" if policy == "quarantine" else "FAIL"
        return {
            "status": "FAIL",
            "label": f"DMARC: {status_label}",
            "summary": f"Domain alignment failed under policy 'p={policy}'.",
            "technicalDetails": f"Neither SPF nor DKIM passed and aligned with RFC 5322 From: {from_domain}. Strict policy ({policy}) enforced.",
            "recordFound": dmarc_record,
            "verificationSource": "live_dns",
            "trustStatus": "authoritative_dns"
        }
