import io
import json
import secrets
from datetime import datetime, timezone
from typing import Dict, Any, Optional
from sqlalchemy.orm import Session

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
    KeepTogether
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

from ..models.report import ReportModel
from ..models.audit import AuditLogModel
from ..core.security import FORENSIC_INTEGRITY_DISCLAIMER
from .ioc_service import validate_and_classify_iocs, generate_stix21_bundle, generate_ioc_csv, generate_ioc_txt


def generate_case_pdf(
    case_data: Dict[str, Any],
    report_id: str,
    author: str = "TRACE-X Forensic Engine (Automated SOC Tier 2)"
) -> bytes:
    """
    Generate an authentic digital forensic PDF dossier using ReportLab.
    Includes full incident metadata, authentication breakdown, network attribution,
    IOC indicators, detected risk signals, remediation actions, and chain of custody disclaimer.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()

    # Custom styles
    header_title_style = ParagraphStyle(
        'HeaderTitle',
        parent=styles['Heading1'],
        fontSize=16,
        leading=20,
        textColor=colors.HexColor('#0F172A'),
        fontName='Helvetica-Bold'
    )
    section_title_style = ParagraphStyle(
        'SectionTitle',
        parent=styles['Heading2'],
        fontSize=11,
        leading=15,
        textColor=colors.HexColor('#1E3A8A'),
        fontName='Helvetica-Bold',
        spaceBefore=8,
        spaceAfter=4
    )
    body_style = ParagraphStyle(
        'BodyDark',
        parent=styles['Normal'],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor('#334155'),
        fontName='Helvetica'
    )
    body_bold = ParagraphStyle(
        'BodyBold',
        parent=body_style,
        fontName='Helvetica-Bold',
        textColor=colors.HexColor('#0F172A')
    )
    summary_style = ParagraphStyle(
        'SummaryText',
        parent=styles['Normal'],
        fontSize=9,
        leading=14,
        textColor=colors.HexColor('#1E293B'),
        fontName='Helvetica-Oblique'
    )
    disclaimer_style = ParagraphStyle(
        'DisclaimerText',
        parent=styles['Normal'],
        fontSize=7,
        leading=10,
        textColor=colors.HexColor('#64748B'),
        fontName='Helvetica'
    )

    elements = []

    case_id = case_data.get("caseId", "CASE-UNKNOWN")
    verdict = case_data.get("verdict", "Suspicious")
    risk_score = case_data.get("riskScore", 50)
    subject = case_data.get("subject", "N/A")
    date_str = case_data.get("date") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Determine verdict color
    verdict_bg = colors.HexColor('#FEE2E2')
    verdict_text = colors.HexColor('#991B1B')
    if str(verdict).lower() in ('clean', 'safe', 'genuine'):
        verdict_bg = colors.HexColor('#DCFCE7')
        verdict_text = colors.HexColor('#166534')
    elif str(verdict).lower() in ('suspicious', 'review'):
        verdict_bg = colors.HexColor('#FEF3C7')
        verdict_text = colors.HexColor('#92400E')

    # Top Header
    elements.append(Paragraph("TRACE-X FORENSICS LAB — DIGITAL INCIDENT DOSSIER", header_title_style))
    elements.append(Paragraph(f"Dossier Reference: {report_id} | Security Classification: STRICT SOC / CHAIN-OF-CUSTODY", disclaimer_style))
    elements.append(Spacer(1, 6))
    elements.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#2563EB'), spaceAfter=8))

    # Case Metadata Table
    meta_data = [
        [
            Paragraph("Case Identifier", body_bold),
            Paragraph(str(case_id), body_style),
            Paragraph("Verdict & Score", body_bold),
            Paragraph(f"<b>{verdict.upper()}</b> ({risk_score}/100)", ParagraphStyle('V', parent=body_style, textColor=verdict_text))
        ],
        [
            Paragraph("Incident Date", body_bold),
            Paragraph(str(date_str), body_style),
            Paragraph("Investigator", body_bold),
            Paragraph(str(author), body_style)
        ],
        [
            Paragraph("Subject", body_bold),
            Paragraph(str(subject)[:60], body_style),
            Paragraph("Generated At", body_bold),
            Paragraph(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"), body_style)
        ]
    ]
    meta_table = Table(meta_data, colWidths=[90, 180, 90, 180])
    meta_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('PADDING', (0, 0), (-1, -1), 5),
        ('VALIGN', (0, 0), (-1, -1), 'TOP')
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 10))

    # 1. Executive Summary
    elements.append(Paragraph("1. EXECUTIVE INCIDENT SUMMARY", section_title_style))
    summary_text = case_data.get("summary") or "Automated forensic triage performed. No narrative summary recorded."
    summary_table = Table([[Paragraph(summary_text, summary_style)]], colWidths=[540])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F1F5F9')),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#CBD5E1')),
        ('PADDING', (0, 0), (-1, -1), 8)
    ]))
    elements.append(summary_table)
    elements.append(Spacer(1, 8))

    # 2. Transport & Header Telemetry
    elements.append(Paragraph("2. TRANSPORT & HEADER TELEMETRY", section_title_style))
    hdr_data = [
        [Paragraph("From Header", body_bold), Paragraph(str(case_data.get("from", "N/A")), body_style)],
        [Paragraph("Reply-To", body_bold), Paragraph(str(case_data.get("replyTo", "N/A")), body_style)],
        [Paragraph("Return-Path", body_bold), Paragraph(str(case_data.get("returnPath", "N/A")), body_style)],
        [Paragraph("Message-ID", body_bold), Paragraph(str(case_data.get("messageId", "N/A")), body_style)],
        [Paragraph("Received Time", body_bold), Paragraph(str(case_data.get("receivedTime", "N/A")), body_style)]
    ]
    hdr_table = Table(hdr_data, colWidths=[110, 430])
    hdr_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#F8FAFC')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('PADDING', (0, 0), (-1, -1), 4)
    ]))
    elements.append(hdr_table)
    elements.append(Spacer(1, 8))

    # 3. Cryptographic Authentication Telemetry
    elements.append(Paragraph("3. CRYPTOGRAPHIC & PROTOCOL AUTHENTICATION (RFC 7208 / 6376 / 7489)", section_title_style))
    auth = case_data.get("auth", {})
    spf = auth.get("spf", {})
    dkim = auth.get("dkim", {})
    dmarc = auth.get("dmarc", {})

    auth_data = [
        [Paragraph("Protocol", body_bold), Paragraph("Status", body_bold), Paragraph("Technical Evaluation", body_bold)],
        [
            Paragraph("SPF (Sender Policy Framework)", body_style),
            Paragraph(f"<b>{spf.get('status', 'N/A').upper()}</b>", body_style),
            Paragraph(spf.get("summary") or spf.get("label") or "No SPF evaluation telemetry", body_style)
        ],
        [
            Paragraph("DKIM (DomainKeys Identified Mail)", body_style),
            Paragraph(f"<b>{dkim.get('status', 'N/A').upper()}</b>", body_style),
            Paragraph(dkim.get("summary") or dkim.get("label") or "No DKIM signature verified", body_style)
        ],
        [
            Paragraph("DMARC (Domain Message Authentication)", body_style),
            Paragraph(f"<b>{dmarc.get('status', 'N/A').upper()}</b>", body_style),
            Paragraph(dmarc.get("summary") or dmarc.get("label") or "No DMARC policy evaluated", body_style)
        ]
    ]
    auth_table = Table(auth_data, colWidths=[160, 90, 290])
    auth_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F5F9')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('PADDING', (0, 0), (-1, -1), 5),
        ('VALIGN', (0, 0), (-1, -1), 'TOP')
    ]))
    elements.append(auth_table)
    elements.append(Spacer(1, 8))

    # 4. Primary Infrastructure & Geolocation Attribution
    elements.append(Paragraph("4. PRIMARY INFRASTRUCTURE & NETWORK ATTRIBUTION", section_title_style))
    infra = case_data.get("primaryInfrastructure", {})
    infra_data = [
        [
            Paragraph("Originating IP", body_bold),
            Paragraph(str(infra.get("ip", "N/A")), body_style),
            Paragraph("Location", body_bold),
            Paragraph(f"{infra.get('city', '')}, {infra.get('country', 'N/A')}".strip(", "), body_style)
        ],
        [
            Paragraph("ASN / Routing", body_bold),
            Paragraph(str(infra.get("asn", "N/A")), body_style),
            Paragraph("ISP / Carrier", body_bold),
            Paragraph(str(infra.get("isp", "N/A")), body_style)
        ],
        [
            Paragraph("Reverse DNS", body_bold),
            Paragraph(str(infra.get("reverseDns", "N/A")), body_style),
            Paragraph("Infrastructure Type", body_bold),
            Paragraph(str(infra.get("hosting", "N/A")), body_style)
        ]
    ]
    infra_table = Table(infra_data, colWidths=[100, 170, 100, 170])
    infra_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('PADDING', (0, 0), (-1, -1), 4)
    ]))
    elements.append(infra_table)
    elements.append(Spacer(1, 8))

    # 4b. Chronological Delivery Server Route
    hops = case_data.get("infrastructureHops") or []
    if hops:
        elements.append(Paragraph("4. CHRONOLOGICAL EMAIL TRANSMISSION & HOP ROUTE", section_title_style))
        hop_rows = [
            [
                Paragraph("Hop #", body_bold),
                Paragraph("Server / Hostname", body_bold),
                Paragraph("IP Address", body_bold),
                Paragraph("Role & Classification", body_bold),
                Paragraph("Protocol / Latency", body_bold)
            ]
        ]
        for h in hops[:6]:
            role_text = f"<b>{h.get('role_category', 'relay')}</b><br/>{h.get('trust_classification', 'Intermediate Relay')}"
            hop_rows.append([
                Paragraph(f"[{h.get('hop_number', len(hop_rows))}]", body_bold),
                Paragraph(str(h.get('server_name') or h.get('hostname') or 'Internal Relay')[:35], body_style),
                Paragraph(str(h.get('ip', 'N/A')), body_style),
                Paragraph(role_text, body_style),
                Paragraph(f"{h.get('protocol', 'SMTP')} ({h.get('latency', '+0ms')})", body_style)
            ])
        hop_table = Table(hop_rows, colWidths=[40, 140, 120, 140, 100])
        hop_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F5F9')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
            ('PADDING', (0, 0), (-1, -1), 3.5),
            ('VALIGN', (0, 0), (-1, -1), 'TOP')
        ]))
        elements.append(hop_table)
        elements.append(Paragraph("<i>Note: Delivery hops visualize transmission sequence between MTAs, not physical network cables.</i>", disclaimer_style))
        elements.append(Spacer(1, 6))

    # 5. Indicators of Compromise (IOCs) - Curated & Validated
    elements.append(Paragraph("5. OBSERVED INDICATORS OF COMPROMISE (IOCS)", section_title_style))
    validated_ioc_pkg = validate_and_classify_iocs(case_data)
    all_indicators = validated_ioc_pkg.get("indicators", {}).get("all", [])

    ioc_rows = [
        [
            Paragraph("Type", body_bold),
            Paragraph("Observed Indicator", body_bold),
            Paragraph("Threat Classification", body_bold),
            Paragraph("Severity & Confidence", body_bold),
            Paragraph("Forensic Reason", body_bold)
        ]
    ]

    for ind in all_indicators[:8]:
        cl = ind.get("classification", "Informational")
        cl_color = '#DC2626' if cl == 'Confirmed malicious' else '#D97706' if cl == 'Suspicious' else '#2563EB' if cl == 'Benign infrastructure' else '#64748B'
        ioc_rows.append([
            Paragraph(str(ind.get("type", "Unknown")), body_style),
            Paragraph(f"<b>{ind.get('value')}</b>", body_style),
            Paragraph(f"<font color='{cl_color}'><b>{cl}</b></font>", body_style),
            Paragraph(f"{ind.get('severity', 'Low')} ({ind.get('confidence', 0)}%)", body_style),
            Paragraph(str(ind.get("reason", "N/A"))[:75], body_style)
        ])

    if len(ioc_rows) == 1:
        ioc_rows.append([
            Paragraph("Artifacts", body_style),
            Paragraph("No external indicators extracted.", body_style),
            Paragraph("N/A", body_style),
            Paragraph("N/A", body_style),
            Paragraph("No threat indicators identified.", body_style)
        ])

    ioc_table = Table(ioc_rows, colWidths=[65, 140, 110, 85, 140])
    ioc_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F5F9')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ('PADDING', (0, 0), (-1, -1), 3.5),
        ('VALIGN', (0, 0), (-1, -1), 'TOP')
    ]))
    elements.append(ioc_table)
    elements.append(Spacer(1, 8))

    # 6. Recommended Next Steps
    rec_actions = case_data.get("recommendedActions", [])
    if rec_actions:
        elements.append(Paragraph("6. RECOMMENDED REMEDIATION & CONTAINMENT ACTIONS", section_title_style))
        act_rows = [[Paragraph("Priority", body_bold), Paragraph("Recommended Operational Action", body_bold)]]
        for act in rec_actions[:4]:
            act_rows.append([
                Paragraph(str(act.get("priority", "Medium")), body_style),
                Paragraph(str(act.get("action", "")), body_style)
            ])
        act_table = Table(act_rows, colWidths=[80, 460])
        act_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F5F9')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
            ('PADDING', (0, 0), (-1, -1), 4)
        ]))
        elements.append(act_table)
        elements.append(Spacer(1, 8))

    # 7. Chain of Custody & Legal Notice
    elements.append(Spacer(1, 6))
    elements.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#94A3B8'), spaceAfter=6))
    elements.append(Paragraph("CHAIN OF CUSTODY & FORENSIC INTEGRITY NOTICE", ParagraphStyle('FTitle', parent=body_bold, fontSize=8, textColor=colors.HexColor('#475569'))))
    elements.append(Paragraph(FORENSIC_INTEGRITY_DISCLAIMER, disclaimer_style))

    doc.build(elements)
    return buffer.getvalue()


def generate_case_report(
    db: Session,
    case_data: Dict[str, Any],
    report_format: str = "PDF",
    author: str = "TRACE-X Forensic Engine (Automated SOC Tier 2)"
) -> Dict[str, Any]:
    """
    Generate structured forensic dossier for an investigation case.
    Supports PDF/Text dossier, JSON, and STIX 2.1 threat intelligence bundles.
    """
    case_id = case_data.get("caseId", "CASE-UNKNOWN")
    verdict = case_data.get("verdict", "Suspicious")
    risk_score = case_data.get("riskScore", 50)
    now_utc = datetime.now(timezone.utc)
    report_id = f"REP-{now_utc.year}-{int(now_utc.timestamp() * 1000) % 900000 + 100000}-{secrets.token_hex(2).upper()}"
    title = f"Forensic Dossier: {case_id}"

    # Build Content based on format
    if report_format in ("STIX", "STIX 2.1"):
        report_format = "STIX 2.1"
        ioc_pkg = validate_and_classify_iocs(case_data)
        stix_bundle = generate_stix21_bundle(ioc_pkg)
        content = json.dumps(stix_bundle, indent=2)
        summary = f"STIX 2.1 CTI bundle containing {len(stix_bundle.get('objects', []))} objects extracted from {case_id}."

    elif report_format == "CSV":
        ioc_pkg = validate_and_classify_iocs(case_data)
        content = generate_ioc_csv(ioc_pkg)
        summary = f"RFC-4180 CSV Indicators of Compromise package for {case_id}."

    elif report_format == "TXT":
        ioc_pkg = validate_and_classify_iocs(case_data)
        content = generate_ioc_txt(ioc_pkg)
        summary = f"Plain text threat intelligence export for {case_id}."

    elif report_format == "JSON":
        content = json.dumps(case_data, indent=2)
        summary = f"Complete structured forensic JSON export for {case_id}."

    else:
        # PDF / Formatted Text Dossier
        lines = [
            "=" * 72,
            f"TRACE-X DIGITAL FORENSIC INCIDENT DOSSIER - {report_id}",
            "=" * 72,
            f"Case Reference:        {case_id}",
            f"Threat Verdict:        {verdict} (Risk Score: {risk_score}/100)",
            f"Subject:               {case_data.get('subject', 'N/A')}",
            f"From Header:           {case_data.get('from', 'N/A')}",
            f"Return-Path:           {case_data.get('returnPath', 'N/A')}",
            f"Generated:             {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"Forensic Investigator: {author}",
            "-" * 72,
            "\nEXECUTIVE SUMMARY:",
            case_data.get("summary", "No summary recorded."),
            "\nAUTHENTICATION TELEMETRY (RFC 7208 / RFC 6376 / RFC 7489):",
            f"  • SPF:   {case_data.get('auth', {}).get('spf', {}).get('label', 'N/A')} - {case_data.get('auth', {}).get('spf', {}).get('summary', '')}",
            f"  • DKIM:  {case_data.get('auth', {}).get('dkim', {}).get('label', 'N/A')} - {case_data.get('auth', {}).get('dkim', {}).get('summary', '')}",
            f"  • DMARC: {case_data.get('auth', {}).get('dmarc', {}).get('label', 'N/A')} - {case_data.get('auth', {}).get('dmarc', {}).get('summary', '')}",
            "\nPRIMARY INFRASTRUCTURE NODE:",
            f"  • IP Address:   {case_data.get('primaryInfrastructure', {}).get('ip', 'N/A')}",
            f"  • Location:     {case_data.get('primaryInfrastructure', {}).get('city', '')}, {case_data.get('primaryInfrastructure', {}).get('country', '')}",
            f"  • ASN / ISP:    {case_data.get('primaryInfrastructure', {}).get('asn', '')} ({case_data.get('primaryInfrastructure', {}).get('isp', '')})",
            "\nDETECTED RISK SIGNALS:"
        ]
        for sig in case_data.get("signals", []):
            lines.append(f"  [{sig.get('severity', '').upper()}] {sig.get('title')}: {sig.get('explanation')}")

        lines.append("\nRECOMMENDED REMEDIATION ACTIONS:")
        for act in case_data.get("recommendedActions", []):
            lines.append(f"  [{act.get('priority', '').upper()}] {act.get('action')}")

        lines.append("\n" + "-" * 72)
        lines.append("FORENSIC LEGAL & CHAIN OF CUSTODY NOTICE:")
        lines.append(FORENSIC_INTEGRITY_DISCLAIMER)
        lines.append("=" * 72)

        content = "\n".join(lines)
        summary = f"Automated forensic export containing header anomalies, IOCs, SPF/DKIM/DMARC breakdown, and remediation plan for {case_id}."

    # Persist Report to DB
    report_model = ReportModel(
        report_id=report_id,
        case_id=case_id,
        title=title,
        threat_level=verdict,
        risk_score=risk_score,
        format=report_format,
        summary=summary,
        content=content,
        author=author
    )
    db.add(report_model)

    # Audit log
    audit = AuditLogModel(
        action="REPORT_GENERATED",
        resource_type="FORENSIC_REPORT",
        resource_id=report_id,
        metadata_json={
            "caseId": case_id,
            "format": report_format,
            "threatLevel": verdict,
            "riskScore": risk_score
        }
    )
    db.add(audit)
    db.commit()
    db.refresh(report_model)

    return report_model.to_dict()
