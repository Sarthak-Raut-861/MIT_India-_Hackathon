"""DPBI incident notification + Proof-of-Erasure certificates (ReportLab)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle, HRFlowable

REPORT_DIR = Path(__file__).resolve().parent.parent / "data" / "reports"

NAVY = colors.HexColor("#0b1c2c")
TEAL = colors.HexColor("#0b6b5b")
CRIMSON = colors.HexColor("#8b1e3f")
INK = colors.HexColor("#1b1b1b")
RULE = colors.HexColor("#c5b358")


def _styles():
    ss = getSampleStyleSheet()
    ss.add(ParagraphStyle(name="Kicker", fontName="Times-Bold", fontSize=8, textColor=CRIMSON, leading=11, tracking=1))
    ss.add(ParagraphStyle(name="DocTitle", fontName="Times-Bold", fontSize=16, leading=20, textColor=NAVY, spaceAfter=4))
    ss.add(ParagraphStyle(name="Sub", fontName="Times-Italic", fontSize=10, leading=13, textColor=INK, spaceAfter=8))
    ss.add(ParagraphStyle(name="Body", fontName="Times-Roman", fontSize=10, leading=14, textColor=INK, spaceAfter=6))
    ss.add(ParagraphStyle(name="H", fontName="Times-Bold", fontSize=11, leading=14, textColor=NAVY, spaceBefore=8, spaceAfter=4))
    ss.add(ParagraphStyle(name="Fine", fontName="Times-Roman", fontSize=8, leading=11, textColor=colors.HexColor("#333333")))
    ss.add(ParagraphStyle(name="Mono", fontName="Courier", fontSize=8, leading=11, textColor=INK))
    return ss


def _fmt_inr(n: int) -> str:
    cr = n / 10_000_000
    if cr >= 1:
        return f"₹ {cr:,.2f} crore"
    return f"₹ {n:,.0f}"


def _table(rows, col_widths):
    t = Table(rows, colWidths=col_widths)
    t.setStyle(
        TableStyle(
            [
                ("FONTNAME", (0, 0), (-1, 0), "Times-Bold"),
                ("FONTNAME", (0, 1), (-1, -1), "Times-Roman"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("TEXTCOLOR", (0, 1), (-1, -1), INK),
                ("ALIGN", (0, 0), (-1, 0), "LEFT"),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#b9c0c7")),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f1ea")]),
            ]
        )
    )
    return t


def export_dpbi(incident: dict[str, Any], posture: dict[str, Any] | None = None) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / f"DPBI-{incident['id']}.pdf"
    ss = _styles()
    story = []
    story.append(Paragraph("CONFIDENTIAL — FOR SUBMISSION TO THE DATA PROTECTION BOARD OF INDIA", ss["Kicker"]))
    story.append(Paragraph("Intimation of Personal Data Breach", ss["DocTitle"]))
    story.append(
        Paragraph(
            "Under Section 8(6) of the Digital Personal Data Protection Act, 2023, "
            "read with the Draft DPDP Rules — Form of notice to the Board and to affected Data Principals.",
            ss["Sub"],
        )
    )
    story.append(HRFlowable(width="100%", thickness=1.2, color=RULE, spaceAfter=8))
    story.append(Paragraph("1. Data Fiduciary", ss["H"]))
    story.append(
        Paragraph(
            "NovaBharat Digital Private Limited (CIN: U72900MH2022PTCDEMO), "
            "registered office: Pune, Maharashtra. Significant Data Fiduciary (self-assessed for this demonstration). "
            "DPO: DataSentinel Autonomous Officer (demo).",
            ss["Body"],
        )
    )
    risk = incident.get("risk") or {}
    story.append(Paragraph("2. Particulars of the incident", ss["H"]))
    rows = [
        ["Field", "Particulars"],
        ["Notice ID", incident.get("id", "")],
        ["UTC timestamp", incident.get("ts", "")],
        ["System / service", f"{incident.get('service_name')}  {incident.get('endpoint')}"],
        ["Nature", ", ".join({v.get('code','') for v in incident.get('violations') or []}) or "—"],
        ["PII categories", ", ".join({f.get('pii_type','') for f in incident.get('findings') or []}) or "—"],
        ["Destination observed", incident.get("destination") or "—"],
        ["Risk score / tier", f"{risk.get('score', '—')} / {risk.get('tier', '—')}"],
        ["Estimated statutory exposure", _fmt_inr(int(risk.get("exposure_inr") or 0))],
        ["Auto-Heal status", "INTERCEPTED (plaintext did not land)" if incident.get("autohealed") else "NOT INTERCEPTED"],
        ["DPDPA sections", ", ".join({v.get('dpdpa_section','') for v in incident.get('violations') or []})],
    ]
    story.append(_table(rows, [55 * mm, 125 * mm]))
    story.append(Paragraph("3. Narrative (deterministic legal translation)", ss["H"]))
    story.append(Paragraph(incident.get("explanation") or "—", ss["Body"]))
    story.append(Paragraph("4. Categories of Data Principals likely affected", ss["H"]))
    story.append(
        Paragraph(
            "Registered users of NovaBharat Digital properties (KartSetu, Nivaas, PaySetu KYC, Sahayak). "
            "Identifiers are referenced by SHA-256 only in this notice. Raw Aadhaar/PAN is not reproduced.",
            ss["Body"],
        )
    )
    story.append(Paragraph("5. Remedial measures taken and proposed", ss["H"]))
    bullets = [
        "In-flight Auto-Heal reverse proxy (format-preserving encryption) armed on the trust boundary.",
        "Policy-as-Code contract re-asserted for the offending endpoint; blocked fields enforced.",
        "Producer-side GitHub pull request opened with SDK middleware to stop recurrence.",
        "Crypto-shredding available per Data Principal (AES-256-GCM K_user deletion) upon request.",
        "Synthetic verification probe scheduled; Proof-of-Compliance certificate to follow.",
    ]
    for b in bullets:
        story.append(Paragraph(f"• {b}", ss["Body"]))
    story.append(Paragraph("6. Integrity", ss["H"]))
    story.append(
        Paragraph(
            f"This document is generated by DataSentinel from audit metadata. "
            f"Incident SHA-256 (metadata): see footer. Lineage path: "
            f"{' → '.join(incident.get('lineage_path') or [])}.",
            ss["Fine"],
        )
    )
    story.append(Spacer(1, 16))
    story.append(Paragraph("For the Data Fiduciary", ss["Body"]))
    story.append(Paragraph("________________________________", ss["Body"]))
    story.append(Paragraph("Data Protection Officer — NovaBharat Digital Pvt. Ltd.", ss["Fine"]))
    story.append(Spacer(1, 10))
    story.append(
        Paragraph(
            "This demonstration artefact is not a filed notice. It shows the exact packet a DPO would submit.",
            ss["Fine"],
        )
    )

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, A4[1] - 12 * mm, A4[0], 12 * mm, fill=1, stroke=0)
        canvas.setFillColor(colors.white)
        canvas.setFont("Times-Bold", 8)
        canvas.drawString(18 * mm, A4[1] - 8 * mm, "DATASENTINEL  ·  DPDPA 2023  ·  DPBI INTIMATION PACK")
        canvas.setFillColor(TEAL)
        canvas.rect(0, 0, A4[0], 10 * mm, fill=1, stroke=0)
        canvas.setFillColor(colors.white)
        canvas.setFont("Courier", 7)
        canvas.drawString(18 * mm, 4 * mm, f"INCIDENT {incident.get('id')}  ·  page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=16 * mm,
        title=f"DPBI Notice {incident.get('id')}",
        author="DataSentinel",
    )
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return path


def export_erasure_proof(proof: dict[str, Any]) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / f"{proof['proof_id']}.pdf"
    ss = _styles()
    story = []
    story.append(Paragraph("CRYPTOGRAPHIC PROOF OF ERASURE", ss["Kicker"]))
    story.append(Paragraph("Certificate of Destruction of K_user", ss["DocTitle"]))
    story.append(
        Paragraph(
            "Issued under DPDPA 2023 Section 8(7) and the Data Principal's right to erasure. "
            "Destruction of the AES-256-GCM principal key renders all extant ciphertext unreadable.",
            ss["Sub"],
        )
    )
    story.append(HRFlowable(width="100%", thickness=1.2, color=RULE, spaceAfter=8))
    rows = [
        ["Field", "Value"],
        ["Proof ID", proof.get("proof_id", "")],
        ["Principal ID", proof.get("principal_id", "")],
        ["Key ID destroyed", proof.get("key_id", "")],
        ["Algorithm", proof.get("alg", "AES-256-GCM")],
        ["Action", proof.get("action", "CRYPTO_SHRED")],
        ["Timestamp (UTC)", proof.get("ts", "")],
        ["SHA-256", proof.get("sha256", "")],
        ["HMAC-SHA256 signature", (proof.get("signature") or "")[:32] + "…"],
    ]
    story.append(_table(rows, [50 * mm, 130 * mm]))
    story.append(Paragraph("Statement", ss["H"]))
    story.append(Paragraph(proof.get("statement") or "", ss["Body"]))
    story.append(
        Paragraph(
            "Verification procedure: present this certificate and the principal ID to DataSentinel. "
            "A decrypt attempt against any vault label for this principal MUST return KEY_DESTROYED. "
            "Re-derivation of K_user is information-theoretically infeasible assuming AES-256 and a 256-bit random key.",
            ss["Body"],
        )
    )

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, A4[1] - 12 * mm, A4[0], 12 * mm, fill=1, stroke=0)
        canvas.setFillColor(colors.white)
        canvas.setFont("Times-Bold", 8)
        canvas.drawString(18 * mm, A4[1] - 8 * mm, "DATASENTINEL  ·  PROOF OF ERASURE  ·  SHA-256 SIGNED")
        canvas.setFillColor(TEAL)
        canvas.rect(0, 0, A4[0], 10 * mm, fill=1, stroke=0)
        canvas.setFillColor(colors.white)
        canvas.setFont("Courier", 7)
        canvas.drawString(18 * mm, 4 * mm, proof.get("proof_id", ""))
        canvas.restoreState()

    doc = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=16 * mm,
        title=proof.get("proof_id"),
        author="DataSentinel",
    )
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return path
