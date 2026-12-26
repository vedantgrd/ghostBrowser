"""Forensic report generation in JSON, CSV, and PDF (ReportLab with pure-Python fallback)."""

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, Tuple
from sqlalchemy.orm import Session

from ..config import REPORTS_DIR
from ..models import Investigation, EvidenceFile, Artifact, TimelineEvent, EvidenceRelationship, Finding, AuditLog


def _collect_report_data(db: Session, investigation_id: str) -> Dict[str, Any]:
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise ValueError("Investigation not found.")

    evidence = db.query(EvidenceFile).filter(EvidenceFile.investigation_id == investigation_id).all()
    artifacts = db.query(Artifact).filter(Artifact.investigation_id == investigation_id).all()
    findings = db.query(Finding).filter(Finding.investigation_id == investigation_id).all()
    relationships = db.query(EvidenceRelationship).filter(EvidenceRelationship.investigation_id == investigation_id).all()
    events = (
        db.query(TimelineEvent)
        .filter(TimelineEvent.investigation_id == investigation_id)
        .order_by(TimelineEvent.timestamp.asc().nullslast())
        .all()
    )
    audits = (
        db.query(AuditLog)
        .filter(AuditLog.investigation_id == investigation_id)
        .order_by(AuditLog.timestamp.asc())
        .all()
    )

    recovered = [a for a in artifacts if a.evidence_status == "recovered"]
    status_counts: Dict[str, int] = {}
    type_counts: Dict[str, int] = {}
    for a in artifacts:
        status_counts[a.evidence_status] = status_counts.get(a.evidence_status, 0) + 1
        type_counts[a.artifact_type] = type_counts.get(a.artifact_type, 0) + 1

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "disclaimer": (
            "Forensic findings are strictly limited by the quality, completeness, and integrity of the supplied evidence. "
            "GhostBrowser distinguishes confirmed surviving records, recovered deleted remnants, correlated evidence, "
            "and uncertain findings. Recovered or correlated artifacts alone do not prove user intent."
        ),
        "investigation": {
            "id": inv.id,
            "name": inv.name,
            "case_reference": inv.case_reference,
            "description": inv.description,
            "browser_type": inv.browser_type,
            "status": inv.status,
            "created_at": inv.created_at.isoformat() if inv.created_at else None,
        },
        "summary": {
            "evidence_files": len(evidence),
            "total_artifacts": len(artifacts),
            "recovered_records": len(recovered),
            "relationships": len(relationships),
            "findings": len(findings),
            "timeline_events": len(events),
            "by_status": status_counts,
            "by_type": type_counts,
        },
        "evidence_files": [
            {
                "id": e.id,
                "filename": e.filename,
                "file_type": e.file_type,
                "sha256": e.sha256,
                "file_size": e.file_size,
                "integrity_status": e.integrity_status,
                "acquired_at": e.acquired_at.isoformat() if e.acquired_at else None,
            }
            for e in evidence
        ],
        "recovered_records": [
            {
                "id": a.id,
                "url": a.url,
                "domain": a.domain,
                "title": a.title,
                "timestamp": a.artifact_timestamp.isoformat() if a.artifact_timestamp else None,
                "recovery_method": a.recovery_method,
                "source_identifier": a.source_identifier,
                "confidence": a.confidence,
            }
            for a in recovered
        ],
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "detection_rule": f.detection_rule,
                "description": f.description,
                "confidence": f.confidence,
                "related_artifact_ids": f.related_artifact_ids,
            }
            for f in findings
        ],
        "timeline": [
            {
                "timestamp": t.timestamp.isoformat() if t.timestamp else None,
                "precision": t.timestamp_precision,
                "event_type": t.event_type,
                "domain": t.domain,
                "description": t.description,
                "evidence_status": t.evidence_status,
                "confidence": t.confidence,
                "artifact_id": t.artifact_id,
            }
            for t in events[:500]
        ],
        "relationships": [
            {
                "source_artifact_id": r.source_artifact_id,
                "target_artifact_id": r.target_artifact_id,
                "relationship_type": r.relationship_type,
                "matching_criteria": r.matching_criteria,
                "confidence": r.confidence,
            }
            for r in relationships[:300]
        ],
        "audit_log": [
            {
                "timestamp": l.timestamp.isoformat() if l.timestamp else None,
                "action": l.action,
                "details": l.details,
            }
            for l in audits
        ],
    }


def generate_report(db: Session, investigation_id: str, fmt: str = "pdf") -> Tuple[Path, str]:
    data = _collect_report_data(db, investigation_id)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_id = investigation_id[:8]

    if fmt == "json":
        out = REPORTS_DIR / f"ghostbrowser_{safe_id}_{ts}.json"
        out.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return out, "application/json"

    if fmt == "csv":
        out = REPORTS_DIR / f"ghostbrowser_{safe_id}_{ts}.csv"
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["timestamp_utc", "precision", "event_type", "evidence_status", "confidence", "domain", "description", "artifact_id"])
        for ev in data["timeline"]:
            writer.writerow([
                ev["timestamp"] or "",
                ev["precision"],
                ev["event_type"],
                ev["evidence_status"],
                ev["confidence"],
                ev["domain"],
                ev["description"],
                ev["artifact_id"] or "",
            ])
        out.write_text(buf.getvalue(), encoding="utf-8")
        return out, "text/csv"

    # PDF generation using ReportLab if installed; otherwise emit a valid minimal PDF
    out = REPORTS_DIR / f"ghostbrowser_{safe_id}_{ts}.pdf"
    try:
        _write_reportlab_pdf(out, data)
    except ImportError:
        _write_minimal_pdf(out, data)
    return out, "application/pdf"


def _write_reportlab_pdf(out: Path, data: Dict[str, Any]):
    from reportlab.lib.pagesizes import letter
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

    doc = SimpleDocTemplate(str(out), pagesize=letter, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("GBTitle", parent=styles["Title"], textColor=colors.HexColor("#1e293b"))
    h2 = ParagraphStyle("GBH2", parent=styles["Heading2"], textColor=colors.HexColor("#334155"), spaceBefore=12)

    story = [
        Paragraph("GhostBrowser — Forensic Investigation Report", title_style),
        Paragraph(f"Investigation: <b>{data['investigation']['name']}</b> | Case Ref: {data['investigation']['case_reference'] or 'N/A'}", styles["Normal"]),
        Paragraph(f"Generated (UTC): {data['generated_at_utc']} | ID: {data['investigation']['id']}", styles["Normal"]),
        Spacer(1, 10),
        Paragraph("Executive Summary", h2),
    ]
    s = data["summary"]
    summary_tbl = Table([
        ["Evidence Files", "Total Artifacts", "Recovered Records", "Correlations", "Findings"],
        [str(s["evidence_files"]), str(s["total_artifacts"]), str(s["recovered_records"]), str(s["relationships"]), str(s["findings"])],
    ])
    summary_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story.append(summary_tbl)

    story.append(Paragraph("Evidence Integrity (SHA-256)", h2))
    ev_rows = [["Filename", "Type", "Integrity", "SHA-256 (prefix)"]]
    for e in data["evidence_files"][:20]:
        ev_rows.append([e["filename"][:32], e["file_type"], e["integrity_status"], e["sha256"][:24] + "..."])
    t_ev = Table(ev_rows, repeatRows=1)
    t_ev.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
    ]))
    story.append(t_ev)

    if data["recovered_records"]:
        story.append(Paragraph("Recovered Deleted Records", h2))
        rec_rows = [["Domain", "Method", "Confidence", "Source Identifier"]]
        for r in data["recovered_records"][:25]:
            rec_rows.append([r["domain"][:28], r["recovery_method"], f"{int(r['confidence']*100)}%", r["source_identifier"][:36]])
        t_rec = Table(rec_rows, repeatRows=1)
        t_rec.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7f1d1d")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ]))
        story.append(t_rec)

    if data["findings"]:
        story.append(Paragraph("Suspicious Activity Findings", h2))
        for f in data["findings"][:15]:
            story.append(Paragraph(f"<b>[{f['severity'].upper()}] {f['title']}</b> ({f['detection_rule']}) — {f['description']}", styles["Normal"]))
            story.append(Spacer(1, 4))

    story.append(Paragraph("Limitations & Disclaimer", h2))
    story.append(Paragraph(data["disclaimer"], styles["Italic"]))
    doc.build(story)


def _write_minimal_pdf(out: Path, data: Dict[str, Any]):
    """Pure-Python valid PDF fallback when ReportLab is not installed."""
    lines = [
        "GhostBrowser Forensic Investigation Report",
        f"Investigation: {data['investigation']['name']}",
        f"Case Ref: {data['investigation']['case_reference'] or 'N/A'}",
        f"Generated UTC: {data['generated_at_utc']}",
        f"Evidence Files: {data['summary']['evidence_files']} | Artifacts: {data['summary']['total_artifacts']} | Recovered: {data['summary']['recovered_records']}",
        f"Relationships: {data['summary']['relationships']} | Findings: {data['summary']['findings']}",
        "",
        "Evidence Integrity (SHA-256):",
    ]
    for e in data["evidence_files"][:12]:
        lines.append(f"  - {e['filename']} ({e['file_type']}, {e['integrity_status']}): {e['sha256'][:32]}...")
    lines.append("")
    lines.append("Recovered Records:")
    for r in data["recovered_records"][:12]:
        lines.append(f"  - {r['domain']} [{r['recovery_method']}, {int(r['confidence']*100)}%] {r['source_identifier']}")
    lines.append("")
    lines.append("Findings:")
    for f in data["findings"][:10]:
        lines.append(f"  - [{f['severity'].upper()}] {f['title']}")
    lines.append("")
    lines.append("Disclaimer: Findings are limited by completeness and integrity of supplied evidence.")

    def _esc(s: str) -> str:
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")[:110]

    text_ops = ["BT", "/F1 10 Tf", "40 760 Td", "14 TL"]
    for ln in lines:
        text_ops.append(f"({_esc(ln)}) Tj T*")
    text_ops.append("ET")
    stream = "\n".join(text_ops).encode("latin-1", errors="replace")

    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream)} >> stream\n".encode("ascii") + stream + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for o in objs:
        offsets.append(len(buf))
        buf.extend(o)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    out.write_bytes(bytes(buf))
