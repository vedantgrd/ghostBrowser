"""Evidence-grounded AI Investigation Assistant.

Operates fully offline using structured evidence analysis by default.
Never fabricates records, always cites Artifact IDs, and explicitly notes uncertainty.
"""

from collections import Counter
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from ..models import Artifact, Finding, EvidenceRelationship, EvidenceFile
from .privacy import sanitize_url_for_ai


def answer_investigation_question(db: Session, investigation_id: str, question: str) -> Dict[str, Any]:
    q = question.lower().strip()
    artifacts: List[Artifact] = db.query(Artifact).filter(Artifact.investigation_id == investigation_id).all()
    findings: List[Finding] = db.query(Finding).filter(Finding.investigation_id == investigation_id).all()
    rels: List[EvidenceRelationship] = db.query(EvidenceRelationship).filter(EvidenceRelationship.investigation_id == investigation_id).all()
    ev_files: List[EvidenceFile] = db.query(EvidenceFile).filter(EvidenceFile.investigation_id == investigation_id).all()

    limitations = [
        "Responses are strictly grounded in extracted records currently stored for this investigation.",
        "Deleted records that were overwritten, vacuumed, or never persisted cannot be recovered or inferred with certainty.",
    ]

    if not artifacts:
        return {
            "answer": "No extracted artifacts are available for this investigation yet. Import evidence files and run analysis first.",
            "evidence_refs": [],
            "mode": "local_evidence_engine",
            "limitations": limitations,
        }

    recovered = [a for a in artifacts if a.evidence_status == "recovered"]
    downloads = [a for a in artifacts if a.artifact_type == "download"]
    indicators = [a for a in artifacts if a.artifact_type == "deletion_indicator"]
    missing_ts = [a for a in artifacts if a.artifact_timestamp is None and a.artifact_type != "deletion_indicator"]

    # Check if question mentions a specific domain in the dataset
    known_domains = sorted({a.domain for a in artifacts if a.domain}, key=len, reverse=True)
    matched_domain = next((d for d in known_domains if d.lower() in q), None)

    if matched_domain:
        dom_arts = [a for a in artifacts if a.domain.lower() == matched_domain.lower()]
        by_type = Counter(a.artifact_type for a in dom_arts)
        by_status = Counter(a.evidence_status for a in dom_arts)
        lines = [
            f"Evidence summary for domain **{matched_domain}** ({len(dom_arts)} artifact(s)):",
            f"- Artifact types: {', '.join(f'{k}={v}' for k, v in by_type.items())}",
            f"- Evidence statuses: {', '.join(f'{k}={v}' for k, v in by_status.items())}",
        ]
        for a in dom_arts[:8]:
            ts = a.artifact_timestamp.isoformat() if a.artifact_timestamp else "missing timestamp"
            lines.append(
                f"- [{a.id[:8]}] `{a.artifact_type}` ({a.evidence_status}, {int(a.confidence*100)}% conf) "
                f"— {sanitize_url_for_ai(a.url) or a.title} @ {ts} (source: `{a.source_identifier}`)"
            )
        return {
            "answer": "\n".join(lines),
            "evidence_refs": [a.id for a in dom_arts[:10]],
            "mode": "local_evidence_engine",
            "limitations": limitations,
        }

    if "recover" in q or "deleted" in q or "missing" in q:
        if not recovered:
            return {
                "answer": (
                    f"No deleted history records were recoverable from the supplied evidence "
                    f"({len(indicators)} deletion indicator(s) noted). "
                    "Records may have been permanently overwritten, vacuumed, or were never present."
                ),
                "evidence_refs": [i.id for i in indicators[:6]],
                "mode": "local_evidence_engine",
                "limitations": limitations,
            }
        lines = [f"Found **{len(recovered)} recovered deleted history record(s)**:"]
        for a in recovered[:12]:
            lines.append(
                f"- [{a.id[:8]}] **{a.domain or a.url}** via `{a.recovery_method}` "
                f"({int(a.confidence*100)}% confidence, source: `{a.source_identifier}`)"
            )
        if missing_ts:
            lines.append(f"\nNote: {len(missing_ts)} artifact(s) across the case lack reliable timestamps.")
        return {
            "answer": "\n".join(lines),
            "evidence_refs": [a.id for a in recovered[:12]],
            "mode": "local_evidence_engine",
            "limitations": limitations,
        }

    if "download" in q:
        if not downloads:
            return {
                "answer": "No download artifacts were extracted in this investigation.",
                "evidence_refs": [],
                "mode": "local_evidence_engine",
                "limitations": limitations,
            }
        lines = [f"Extracted **{len(downloads)} download record(s)**:"]
        for d in downloads[:10]:
            ts = d.artifact_timestamp.isoformat() if d.artifact_timestamp else "unknown time"
            lines.append(
                f"- [{d.id[:8]}] `{d.title}` from **{d.domain}** @ {ts} "
                f"(status: {(d.raw_metadata or {}).get('state', 'unknown')})"
            )
        return {
            "answer": "\n".join(lines),
            "evidence_refs": [d.id for d in downloads[:10]],
            "mode": "local_evidence_engine",
            "limitations": limitations,
        }

    if "suspicious" in q or "finding" in q or "risk" in q or "threat" in q:
        if not findings:
            return {
                "answer": "No rule-based suspicious activity findings were triggered for this investigation.",
                "evidence_refs": [],
                "mode": "local_evidence_engine",
                "limitations": limitations,
            }
        lines = [f"**{len(findings)} rule-based finding(s)** identified:"]
        refs: List[str] = []
        for f in findings[:10]:
            lines.append(f"- **[{f.severity.upper()}]** {f.title} (`{f.detection_rule}`, {int(f.confidence*100)}% conf)")
            refs.extend((f.related_artifact_ids or [])[:2])
        return {
            "answer": "\n".join(lines),
            "evidence_refs": list(dict.fromkeys(refs))[:12],
            "mode": "local_evidence_engine",
            "limitations": limitations,
        }

    # Default comprehensive investigation overview
    by_type = Counter(a.artifact_type for a in artifacts)
    by_status = Counter(a.evidence_status for a in artifacts)
    top_domains = Counter(a.domain for a in artifacts if a.domain).most_common(5)
    lines = [
        f"Investigation overview across **{len(ev_files)} evidence file(s)** and **{len(artifacts)} extracted artifact(s)**:",
        f"- **Evidence breakdown:** {', '.join(f'{k}={v}' for k, v in by_status.items())}",
        f"- **Artifact categories:** {', '.join(f'{k}={v}' for k, v in by_type.items())}",
        f"- **Recovered deleted records:** {len(recovered)}",
        f"- **Correlated relationships:** {len(rels)}",
        f"- **Rule-based findings:** {len(findings)}",
        f"- **Top domains:** {', '.join(f'{d} ({c})' for d, c in top_domains) or 'none'}",
    ]
    if missing_ts:
        lines.append(f"- **Uncertainty note:** {len(missing_ts)} artifact(s) have missing timestamps.")
    if findings:
        lines.append(f"\nStrongest alert: **{findings[0].title}** (`{findings[0].detection_rule}`).")

    return {
        "answer": "\n".join(lines),
        "evidence_refs": [a.id for a in recovered[:4]] + [f.id for f in findings[:3]],
        "mode": "local_evidence_engine",
        "limitations": limitations,
    }
