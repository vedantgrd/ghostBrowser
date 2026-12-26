"""Unified chronological timeline reconstruction and Investigation Story Mode narrative."""

from typing import List, Dict, Any
from sqlalchemy.orm import Session

from ..models import Artifact, TimelineEvent, Finding


def build_timeline(db: Session, investigation_id: str) -> List[TimelineEvent]:
    db.query(TimelineEvent).filter(TimelineEvent.investigation_id == investigation_id).delete(synchronize_session=False)

    artifacts: List[Artifact] = (
        db.query(Artifact)
        .filter(Artifact.investigation_id == investigation_id)
        .all()
    )

    events: List[TimelineEvent] = []
    for a in artifacts:
        if a.artifact_type == "deletion_indicator":
            ev_type = "deletion_indicator"
            desc = a.title or "Database deletion indicator detected"
            sev = "medium"
        elif a.artifact_type == "history":
            ev_type = "recovered_visit" if a.evidence_status == "recovered" else "website_visit"
            prefix = "[RECOVERED] " if a.evidence_status == "recovered" else ""
            desc = f"{prefix}Visited {a.domain or a.url}" + (f" — {a.title}" if a.title else "")
            sev = "high" if a.evidence_status == "recovered" else "info"
        elif a.artifact_type == "download":
            ev_type = "file_download"
            desc = f"Downloaded '{a.title}' from {a.domain or a.url}"
            sev = "medium"
        elif a.artifact_type == "cookie":
            ev_type = "cookie_record"
            desc = f"Cookie '{a.title}' recorded for {a.domain}"
            sev = "info"
        elif a.artifact_type == "cache":
            ev_type = "cache_resource"
            mime = (a.raw_metadata or {}).get("mime_type", "resource")
            desc = f"Cached {mime} from {a.domain or a.url}"
            sev = "info"
        elif a.artifact_type == "session":
            ev_type = "session_tab"
            desc = f"Session tab recorded: {a.domain or a.url}" + (f" ({a.title})" if a.title else "")
            sev = "info"
        else:
            ev_type = "storage_record"
            desc = f"Local storage key '{a.title}' for origin {a.domain or a.url}"
            sev = "info"

        precision = "exact" if a.artifact_timestamp else "missing"
        if a.evidence_status == "recovered" and a.artifact_timestamp:
            precision = "approximate"

        ev = TimelineEvent(
            investigation_id=investigation_id,
            artifact_id=a.id,
            event_type=ev_type,
            browser_name=a.browser_name,
            domain=a.domain,
            url=a.url,
            timestamp=a.artifact_timestamp,
            timestamp_precision=precision,
            description=desc,
            evidence_status=a.evidence_status,
            severity=sev,
            confidence=a.confidence,
        )
        db.add(ev)
        events.append(ev)

    db.flush()
    return events


def build_investigation_narrative(db: Session, investigation_id: str) -> List[Dict[str, Any]]:
    """Generate a structured, evidence-linked Investigation Story Mode summary."""
    events = (
        db.query(TimelineEvent)
        .filter(TimelineEvent.investigation_id == investigation_id)
        .order_by(TimelineEvent.timestamp.asc().nullslast())
        .all()
    )
    findings = (
        db.query(Finding)
        .filter(Finding.investigation_id == investigation_id)
        .all()
    )
    chapters: List[Dict[str, Any]] = []
    if not events:
        return chapters

    timed = [e for e in events if e.timestamp is not None]
    if timed:
        chapters.append({
            "step": 1,
            "title": "Observed Activity Window",
            "summary": (
                f"Evidence spans from {timed[0].timestamp.isoformat()} to {timed[-1].timestamp.isoformat()} "
                f"({len(timed)} timestamped event(s), {len(events) - len(timed)} event(s) without reliable timestamps)."
            ),
            "evidence_refs": [timed[0].artifact_id, timed[-1].artifact_id],
            "confidence": "high",
        })

    recovered = [e for e in events if e.evidence_status == "recovered"]
    if recovered:
        doms = sorted({e.domain for e in recovered if e.domain})
        chapters.append({
            "step": len(chapters) + 1,
            "title": "Recovered Deleted Records",
            "summary": (
                f"GhostBrowser recovered {len(recovered)} deleted history record(s) from non-active SQLite pages/WAL frames "
                f"referencing domain(s): {', '.join(doms[:8]) or 'unspecified'}."
            ),
            "evidence_refs": [e.artifact_id for e in recovered[:8] if e.artifact_id],
            "confidence": "medium-high",
        })

    downloads = [e for e in events if e.event_type == "file_download"]
    if downloads:
        chapters.append({
            "step": len(chapters) + 1,
            "title": "Download Activity",
            "summary": f"{len(downloads)} file download record(s) were extracted from browser artifacts.",
            "evidence_refs": [e.artifact_id for e in downloads[:8] if e.artifact_id],
            "confidence": "high",
        })

    if findings:
        top = sorted(findings, key=lambda f: {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}.get(f.severity, 0), reverse=True)
        chapters.append({
            "step": len(chapters) + 1,
            "title": "Key Investigative Findings",
            "summary": f"{len(findings)} rule-based finding(s) raised; highest priority: {top[0].title}.",
            "evidence_refs": top[0].related_artifact_ids[:6],
            "confidence": "rule-based",
        })

    return chapters
