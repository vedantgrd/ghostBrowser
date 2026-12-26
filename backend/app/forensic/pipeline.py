"""Forensic pipeline orchestrator coordinating extraction, recovery, correlation, detection, and timeline."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Set
from sqlalchemy.orm import Session

from ..models import Investigation, EvidenceFile, Artifact, BrowserProfile
from .acquisition import record_audit
from .parsers.chromium import parse_chromium_history, parse_chromium_cookies
from .parsers.firefox import parse_firefox_places, parse_firefox_cookies
from .parsers.cache import parse_cache_file
from .parsers.storage import parse_storage_or_session
from .recovery import analyze_sqlite_residuals, analyze_wal_or_journal
from .correlation import build_correlations
from .detection import run_detection_rules
from .timeline import build_timeline


def run_investigation_analysis(db: Session, investigation_id: str) -> dict:
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise ValueError("Investigation not found.")

    inv.status = "analyzing"
    inv.analysis_progress = 5
    inv.analysis_stage = "Clearing previous analysis outputs"
    db.commit()

    # Clear derived artifacts for idempotent re-runs
    db.query(Artifact).filter(Artifact.investigation_id == investigation_id).delete(synchronize_session=False)
    db.commit()

    evidence_files = (
        db.query(EvidenceFile)
        .filter(EvidenceFile.investigation_id == investigation_id)
        .all()
    )
    if not evidence_files:
        inv.status = "completed_with_warnings"
        inv.analysis_progress = 100
        inv.analysis_stage = "No evidence files to analyze"
        db.commit()
        return {"status": inv.status, "artifacts": 0, "recovered": 0, "relationships": 0, "findings": 0}

    warnings = 0
    total_artifacts = 0
    total_recovered = 0
    surviving_urls: Set[str] = set()
    browser_default = inv.browser_type if inv.browser_type in ("chrome", "edge", "firefox") else "chrome"

    # Stage 1: Direct artifact extraction
    inv.analysis_progress = 20
    inv.analysis_stage = "Extracting surviving browser artifacts"
    db.commit()

    primary_dbs = []
    residual_files = []

    for ev in evidence_files:
        p = Path(ev.working_path)
        if not p.exists():
            warnings += 1
            ev.integrity_status = "corrupted"
            ev.notes = "Working copy missing from evidence store."
            continue

        extracted = []
        try:
            bname = browser_default
            fname_low = ev.filename.lower()
            if "edge" in fname_low or "edge" in (ev.source_path or "").lower():
                bname = "edge"
            elif "firefox" in fname_low or "places" in fname_low or "moz" in fname_low:
                bname = "firefox"
            elif "chrome" in fname_low:
                bname = "chrome"

            if ev.file_type == "history_db":
                if bname == "firefox" or fname_low == "places.sqlite":
                    extracted = parse_firefox_places(p)
                else:
                    extracted = parse_chromium_history(p, browser_name=bname)
                primary_dbs.append((ev, p, bname))
            elif ev.file_type == "cookies_db":
                if bname == "firefox" or fname_low == "cookies.sqlite":
                    extracted = parse_firefox_cookies(p)
                else:
                    extracted = parse_chromium_cookies(p, browser_name=bname)
                primary_dbs.append((ev, p, bname))
            elif ev.file_type == "cache":
                extracted = parse_cache_file(p, default_browser=bname)
            elif ev.file_type in ("session", "local_storage"):
                extracted = parse_storage_or_session(p, ev.file_type, default_browser=bname)
            elif ev.file_type in ("wal", "journal"):
                residual_files.append((ev, p, bname))
            elif ev.file_type == "sqlite_corrupted":
                warnings += 1
                # Attempt safe URL carving even on corrupted SQLite files
                residual_files.append((ev, p, bname))
        except Exception as exc:
            warnings += 1
            ev.integrity_status = "warning"
            ev.notes = f"Partial parse error: {exc}"

        ev.processed_at = datetime.now(timezone.utc)
        for item in extracted:
            if item["artifact_type"] == "history" and item.get("url"):
                surviving_urls.add(item["url"])
            art = Artifact(
                investigation_id=investigation_id,
                evidence_file_id=ev.id,
                **item,
            )
            db.add(art)
            total_artifacts += 1

    db.commit()

    # Stage 2: Deleted activity recovery & SQLite residual analysis
    inv.analysis_progress = 45
    inv.analysis_stage = "Analyzing SQLite freelists, WAL frames & journals for deleted records"
    db.commit()

    seen_recovered_urls: Set[str] = set()
    for ev, p, bname in primary_dbs:
        try:
            rec, inds = analyze_sqlite_residuals(p, surviving_urls, browser_name=bname)
            for item in rec:
                is_dup = 1 if item["url"] in seen_recovered_urls else 0
                seen_recovered_urls.add(item["url"])
                item["is_duplicate"] = is_dup
                db.add(Artifact(investigation_id=investigation_id, evidence_file_id=ev.id, **item))
                total_artifacts += 1
                total_recovered += 1
            for ind in inds:
                db.add(Artifact(investigation_id=investigation_id, evidence_file_id=ev.id, **ind))
                total_artifacts += 1
        except Exception as exc:
            warnings += 1
            record_audit(db, investigation_id, "RECOVERY_WARNING", f"Residual analysis warning on {ev.filename}: {exc}")

    for ev, p, bname in residual_files:
        try:
            kind = "journal" if ev.file_type == "journal" else "wal"
            rec, inds = analyze_wal_or_journal(p, surviving_urls, kind=kind, browser_name=bname)
            for item in rec:
                is_dup = 1 if item["url"] in seen_recovered_urls else 0
                seen_recovered_urls.add(item["url"])
                item["is_duplicate"] = is_dup
                db.add(Artifact(investigation_id=investigation_id, evidence_file_id=ev.id, **item))
                total_artifacts += 1
                total_recovered += 1
            for ind in inds:
                db.add(Artifact(investigation_id=investigation_id, evidence_file_id=ev.id, **ind))
                total_artifacts += 1
        except Exception as exc:
            warnings += 1
            record_audit(db, investigation_id, "RECOVERY_WARNING", f"WAL/journal warning on {ev.filename}: {exc}")

    db.commit()

    # Stage 3: Cross-artifact correlation
    inv.analysis_progress = 65
    inv.analysis_stage = "Correlating cross-artifact evidence"
    db.commit()
    relationships = build_correlations(db, investigation_id)
    db.commit()

    # Stage 4: Suspicious activity detection
    inv.analysis_progress = 80
    inv.analysis_stage = "Evaluating suspicious activity rules"
    db.commit()
    findings = run_detection_rules(db, investigation_id)
    db.commit()

    # Stage 5: Timeline reconstruction
    inv.analysis_progress = 92
    inv.analysis_stage = "Reconstructing unified timeline"
    db.commit()
    events = build_timeline(db, investigation_id)
    db.commit()

    inv.status = "completed_with_warnings" if warnings > 0 else "completed"
    inv.analysis_progress = 100
    inv.analysis_stage = "Analysis complete"
    inv.updated_at = datetime.now(timezone.utc)
    record_audit(
        db,
        investigation_id,
        "ANALYSIS_COMPLETED",
        f"Extracted {total_artifacts} artifacts ({total_recovered} recovered), "
        f"{len(relationships)} relationships, {len(findings)} findings, {len(events)} timeline events "
        f"(warnings={warnings}).",
    )
    db.commit()

    return {
        "status": inv.status,
        "artifacts": total_artifacts,
        "recovered": total_recovered,
        "relationships": len(relationships),
        "findings": len(findings),
        "timeline_events": len(events),
        "warnings": warnings,
    }
