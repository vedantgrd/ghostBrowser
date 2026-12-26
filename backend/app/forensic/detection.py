"""Transparent rule-based Suspicious Activity Detection Engine."""

from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Set
from sqlalchemy.orm import Session

from ..config import DEFAULT_SUSPICIOUS_DOMAINS, DEFAULT_SUSPICIOUS_EXTENSIONS
from ..models import Artifact, Finding, AppSetting


def _get_watchlist(db: Session) -> Set[str]:
    row = db.query(AppSetting).filter(AppSetting.key == "suspicious_domains").first()
    if row and isinstance(row.value, list):
        return {str(d).lower().strip() for d in row.value if str(d).strip()}
    return {d.lower() for d in DEFAULT_SUSPICIOUS_DOMAINS}


def run_detection_rules(db: Session, investigation_id: str) -> List[Finding]:
    db.query(Finding).filter(Finding.investigation_id == investigation_id).delete(synchronize_session=False)

    artifacts: List[Artifact] = (
        db.query(Artifact)
        .filter(Artifact.investigation_id == investigation_id)
        .all()
    )
    watchlist = _get_watchlist(db)
    findings: List[Finding] = []

    by_domain: Dict[str, List[Artifact]] = defaultdict(list)
    deletion_indicators: List[Artifact] = []
    for a in artifacts:
        if a.artifact_type == "deletion_indicator":
            deletion_indicators.append(a)
        elif a.domain:
            by_domain[a.domain.lower()].append(a)

    # Rule 1: Watchlist domain indicator
    for domain, group in by_domain.items():
        if any(domain == w or domain.endswith("." + w) for w in watchlist):
            statuses = sorted({a.evidence_status for a in group})
            types = sorted({a.artifact_type for a in group})
            has_recovered = "recovered" in statuses
            findings.append(Finding(
                investigation_id=investigation_id,
                title=f"Activity associated with watchlisted domain: {domain}",
                description=(
                    f"Found {len(group)} artifact(s) ({', '.join(types)}) referencing '{domain}', "
                    f"which matches the local threat indicator list. Evidence statuses: {', '.join(statuses)}. "
                    "Note: A domain match requires investigator verification and does not alone confirm malicious intent."
                ),
                severity="high" if has_recovered or "download" in types else "medium",
                detection_rule="WATCHLIST_DOMAIN_MATCH",
                related_artifact_ids=[a.id for a in group[:25]],
                confidence=0.85 if has_recovered else 0.78,
            ))

    # Rule 2: Potentially risky download extension
    for a in artifacts:
        if a.artifact_type != "download":
            continue
        ext = Path(a.title or "").suffix.lower()
        if ext in DEFAULT_SUSPICIOUS_EXTENSIONS:
            findings.append(Finding(
                investigation_id=investigation_id,
                title=f"Executable/script download detected: {a.title}",
                description=(
                    f"Downloaded file '{a.title}' from '{a.domain or a.url}' carries extension '{ext}', "
                    "which is commonly associated with executable or scriptable payloads. "
                    "GhostBrowser did not execute this file."
                ),
                severity="high" if a.domain and any(a.domain == w or a.domain.endswith("." + w) for w in watchlist) else "medium",
                detection_rule="SUSPICIOUS_DOWNLOAD_EXTENSION",
                related_artifact_ids=[a.id],
                confidence=0.82,
            ))

    # Rule 3: Missing surviving history with multi-artifact remnants (anti-forensic indicator)
    for domain, group in by_domain.items():
        surviving = [a for a in group if a.artifact_type == "history" and a.evidence_status == "confirmed"]
        recovered = [a for a in group if a.artifact_type == "history" and a.evidence_status == "recovered"]
        other_types = {a.artifact_type for a in group if a.artifact_type != "history"}
        if not surviving and (recovered or len(other_types) >= 2):
            findings.append(Finding(
                investigation_id=investigation_id,
                title=f"Deleted or missing history corroborated by remnants: {domain}",
                description=(
                    f"No surviving history entry exists for '{domain}', yet "
                    f"{len(recovered)} recovered history record(s) and "
                    f"{len(other_types)} independent artifact category(ies) ({', '.join(sorted(other_types))}) remain. "
                    "This pattern is consistent with selective history deletion or clearing."
                ),
                severity="high" if recovered else "medium",
                detection_rule="HISTORY_DELETION_WITH_REMNANTS",
                related_artifact_ids=[a.id for a in group[:25]],
                confidence=0.86 if recovered else 0.70,
            ))

    # Rule 4: Database deletion indicators (freelist / rowid gaps / WAL)
    if deletion_indicators:
        findings.append(Finding(
            investigation_id=investigation_id,
            title=f"Database residual/deletion indicators present ({len(deletion_indicators)})",
            description=(
                "Analysis detected SQLite freelist pages, uncheckpointed WAL/journal artifacts, or row-ID gaps "
                "suggesting prior record deletion or database modification. Some records may have been overwritten "
                "and cannot be recovered."
            ),
            severity="low",
            detection_rule="SQLITE_DELETION_INDICATOR",
            related_artifact_ids=[a.id for a in deletion_indicators[:20]],
            confidence=0.75,
        ))

    # Rule 5: Unusual cookie security flags (missing Secure/HttpOnly on sensitive-named cookies)
    weak_auth_cookies = [
        a for a in artifacts
        if a.artifact_type == "cookie"
        and (a.raw_metadata or {}).get("is_sensitive")
        and (not (a.raw_metadata or {}).get("is_secure") or not (a.raw_metadata or {}).get("is_httponly"))
    ]
    if weak_auth_cookies:
        domains = sorted({a.domain for a in weak_auth_cookies if a.domain})
        findings.append(Finding(
            investigation_id=investigation_id,
            title=f"Session/auth-like cookies lacking hardening flags ({len(weak_auth_cookies)})",
            description=(
                f"Detected {len(weak_auth_cookies)} cookie(s) with authentication/session naming hints "
                f"missing Secure and/or HttpOnly flags across domains: {', '.join(domains[:8])}."
            ),
            severity="info",
            detection_rule="WEAK_COOKIE_SECURITY_FLAGS",
            related_artifact_ids=[a.id for a in weak_auth_cookies[:20]],
            confidence=0.68,
        ))

    for f in findings:
        db.add(f)
    db.flush()
    return findings
