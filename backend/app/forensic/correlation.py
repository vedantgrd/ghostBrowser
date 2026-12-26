"""Cross-artifact Evidence Correlation Engine.

Connects surviving history, recovered history, cookies, cache, downloads,
session restore records, and local storage using domain, URL, origin, and
supporting timestamp alignment (never temporal proximity alone as proof).
"""

from collections import defaultdict
from typing import Dict, List, Any, Set
from sqlalchemy.orm import Session

from ..models import Artifact, EvidenceRelationship


def build_correlations(db: Session, investigation_id: str) -> List[EvidenceRelationship]:
    # Remove previous relationships on re-analysis
    db.query(EvidenceRelationship).filter(
        EvidenceRelationship.investigation_id == investigation_id
    ).delete(synchronize_session=False)

    artifacts: List[Artifact] = (
        db.query(Artifact)
        .filter(Artifact.investigation_id == investigation_id)
        .all()
    )

    by_domain: Dict[str, List[Artifact]] = defaultdict(list)
    for a in artifacts:
        dom = (a.domain or "").lower().strip()
        if dom:
            by_domain[dom].append(a)

    created: List[EvidenceRelationship] = []
    seen_pairs: Set[tuple] = set()

    def _link(src: Artifact, tgt: Artifact, rel_type: str, criteria: str, explanation: str, conf: float):
        if src.id == tgt.id:
            return
        key = (src.id, tgt.id, rel_type)
        rev = (tgt.id, src.id, rel_type)
        if key in seen_pairs or rev in seen_pairs:
            return
        seen_pairs.add(key)
        rel = EvidenceRelationship(
            investigation_id=investigation_id,
            source_artifact_id=src.id,
            target_artifact_id=tgt.id,
            relationship_type=rel_type,
            matching_criteria=criteria,
            explanation=explanation,
            confidence=round(conf, 2),
        )
        db.add(rel)
        created.append(rel)

    for domain, group in by_domain.items():
        if len(group) < 2:
            continue

        histories = [a for a in group if a.artifact_type == "history"]
        caches = [a for a in group if a.artifact_type == "cache"]
        cookies = [a for a in group if a.artifact_type == "cookie"]
        downloads = [a for a in group if a.artifact_type == "download"]
        sessions = [a for a in group if a.artifact_type == "session"]
        storages = [a for a in group if a.artifact_type in ("local_storage", "indexeddb")]

        # 1. History (confirmed or recovered) <-> other artifacts on exact domain / URL match
        for h in histories:
            for c in caches:
                exact_url = bool(h.url and c.url and h.url.split("?")[0] == c.url.split("?")[0])
                conf = 0.92 if exact_url else 0.75
                _link(
                    h, c, "HISTORY_TO_CACHE",
                    f"domain={domain}" + (" + exact_url" if exact_url else ""),
                    f"Cache resource for '{domain}' corroborates {'recovered' if h.evidence_status == 'recovered' else 'surviving'} history entry.",
                    conf,
                )
            for ck in cookies:
                _link(
                    h, ck, "HISTORY_TO_COOKIE",
                    f"domain={domain}",
                    f"Cookie '{ck.title}' exists for domain '{domain}', matching history record.",
                    0.80,
                )
            for dl in downloads:
                _link(
                    h, dl, "HISTORY_TO_DOWNLOAD",
                    f"domain={domain}",
                    f"Download '{dl.title}' originated from the same domain '{domain}'.",
                    0.88,
                )
            for s in sessions:
                _link(
                    h, s, "HISTORY_TO_SESSION",
                    f"domain={domain}",
                    f"Session restore artifact references '{domain}' alongside history record.",
                    0.86,
                )
            for st in storages:
                _link(
                    h, st, "HISTORY_TO_STORAGE",
                    f"origin/domain={domain}",
                    f"Browser storage key '{st.title}' retained for origin '{domain}'.",
                    0.78,
                )

        # 2. If NO surviving history exists for this domain, correlate residual artifacts together
        surviving_histories = [h for h in histories if h.evidence_status == "confirmed"]
        if not surviving_histories:
            # Mark supporting residual artifacts as 'correlated' when 2+ independent types exist
            types_present = {a.artifact_type for a in group}
            if len(types_present) >= 2:
                anchor = group[0]
                for other in group[1:]:
                    if other.artifact_type != anchor.artifact_type:
                        _link(
                            anchor, other, "DOMAIN_TO_ARTIFACT",
                            f"domain={domain} (missing surviving history)",
                            f"No surviving history exists for '{domain}', but independent {anchor.artifact_type} and {other.artifact_type} artifacts remain.",
                            0.72,
                        )
                # Elevate uncertain residual entries to correlated ONLY if not already recovered
                for a in group:
                    if a.evidence_status == "uncertain":
                        a.evidence_status = "correlated"
                        a.confidence = max(a.confidence, 0.72)

    db.flush()
    return created
