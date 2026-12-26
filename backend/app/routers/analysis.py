"""Artifact, recovered record, timeline, relationship, and finding query endpoints."""

from typing import List, Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Artifact, TimelineEvent, EvidenceRelationship, Finding
from ..schemas import ArtifactOut, TimelineEventOut, RelationshipOut, FindingOut
from ..forensic.timeline import build_investigation_narrative

router = APIRouter(prefix="/api/investigations/{investigation_id}", tags=["analysis"])


def _query_artifacts(
    db: Session,
    investigation_id: str,
    artifact_type: Optional[str] = None,
    evidence_status: Optional[str] = None,
    domain: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 500,
):
    q = db.query(Artifact).filter(Artifact.investigation_id == investigation_id)
    if artifact_type:
        q = q.filter(Artifact.artifact_type == artifact_type)
    if evidence_status:
        q = q.filter(Artifact.evidence_status == evidence_status)
    if domain:
        q = q.filter(Artifact.domain.ilike(f"%{domain}%"))
    if search:
        like = f"%{search}%"
        q = q.filter((Artifact.url.ilike(like)) | (Artifact.title.ilike(like)) | (Artifact.domain.ilike(like)))
    return q.order_by(Artifact.artifact_timestamp.desc().nullslast()).limit(limit).all()


@router.get("/artifacts", response_model=List[ArtifactOut])
def get_artifacts(
    investigation_id: str,
    artifact_type: Optional[str] = None,
    evidence_status: Optional[str] = None,
    domain: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(500, ge=1, le=2000),
    db: Session = Depends(get_db),
):
    return _query_artifacts(db, investigation_id, artifact_type, evidence_status, domain, search, limit)


@router.get("/history", response_model=List[ArtifactOut])
def get_history(investigation_id: str, search: Optional[str] = None, db: Session = Depends(get_db)):
    return _query_artifacts(db, investigation_id, artifact_type="history", search=search)


@router.get("/recovered-records", response_model=List[ArtifactOut])
def get_recovered(investigation_id: str, db: Session = Depends(get_db)):
    return _query_artifacts(db, investigation_id, evidence_status="recovered")


@router.get("/cookies", response_model=List[ArtifactOut])
def get_cookies(investigation_id: str, domain: Optional[str] = None, db: Session = Depends(get_db)):
    return _query_artifacts(db, investigation_id, artifact_type="cookie", domain=domain)


@router.get("/cache", response_model=List[ArtifactOut])
def get_cache(investigation_id: str, domain: Optional[str] = None, db: Session = Depends(get_db)):
    return _query_artifacts(db, investigation_id, artifact_type="cache", domain=domain)


@router.get("/downloads", response_model=List[ArtifactOut])
def get_downloads(investigation_id: str, db: Session = Depends(get_db)):
    return _query_artifacts(db, investigation_id, artifact_type="download")


@router.get("/sessions", response_model=List[ArtifactOut])
def get_sessions(investigation_id: str, db: Session = Depends(get_db)):
    return _query_artifacts(db, investigation_id, artifact_type="session")


@router.get("/storage", response_model=List[ArtifactOut])
def get_storage(investigation_id: str, db: Session = Depends(get_db)):
    return _query_artifacts(db, investigation_id, artifact_type="local_storage")


@router.get("/timeline", response_model=List[TimelineEventOut])
def get_timeline(
    investigation_id: str,
    event_type: Optional[str] = None,
    evidence_status: Optional[str] = None,
    domain: Optional[str] = None,
    db: Session = Depends(get_db),
):
    q = db.query(TimelineEvent).filter(TimelineEvent.investigation_id == investigation_id)
    if event_type:
        q = q.filter(TimelineEvent.event_type == event_type)
    if evidence_status:
        q = q.filter(TimelineEvent.evidence_status == evidence_status)
    if domain:
        q = q.filter(TimelineEvent.domain.ilike(f"%{domain}%"))
    return q.order_by(TimelineEvent.timestamp.asc().nullslast()).limit(1000).all()


@router.get("/narrative")
def get_narrative(investigation_id: str, db: Session = Depends(get_db)):
    return {"chapters": build_investigation_narrative(db, investigation_id)}


@router.get("/relationships", response_model=List[RelationshipOut])
def get_relationships(investigation_id: str, db: Session = Depends(get_db)):
    return (
        db.query(EvidenceRelationship)
        .filter(EvidenceRelationship.investigation_id == investigation_id)
        .all()
    )


@router.get("/findings", response_model=List[FindingOut])
def get_findings(investigation_id: str, severity: Optional[str] = None, db: Session = Depends(get_db)):
    q = db.query(Finding).filter(Finding.investigation_id == investigation_id)
    if severity:
        q = q.filter(Finding.severity == severity)
    return q.order_by(Finding.created_at.desc()).all()
