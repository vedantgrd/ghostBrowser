from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
from ..database import get_db
from ..models import Investigation, EvidenceFile, Artifact, Finding, AuditLog

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health")
def health():
    return {"status": "ok", "service": "GhostBrowser Forensic Backend", "version": "1.0.0"}


@router.get("/dashboard")
def dashboard(db: Session = Depends(get_db)):
    total_investigations = db.query(func.count(Investigation.id)).scalar() or 0
    total_evidence = db.query(func.count(EvidenceFile.id)).scalar() or 0
    total_artifacts = db.query(func.count(Artifact.id)).scalar() or 0
    recovered_records = (
        db.query(func.count(Artifact.id))
        .filter(Artifact.evidence_status == "recovered")
        .scalar() or 0
    )
    total_findings = db.query(func.count(Finding.id)).scalar() or 0
    verified_evidence = (
        db.query(func.count(EvidenceFile.id))
        .filter(EvidenceFile.integrity_status == "verified")
        .scalar() or 0
    )

    type_rows = (
        db.query(Artifact.artifact_type, func.count(Artifact.id))
        .group_by(Artifact.artifact_type)
        .all()
    )
    status_rows = (
        db.query(Artifact.evidence_status, func.count(Artifact.id))
        .group_by(Artifact.evidence_status)
        .all()
    )
    sev_rows = (
        db.query(Finding.severity, func.count(Finding.id))
        .group_by(Finding.severity)
        .all()
    )

    recent_inv = (
        db.query(Investigation)
        .order_by(Investigation.updated_at.desc())
        .limit(8)
        .all()
    )
    recent_logs = (
        db.query(AuditLog)
        .order_by(AuditLog.timestamp.desc())
        .limit(10)
        .all()
    )

    return {
        "stats": {
            "total_investigations": total_investigations,
            "total_evidence": total_evidence,
            "total_artifacts": total_artifacts,
            "recovered_records": recovered_records,
            "suspicious_findings": total_findings,
            "integrity_verified_pct": round((verified_evidence / total_evidence) * 100, 1) if total_evidence else 100.0,
        },
        "artifact_distribution": [{"name": k, "value": v} for k, v in type_rows],
        "evidence_status_distribution": [{"name": k, "value": v} for k, v in status_rows],
        "severity_distribution": [{"name": k, "value": v} for k, v in sev_rows],
        "recent_investigations": [
            {
                "id": i.id,
                "name": i.name,
                "browser_type": i.browser_type,
                "status": i.status,
                "created_at": i.created_at.isoformat() if i.created_at else None,
                "updated_at": i.updated_at.isoformat() if i.updated_at else None,
                "evidence_count": len(i.evidence_files),
            }
            for i in recent_inv
        ],
        "recent_logs": [
            {
                "id": l.id,
                "action": l.action,
                "details": l.details,
                "timestamp": l.timestamp.isoformat() if l.timestamp else None,
            }
            for l in recent_logs
        ],
    }
