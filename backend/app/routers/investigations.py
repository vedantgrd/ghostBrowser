"""Investigation CRUD, evidence upload, local path import, and audit log endpoints."""

from typing import List
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from sqlalchemy.orm import Session
from sqlalchemy import func

from ..database import get_db
from ..models import Investigation, EvidenceFile, Artifact, Finding, AuditLog, InvestigationNote
from ..schemas import (
    InvestigationCreate, InvestigationOut, EvidenceFileOut, LocalPathImport,
    AuditLogOut, NoteCreate, NoteOut,
)
from ..forensic.acquisition import store_working_copy_from_bytes, import_local_path_readonly, record_audit
from ..forensic.pipeline import run_investigation_analysis
from ..config import SYNTHETIC_DIR

router = APIRouter(prefix="/api/investigations", tags=["investigations"])


def _enrich_investigation(db: Session, inv: Investigation) -> InvestigationOut:
    ev_cnt = db.query(func.count(EvidenceFile.id)).filter(EvidenceFile.investigation_id == inv.id).scalar() or 0
    art_cnt = db.query(func.count(Artifact.id)).filter(Artifact.investigation_id == inv.id).scalar() or 0
    rec_cnt = (
        db.query(func.count(Artifact.id))
        .filter(Artifact.investigation_id == inv.id, Artifact.evidence_status == "recovered")
        .scalar() or 0
    )
    f_cnt = db.query(func.count(Finding.id)).filter(Finding.investigation_id == inv.id).scalar() or 0
    return InvestigationOut(
        id=inv.id,
        name=inv.name,
        description=inv.description,
        case_reference=inv.case_reference,
        browser_type=inv.browser_type,
        status=inv.status,
        analysis_progress=inv.analysis_progress,
        analysis_stage=inv.analysis_stage,
        created_at=inv.created_at,
        updated_at=inv.updated_at,
        evidence_count=ev_cnt,
        artifact_count=art_cnt,
        recovered_count=rec_cnt,
        finding_count=f_cnt,
    )


@router.post("", response_model=InvestigationOut)
def create_investigation(payload: InvestigationCreate, db: Session = Depends(get_db)):
    inv = Investigation(
        name=payload.name.strip(),
        description=payload.description.strip(),
        case_reference=payload.case_reference.strip(),
        browser_type=payload.browser_type,
        status="created",
    )
    db.add(inv)
    db.flush()
    record_audit(db, inv.id, "INVESTIGATION_CREATED", f"Created investigation '{inv.name}' (ref={inv.case_reference or 'none'}).")
    db.commit()
    db.refresh(inv)
    return _enrich_investigation(db, inv)


@router.get("", response_model=List[InvestigationOut])
def list_investigations(db: Session = Depends(get_db)):
    invs = db.query(Investigation).order_by(Investigation.updated_at.desc()).all()
    return [_enrich_investigation(db, i) for i in invs]


@router.get("/{investigation_id}", response_model=InvestigationOut)
def get_investigation(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return _enrich_investigation(db, inv)


@router.delete("/{investigation_id}")
def delete_investigation(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    db.delete(inv)
    db.commit()
    return {"deleted": True, "id": investigation_id}


@router.post("/{investigation_id}/evidence", response_model=List[EvidenceFileOut])
async def upload_evidence(
    investigation_id: str,
    files: List[UploadFile] = File(...),
    db: Session = Depends(get_db),
):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    results = []
    for f in files:
        data = await f.read()
        try:
            ev = store_working_copy_from_bytes(
                db, investigation_id, f.filename or "artifact", data, source_path=f"upload:{f.filename}"
            )
            results.append(ev)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    return results


@router.post("/{investigation_id}/evidence/local", response_model=List[EvidenceFileOut])
def import_local_evidence(
    investigation_id: str,
    payload: LocalPathImport,
    db: Session = Depends(get_db),
):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    try:
        imported = import_local_path_readonly(db, investigation_id, payload.path)
        db.commit()
        return imported
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/{investigation_id}/evidence", response_model=List[EvidenceFileOut])
def list_evidence(investigation_id: str, db: Session = Depends(get_db)):
    return (
        db.query(EvidenceFile)
        .filter(EvidenceFile.investigation_id == investigation_id)
        .order_by(EvidenceFile.acquired_at.desc())
        .all()
    )


@router.post("/{investigation_id}/analyze")
def analyze_investigation(investigation_id: str, db: Session = Depends(get_db)):
    try:
        return run_investigation_analysis(db, investigation_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/{investigation_id}/load-synthetic")
def load_synthetic_sample(investigation_id: str, scenario: str = "deleted_history_chrome", db: Session = Depends(get_db)):
    """Load a clearly labeled synthetic test scenario into the investigation for validation/demo."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    target_dir = SYNTHETIC_DIR / scenario
    if not target_dir.exists():
        # Auto-generate on demand
        from scripts.generate_synthetic_evidence import generate_all_scenarios
        generate_all_scenarios(SYNTHETIC_DIR)
    if not target_dir.exists():
        raise HTTPException(status_code=404, detail=f"Synthetic scenario '{scenario}' not found.")

    imported = import_local_path_readonly(db, investigation_id, str(target_dir))
    record_audit(db, investigation_id, "SYNTHETIC_SAMPLE_LOADED", f"Loaded synthetic test dataset '{scenario}' ({len(imported)} files).")
    db.commit()
    result = run_investigation_analysis(db, investigation_id)
    return {"scenario": scenario, "imported_files": len(imported), "analysis": result, "synthetic": True}


@router.get("/{investigation_id}/audit", response_model=List[AuditLogOut])
def get_audit_logs(investigation_id: str, db: Session = Depends(get_db)):
    return (
        db.query(AuditLog)
        .filter(AuditLog.investigation_id == investigation_id)
        .order_by(AuditLog.timestamp.desc())
        .all()
    )


@router.get("/{investigation_id}/notes", response_model=List[NoteOut])
def get_notes(investigation_id: str, db: Session = Depends(get_db)):
    return (
        db.query(InvestigationNote)
        .filter(InvestigationNote.investigation_id == investigation_id)
        .order_by(InvestigationNote.created_at.desc())
        .all()
    )


@router.post("/{investigation_id}/notes", response_model=NoteOut)
def add_note(investigation_id: str, payload: NoteCreate, db: Session = Depends(get_db)):
    n = InvestigationNote(
        investigation_id=investigation_id,
        related_artifact_id=payload.related_artifact_id,
        note=payload.note.strip(),
    )
    db.add(n)
    db.commit()
    db.refresh(n)
    return n
