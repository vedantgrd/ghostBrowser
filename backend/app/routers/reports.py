"""Report export and AI assistant endpoints."""

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from ..database import get_db
from ..schemas import ReportRequest, AIQueryRequest, AIQueryResponse, SettingsUpdate
from ..forensic.reporting import generate_report
from ..forensic.ai_assistant import answer_investigation_question
from ..forensic.acquisition import record_audit
from ..models import AppSetting
from ..config import DEFAULT_SUSPICIOUS_DOMAINS, REDACT_SENSITIVE_VALUES, AI_PROVIDER, AI_MODEL

router = APIRouter(prefix="/api", tags=["reports-ai-settings"])


@router.post("/investigations/{investigation_id}/reports")
def create_report(investigation_id: str, payload: ReportRequest, db: Session = Depends(get_db)):
    try:
        path, media_type = generate_report(db, investigation_id, fmt=payload.format)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    record_audit(db, investigation_id, "REPORT_GENERATED", f"Generated {payload.format.upper()} report: {path.name}")
    db.commit()
    return FileResponse(path=str(path), media_type=media_type, filename=path.name)


@router.post("/investigations/{investigation_id}/ai/query", response_model=AIQueryResponse)
def ai_query(investigation_id: str, payload: AIQueryRequest, db: Session = Depends(get_db)):
    result = answer_investigation_question(db, investigation_id, payload.question)
    return AIQueryResponse(**result)


@router.get("/settings")
def get_settings(db: Session = Depends(get_db)):
    def _get(key, default):
        row = db.query(AppSetting).filter(AppSetting.key == key).first()
        return row.value if row else default

    return {
        "redact_sensitive_values": _get("redact_sensitive_values", REDACT_SENSITIVE_VALUES),
        "suspicious_domains": _get("suspicious_domains", DEFAULT_SUSPICIOUS_DOMAINS),
        "ai_provider": _get("ai_provider", AI_PROVIDER),
        "ai_api_url": _get("ai_api_url", ""),
        "ai_model": _get("ai_model", AI_MODEL),
    }


@router.put("/settings")
def update_settings(payload: SettingsUpdate, db: Session = Depends(get_db)):
    updates = payload.model_dump(exclude_none=True)
    for k, v in updates.items():
        row = db.query(AppSetting).filter(AppSetting.key == k).first()
        if row:
            row.value = v
        else:
            db.add(AppSetting(key=k, value=v))
    db.commit()
    return get_settings(db)
