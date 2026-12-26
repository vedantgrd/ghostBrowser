"""Pydantic schemas for GhostBrowser API."""

from datetime import datetime
from typing import Any, Optional, List, Dict
from pydantic import BaseModel, Field, ConfigDict


class InvestigationCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=200)
    description: str = ""
    case_reference: str = ""
    browser_type: str = "chrome"


class InvestigationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str
    description: str
    case_reference: str
    browser_type: str
    status: str
    analysis_progress: int
    analysis_stage: str
    created_at: datetime
    updated_at: datetime
    evidence_count: int = 0
    artifact_count: int = 0
    recovered_count: int = 0
    finding_count: int = 0


class EvidenceFileOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    investigation_id: str
    filename: str
    source_path: str
    file_type: str
    sha256: str
    file_size: int
    acquired_at: datetime
    processed_at: Optional[datetime]
    integrity_status: str
    notes: str


class LocalPathImport(BaseModel):
    path: str = Field(..., min_length=1)


class ArtifactOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    investigation_id: str
    evidence_file_id: str
    browser_profile_id: Optional[str]
    artifact_type: str
    browser_name: str
    url: str
    domain: str
    title: str
    artifact_timestamp: Optional[datetime]
    original_timestamp: str
    timestamp_format: str
    source_identifier: str
    recovery_method: str
    evidence_status: str
    confidence: float
    is_duplicate: int
    is_synthetic: int
    raw_metadata: Dict[str, Any]


class TimelineEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    investigation_id: str
    artifact_id: Optional[str]
    event_type: str
    browser_name: str
    domain: str
    url: str
    timestamp: Optional[datetime]
    timestamp_precision: str
    description: str
    evidence_status: str
    severity: str
    confidence: float


class RelationshipOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    investigation_id: str
    source_artifact_id: str
    target_artifact_id: str
    relationship_type: str
    matching_criteria: str
    explanation: str
    confidence: float


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    investigation_id: str
    title: str
    description: str
    severity: str
    detection_rule: str
    related_artifact_ids: List[str]
    confidence: float
    notes: str
    created_at: datetime


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    investigation_id: Optional[str]
    action: str
    details: str
    timestamp: datetime


class NoteCreate(BaseModel):
    related_artifact_id: Optional[str] = None
    note: str = Field(..., min_length=1)


class NoteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    investigation_id: str
    related_artifact_id: Optional[str]
    note: str
    created_at: datetime


class AIQueryRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=2000)


class AIQueryResponse(BaseModel):
    answer: str
    evidence_refs: List[str] = []
    mode: str = "local_evidence_engine"
    limitations: List[str] = []


class ReportRequest(BaseModel):
    format: str = Field("pdf", pattern="^(pdf|json|csv)$")
    include_redacted_notice: bool = True


class SettingsUpdate(BaseModel):
    redact_sensitive_values: Optional[bool] = None
    suspicious_domains: Optional[List[str]] = None
    ai_provider: Optional[str] = None
    ai_api_url: Optional[str] = None
    ai_model: Optional[str] = None
