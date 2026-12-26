"""Normalized SQLAlchemy forensic data models for GhostBrowser."""

import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Column, String, Integer, Float, Text, DateTime, ForeignKey, Index, JSON
)
from sqlalchemy.orm import relationship
from .database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(String(36), primary_key=True, default=_uuid)
    name = Column(String(200), nullable=False)
    description = Column(Text, default="")
    case_reference = Column(String(100), default="")
    browser_type = Column(String(50), default="chrome")  # chrome | edge | firefox | multi
    status = Column(String(40), default="created")  # created | ingesting | analyzing | completed | completed_with_warnings | failed
    analysis_progress = Column(Integer, default=0)
    analysis_stage = Column(String(120), default="Idle")
    created_at = Column(DateTime(timezone=True), default=_utcnow)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)

    evidence_files = relationship("EvidenceFile", back_populates="investigation", cascade="all, delete-orphan")
    browser_profiles = relationship("BrowserProfile", back_populates="investigation", cascade="all, delete-orphan")
    artifacts = relationship("Artifact", back_populates="investigation", cascade="all, delete-orphan")
    timeline_events = relationship("TimelineEvent", back_populates="investigation", cascade="all, delete-orphan")
    relationships = relationship("EvidenceRelationship", back_populates="investigation", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="investigation", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="investigation", cascade="all, delete-orphan")
    notes = relationship("InvestigationNote", back_populates="investigation", cascade="all, delete-orphan")


class EvidenceFile(Base):
    __tablename__ = "evidence_files"

    id = Column(String(36), primary_key=True, default=_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = Column(String(255), nullable=False)
    source_path = Column(Text, default="")
    working_path = Column(Text, nullable=False)
    file_type = Column(String(60), default="unknown")  # history_db | cookies_db | cache | local_storage | session | wal | journal | sqlite_other | unknown
    sha256 = Column(String(64), nullable=False, index=True)
    file_size = Column(Integer, default=0)
    acquired_at = Column(DateTime(timezone=True), default=_utcnow)
    processed_at = Column(DateTime(timezone=True), nullable=True)
    integrity_status = Column(String(40), default="verified")  # verified | corrupted | unsupported | warning
    notes = Column(Text, default="")

    investigation = relationship("Investigation", back_populates="evidence_files")
    artifacts = relationship("Artifact", back_populates="evidence_file", cascade="all, delete-orphan")


class BrowserProfile(Base):
    __tablename__ = "browser_profiles"

    id = Column(String(36), primary_key=True, default=_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    browser_name = Column(String(50), nullable=False)  # chrome | edge | firefox | unknown
    profile_name = Column(String(120), default="Default")
    profile_path = Column(Text, default="")
    version = Column(String(60), default="")
    detection_status = Column(String(40), default="detected")  # detected | manual | partial

    investigation = relationship("Investigation", back_populates="browser_profiles")
    artifacts = relationship("Artifact", back_populates="browser_profile")


class Artifact(Base):
    __tablename__ = "artifacts"

    id = Column(String(36), primary_key=True, default=_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_file_id = Column(String(36), ForeignKey("evidence_files.id", ondelete="CASCADE"), nullable=False, index=True)
    browser_profile_id = Column(String(36), ForeignKey("browser_profiles.id", ondelete="SET NULL"), nullable=True)

    artifact_type = Column(String(40), nullable=False, index=True)  # history | cookie | cache | download | local_storage | indexeddb | session | deletion_indicator
    browser_name = Column(String(40), default="unknown")
    url = Column(Text, default="")
    domain = Column(String(255), default="", index=True)
    title = Column(Text, default="")
    artifact_timestamp = Column(DateTime(timezone=True), nullable=True, index=True)
    original_timestamp = Column(String(100), default="")
    timestamp_format = Column(String(60), default="unknown")
    source_identifier = Column(String(255), default="")  # e.g. urls.id=42, WAL frame 7, freelist page 12 offset 0x1a0
    recovery_method = Column(String(120), default="direct_parse")  # direct_parse | wal_frame_carve | freelist_carve | journal_carve | shadow_table | cross_artifact
    evidence_status = Column(String(30), default="confirmed", index=True)  # confirmed | recovered | correlated | uncertain
    confidence = Column(Float, default=1.0)  # 0.0 - 1.0
    is_duplicate = Column(Integer, default=0)
    is_synthetic = Column(Integer, default=0)
    raw_metadata = Column(JSON, default=dict)

    investigation = relationship("Investigation", back_populates="artifacts")
    evidence_file = relationship("EvidenceFile", back_populates="artifacts")
    browser_profile = relationship("BrowserProfile", back_populates="artifacts")

    __table_args__ = (
        Index("ix_artifacts_inv_type_status", "investigation_id", "artifact_type", "evidence_status"),
    )


class TimelineEvent(Base):
    __tablename__ = "timeline_events"

    id = Column(String(36), primary_key=True, default=_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    artifact_id = Column(String(36), ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=True)
    event_type = Column(String(50), nullable=False)
    browser_name = Column(String(40), default="unknown")
    domain = Column(String(255), default="")
    url = Column(Text, default="")
    timestamp = Column(DateTime(timezone=True), nullable=True, index=True)
    timestamp_precision = Column(String(30), default="exact")  # exact | approximate | missing
    description = Column(Text, nullable=False)
    evidence_status = Column(String(30), default="confirmed")
    severity = Column(String(20), default="info")
    confidence = Column(Float, default=1.0)

    investigation = relationship("Investigation", back_populates="timeline_events")


class EvidenceRelationship(Base):
    __tablename__ = "evidence_relationships"

    id = Column(String(36), primary_key=True, default=_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    source_artifact_id = Column(String(36), ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False)
    target_artifact_id = Column(String(36), ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False)
    relationship_type = Column(String(60), nullable=False)  # HISTORY_TO_CACHE, HISTORY_TO_COOKIE, HISTORY_TO_DOWNLOAD, HISTORY_TO_SESSION, DOMAIN_TO_ARTIFACT, RECOVERED_TO_SURVIVING, DELETION_PROXIMITY
    matching_criteria = Column(String(255), default="")
    explanation = Column(Text, default="")
    confidence = Column(Float, default=0.5)

    investigation = relationship("Investigation", back_populates="relationships")


class Finding(Base):
    __tablename__ = "findings"

    id = Column(String(36), primary_key=True, default=_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(20), default="medium", index=True)  # info | low | medium | high | critical
    detection_rule = Column(String(100), nullable=False)
    related_artifact_ids = Column(JSON, default=list)
    confidence = Column(Float, default=0.7)
    notes = Column(Text, default="")
    created_at = Column(DateTime(timezone=True), default=_utcnow)

    investigation = relationship("Investigation", back_populates="findings")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String(36), primary_key=True, default=_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=True, index=True)
    action = Column(String(100), nullable=False)
    details = Column(Text, default="")
    timestamp = Column(DateTime(timezone=True), default=_utcnow)

    investigation = relationship("Investigation", back_populates="audit_logs")


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"

    id = Column(String(36), primary_key=True, default=_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    related_artifact_id = Column(String(36), ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True)
    note = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow)

    investigation = relationship("Investigation", back_populates="notes")


class AppSetting(Base):
    __tablename__ = "app_settings"

    key = Column(String(100), primary_key=True)
    value = Column(JSON, default=dict)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)
