export type PageKey =
  | 'overview'
  | 'new-investigation'
  | 'evidence'
  | 'history'
  | 'cookies'
  | 'cache'
  | 'sessions'
  | 'timeline'
  | 'correlation'
  | 'suspicious'
  | 'ai'
  | 'reports'
  | 'settings';

export interface Investigation {
  id: string;
  name: string;
  description: string;
  case_reference: string;
  browser_type: string;
  status: string;
  analysis_progress: number;
  analysis_stage: string;
  created_at: string;
  updated_at: string;
  evidence_count: number;
  artifact_count: number;
  recovered_count: number;
  finding_count: number;
}

export interface EvidenceFile {
  id: string;
  investigation_id: string;
  filename: string;
  source_path: string;
  file_type: string;
  sha256: string;
  file_size: number;
  acquired_at: string;
  processed_at: string | null;
  integrity_status: string;
  notes: string;
}

export interface Artifact {
  id: string;
  investigation_id: string;
  evidence_file_id: string;
  artifact_type: string;
  browser_name: string;
  url: string;
  domain: string;
  title: string;
  artifact_timestamp: string | null;
  original_timestamp: string;
  timestamp_format: string;
  source_identifier: string;
  recovery_method: string;
  evidence_status: 'confirmed' | 'recovered' | 'correlated' | 'uncertain' | string;
  confidence: number;
  is_duplicate: number;
  is_synthetic: number;
  raw_metadata: Record<string, any>;
}

export interface TimelineEvent {
  id: string;
  investigation_id: string;
  artifact_id: string | null;
  event_type: string;
  browser_name: string;
  domain: string;
  url: string;
  timestamp: string | null;
  timestamp_precision: string;
  description: string;
  evidence_status: string;
  severity: string;
  confidence: number;
}

export interface EvidenceRelationship {
  id: string;
  source_artifact_id: string;
  target_artifact_id: string;
  relationship_type: string;
  matching_criteria: string;
  explanation: string;
  confidence: number;
}

export interface Finding {
  id: string;
  title: string;
  description: string;
  severity: string;
  detection_rule: string;
  related_artifact_ids: string[];
  confidence: number;
  notes: string;
  created_at: string;
}

export interface AuditLog {
  id: string;
  action: string;
  details: string;
  timestamp: string;
}

export interface DashboardData {
  stats: {
    total_investigations: number;
    total_evidence: number;
    total_artifacts: number;
    recovered_records: number;
    suspicious_findings: number;
    integrity_verified_pct: number;
  };
  artifact_distribution: { name: string; value: number }[];
  evidence_status_distribution: { name: string; value: number }[];
  severity_distribution: { name: string; value: number }[];
  recent_investigations: {
    id: string;
    name: string;
    browser_type: string;
    status: string;
    created_at: string;
    updated_at: string;
    evidence_count: number;
  }[];
  recent_logs: AuditLog[];
}

export interface NarrativeChapter {
  step: number;
  title: string;
  summary: string;
  evidence_refs: string[];
  confidence: string;
}

export interface AppSettings {
  redact_sensitive_values: boolean;
  suspicious_domains: string[];
  ai_provider: string;
  ai_api_url: string;
  ai_model: string;
}
