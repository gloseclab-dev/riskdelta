export type ProjectEnvironment = "local" | "staging" | "prod";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type Confidence = "high" | "medium" | "low";

export type ReportFormat = "sarif" | "json";

export type DeltaChangeType =
  | "NEW"
  | "PERSISTING"
  | "PERSISTING_RELOCATED"
  | "REGRESSED"
  | "DISAPPEARED_UNVERIFIED"
  | "REMEDIATED_PROVEN"
  | "SUPPRESSED";

export type VerificationStatus =
  | "clean_no_change"
  | "regression_detected"
  | "unverified_disappearance"
  | "risk_increased"
  | "mixed";

export interface HealthResponse {
  status: string;
  engine_version: string;
}

export interface AuthUser {
  id: string;
  username: string;
  is_default_password: boolean;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface ChangePasswordRequest {
  current_password: string;
  new_password: string;
}

export interface ProjectScope {
  id: string;
  name: string;
  environment: ProjectEnvironment;
  criticality_tier: number;
  created_at: string;
}

export interface CreateProjectRequest {
  name: string;
  environment: ProjectEnvironment;
  criticality_tier: number;
}

export interface ToolManifest {
  name: string;
  version: string | null;
  report_format: ReportFormat;
  report_sha256: string;
}

export interface FindingLocation {
  asset_path: string;
  start_line: number | null;
  end_line: number | null;
  symbol: string | null;
  package_purl: string | null;
}

export interface NormalizedFinding {
  id: string;
  fingerprint: string;
  relocation_key: string;
  scanner: string;
  rule_id: string;
  cwe_ids: string[];
  cve_id: string | null;
  title: string;
  message: string;
  severity: Severity;
  confidence: Confidence;
  location: FindingLocation;
  raw_snippet_redacted: string | null;
  suppressed: boolean;
  suppression_reason: string | null;
  metadata: Record<string, string | number | boolean>;
}

export interface SecuritySnapshot {
  id: string;
  project_id: string;
  captured_at: string;
  source_commit_sha: string | null;
  branch: string | null;
  tool_manifests: ToolManifest[];
  findings: NormalizedFinding[];
  findings_count: number;
  severity_counts: Record<string, number>;
  aggregate_risk_score: number;
}

export interface FindingDelta {
  fingerprint: string;
  matched_baseline_fingerprint: string | null;
  change_type: DeltaChangeType;
  rule_id: string;
  title: string;
  asset_path: string;
  severity_before: Severity | null;
  severity_after: Severity | null;
  risk_contribution_delta: number;
  relocated_from_line: number | null;
  relocated_to_line: number | null;
  recurrence_count: number;
  notes: string | null;
}

export interface DeltaSummaryCounts {
  new: number;
  persisting: number;
  persisting_relocated: number;
  regressed: number;
  disappeared_unverified: number;
  remediated_proven: number;
  suppressed: number;
}

export interface TemporalRiskDelta {
  id: string;
  project_id: string;
  baseline_snapshot_id: string;
  target_snapshot_id: string;
  computed_at: string;
  time_elapsed_sec: number;
  baseline_risk_score: number;
  target_risk_score: number;
  net_risk_delta: number;
  counts: DeltaSummaryCounts;
  finding_deltas: FindingDelta[];
  verification_status: VerificationStatus;
}
