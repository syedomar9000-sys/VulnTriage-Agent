export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type RoadmapStatus = 'done' | 'in-progress' | 'planned'

export interface TaintStep {
  kind: 'source' | 'assignment' | 'return' | 'sink'
  label: string
  location: string
}

export interface PatchSuggestion {
  before: string
  after: string
}

export type PatchStrategy = 'literal_eval' | 'yaml_safe_load'

export interface PatchPreview {
  diff: string
  checks: string[]
  checksum: string
  status: 'validated' | 'approved'
}

export interface ScanResult {
  id: string
  status: 'complete'
  ai_enabled: boolean
  report: SecurityReport
}

export interface Finding {
  id: string
  severity: Severity
  rule: string
  file: string
  line: number
  cwe: string
  title: string
  explanation: string
  code: string[]
  vulnerable_line: number
  taint_trace?: TaintStep[]
  patch?: PatchSuggestion | null
  patch_strategies?: PatchStrategy[]
  patch_status?: PatchPreview['status']
  triage?: {
    score: number
    confidence: 'traced' | 'rule match'
    recommendation: string
  }
  ai_review?: {
    assessment: string
    verification: string
    priority: 'immediate' | 'soon' | 'routine'
    patch_strategy: PatchStrategy | 'manual'
  }
}

export interface SecurityReport {
  privacy_protected?: boolean
  review_coverage?: {
    files_eligible: number
    files_reviewed: string[]
    files_skipped: string[]
    chunks_reviewed: number
    chunks_at_finding_limit?: number
    short_retries?: number
  }
  coverage?: {
    detected: Record<string, number>
    javascript: { eligible: number; scanned: number; unavailable?: boolean }
    native?: Record<string, { eligible: number; scanned: number }>
  }
  ai_scan?: {
    status: 'not_configured' | 'no_eligible_files' | 'unavailable' | 'sampled'
    reviewed: number
    suggestions: { file: string; line: number; title: string; rationale: string; fix: string }[]
  }

  project: {
    title: string
    description: string
  }
  generated_at: string
  summary: {
    total_findings: number
    manual_review_count?: number
    critical: number
    high: number
    medium: number
    low: number
    files_scanned: number
  }
  findings: Finding[]
  policy_review?: { file: string; function: string; status: "checked" | "unavailable" | "not_established"; rows: { field: string; line: number; decision: "allowed" | "not_allowed" | "unknown" }[] }
  manual_review?: (Finding & {
    evidence_status: "unsupported" | "uncertain" | "not_checked"
    review_reason?: "rate_limited" | "verifier_unavailable" | "missing_verdict" | "source_unavailable" | "verification_limit"
  })[]
}
