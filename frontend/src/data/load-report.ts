import { apiRequest, post } from './api-client'
import sampleReport from './sample-report.json'
import type { Finding, PatchPreview, PatchStrategy, ScanResult, SecurityReport, Severity, TaintStep } from '../types/report'

function parseSeverity(value: string): Severity {
  if (value === 'critical' || value === 'high' || value === 'medium' || value === 'low') {
    return value
  }
  throw new Error(`Unsupported finding severity in sample report: ${value}`)
}

function parseTaintKind(value: string): TaintStep['kind'] {
  if (value === 'source' || value === 'assignment' || value === 'return' || value === 'sink') {
    return value
  }
  throw new Error(`Unsupported taint-trace step kind in sample report: ${value}`)
}

export function loadSampleReport(): SecurityReport {
  return {
    ...sampleReport,
    findings: sampleReport.findings.map((finding) => ({
      ...finding,
      severity: parseSeverity(finding.severity),
      taint_trace: finding.taint_trace?.map((step) => ({
        ...step,
        kind: parseTaintKind(step.kind),
      })),
    })),
  }
}

export type ReviewFocus = 'security' | 'quality'

export interface ScanSettings {
  scan_root_name?: string
  local_paths?: boolean
  review_focus?: boolean
}

export async function loadScanSettings(signal: AbortSignal): Promise<ScanSettings | undefined> {
  return apiRequest('/api/health', { signal, cache: 'no-store' })
}

export function scanRepository(repository: string, focus: ReviewFocus = 'security'): Promise<ScanResult> {
  return post('/api/scan', { repository, focus, all_chunks: true })
}

export function reviewFinding(url: string): Promise<Finding> {
  return post(`${url}/triage`, {})
}

export function previewPatch(url: string, strategy: PatchStrategy): Promise<PatchPreview> {
  return post(`${url}/patch`, { strategy })
}

export function approvePatch(url: string, checksum: string): Promise<Finding> {
  return post(`${url}/patch/approve`, { checksum })
}

export interface SavedScan {
  id: string
  title: string
  generated_at: string
}

export async function listScans(signal: AbortSignal): Promise<SavedScan[]> {
  const { scans } = await apiRequest<{ scans: SavedScan[] }>('/api/scans', { cache: 'no-store', signal })
  return scans
}

export function openSavedScan(id: string): Promise<ScanResult> {
  return apiRequest(`/api/scan/${id}`, { cache: 'no-store' })
}
