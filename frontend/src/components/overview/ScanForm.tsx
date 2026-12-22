import { ChevronDown, FolderSearch } from 'lucide-react'
import type { ScanSettings, ReviewFocus } from '../../data/load-report'

export function ScanForm({ scanning, loadingReport, scanError, scanRetryUntil, savedChunks, scanSettings, repository, focus, onFocusChange, onRepositoryChange, onScan }: { scanning: boolean; loadingReport: boolean; scanError: string; scanRetryUntil?: number; savedChunks?: number; scanSettings?: ScanSettings; repository: string; focus: ReviewFocus; onFocusChange: (focus: ReviewFocus) => void; onRepositoryChange: (repository: string) => void; onScan: () => void }) {
  return (
    <form className="panel scan-form" aria-busy={scanning} onSubmit={(event) => {
      event.preventDefault()
      if (!scanning && !loadingReport && !scanRetryUntil) onScan()
    }}>
      {scanSettings?.review_focus && <div className="scan-focus-field">
        <label htmlFor="review-focus">Review focus</label>
        <div className="scan-focus-control">
          <select id="review-focus" value={focus} disabled={scanning || loadingReport}
            onChange={(event) => onFocusChange(event.target.value === 'quality' ? 'quality' : 'security')}>
            <option value="security">Security</option>
            <option value="quality">Code quality</option>
          </select>
          <ChevronDown size={16} className="scan-focus-chevron" aria-hidden="true" />
        </div>
      </div>}
      <label htmlFor="repository-path">Repository path</label>
      <div className="scan-controls">
        <input
          id="repository-path"
          value={repository}
          onChange={(event) => onRepositoryChange(event.target.value)}
          placeholder="/path/to/repository"
          autoComplete="off"
          spellCheck={false}
          maxLength={4096}
          aria-invalid={Boolean(scanError)}
          aria-describedby={scanError ? 'repository-help scan-error' : 'repository-help'}
          disabled={scanning || loadingReport}
        />
        <button className="vt-primary-action" type="submit" disabled={scanning || loadingReport || Boolean(scanRetryUntil)}>
          <FolderSearch size={16} aria-hidden="true" /> {scanning ? 'Scanning…' : scanRetryUntil ? 'Retry paused' : savedChunks ? 'Resume scan' : 'Run scan'}
        </button>
      </div>
      <p id="repository-help">
        {scanSettings?.local_paths === false ? 'Paste a path within the configured scan root. ' : 'Paste the full path to any local repository. '}
        {scanSettings?.scan_root_name ? <>Leave blank to scan <strong>{scanSettings.scan_root_name}</strong>.</> : 'Leave blank to scan the default folder.'}
      </p>
      {scanError && <p id="scan-error" className="scan-error" role="alert">{scanError}</p>}
      {scanRetryUntil && <p role="status">Groq asked us to wait. You can retry after {new Date(scanRetryUntil).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit', second: '2-digit' })}.</p>}
      {!!savedChunks && <p role="status">{savedChunks} chunk{savedChunks === 1 ? '' : 's'} ready to reuse.</p>}
      {scanning && <p role="status">Scanning source files…</p>}
    </form>
  )
}
