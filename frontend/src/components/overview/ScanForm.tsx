import { FolderSearch } from 'lucide-react'
import type { ScanSettings } from '../../data/load-report'

export function ScanForm({ scanning, loadingReport, scanError, scanSettings, repository, onRepositoryChange, onScan }: { scanning: boolean; loadingReport: boolean; scanError: string; scanSettings?: ScanSettings; repository: string; onRepositoryChange: (repository: string) => void; onScan: () => void }) {
  return (
    <form className="panel scan-form" aria-busy={scanning} onSubmit={(event) => {
      event.preventDefault()
      if (!scanning && !loadingReport) onScan()
    }}>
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
        <button className="vt-primary-action" type="submit" disabled={scanning || loadingReport}>
          <FolderSearch size={16} aria-hidden="true" /> {scanning ? 'Scanning…' : 'Run scan'}
        </button>
      </div>
      <p id="repository-help">
        {scanSettings?.local_paths === false ? 'Paste a path within the configured scan root. ' : 'Paste the full path to any local repository. '}
        {scanSettings?.scan_root_name ? <>Leave blank to scan <strong>{scanSettings.scan_root_name}</strong>.</> : 'Leave blank to scan the default folder.'}
      </p>
      {scanError && <p id="scan-error" className="scan-error" role="alert">{scanError}</p>}
      {scanning && <p role="status">Scanning source files…</p>}
    </form>
  )
}
