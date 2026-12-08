import type { RestoredWork } from './api'

function restoredText(r: RestoredWork): string {
  if (r.restored) {
    const files = `${r.files} unreleased file${r.files === 1 ? '' : 's'}`
    const older = r.older.length
      ? ` Older saved work is kept on ${r.older.length === 1 ? 'branch' : 'branches'} ${r.older.join(', ')}.`
      : ''
    return `Restored ${files} from your last session. They are in Changes, not released yet.${older}`
  }
  if (r.reason === 'conflict') {
    return `Your unreleased changes from your last session did not apply to the current code, so this session starts clean. They are kept on branch ${r.branch}.`
  }
  return `Your unreleased changes from your last session could not be put back, so this session starts clean. They are kept on branch ${r.branch}.`
}

/** What the session start did with the user's saved work from their last session. */
export function CoderRestoredNote({ restored, onDismiss }: { restored: RestoredWork; onDismiss: () => void }) {
  return (
    <div className="coder-paused" role="status">
      {restoredText(restored)}
      <button type="button" className="coder-btn coder-btn-xs" onClick={onDismiss}>Dismiss</button>
    </div>
  )
}
