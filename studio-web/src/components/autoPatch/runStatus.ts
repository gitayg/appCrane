/** How an auto-patch run's status reads: a sandbox-only fix must not look like a production one. */
export function runStatusLabel(status: string): string {
  return status === 'applied_sandbox' ? 'fixed in sandbox only' : status.replace(/_/g, ' ')
}
