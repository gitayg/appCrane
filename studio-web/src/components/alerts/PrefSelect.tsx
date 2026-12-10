// One app x family cell: On / Off / follows the "All my apps" default.
export function PrefSelect({ value, fallback, label, disabled, onChange }: {
  value: boolean | null
  fallback: boolean
  label: string
  disabled?: boolean
  onChange: (v: boolean | null) => void
}) {
  const inherited = value === null
  const sel = inherited ? 'default' : value ? 'on' : 'off'
  return (
    <select
      aria-label={label}
      title={inherited ? `Follows your default (${fallback ? 'on' : 'off'})` : 'Set for this app'}
      value={sel}
      disabled={disabled}
      onChange={e => onChange(e.target.value === 'default' ? null : e.target.value === 'on')}
      style={{
        fontSize: '.8rem', padding: '2px 4px', borderRadius: 4,
        background: 'var(--surface)', border: '1px solid var(--border)',
        color: inherited ? 'var(--dim)' : 'var(--text)',
        fontStyle: inherited ? 'italic' : 'normal',
        fontWeight: inherited ? 400 : 600,
      }}
    >
      <option value="default">Default ({fallback ? 'on' : 'off'})</option>
      <option value="on">On</option>
      <option value="off">Off</option>
    </select>
  )
}
