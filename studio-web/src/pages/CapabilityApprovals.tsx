import { CapabilityQueue } from '../components/capabilities/CapabilityQueue'
import { BuildingBlockQueue } from '../components/capabilities/BuildingBlockQueue'

export function CapabilityApprovals() {
  return (
    <div className="container">
      <h2 style={{ marginTop: 0 }}>Capability approvals</h2>
      <CapabilityQueue />
      <BuildingBlockQueue />
    </div>
  )
}
