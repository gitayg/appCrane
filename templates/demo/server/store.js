import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';

// Requests in one JSON file. /data survives releases and restarts.

const EXAMPLES = [
  ['27-inch monitor', 'My desk at home has none', 'Maya (example)', 'approved'],
  ['Noise-cancelling headset', 'Calls from the open office', 'Tom (example)', 'open'],
  ['Standing desk', 'Shared by the support team', 'Priya (example)', 'open'],
];
export const MAX_REQUESTS = 500;

export function openStore(file, now = () => new Date().toISOString()) {
  let rows = existsSync(file)
    ? JSON.parse(readFileSync(file, 'utf8'))
    : EXAMPLES.map(([item, reason, by, status], i) => ({ id: i + 1, item, reason, by, byId: null, status, decidedBy: null, at: now() }));
  // Written beside the file and renamed, so a stop in the middle never leaves half a file.
  const save = () => { writeFileSync(`${file}.tmp`, JSON.stringify(rows, null, 2)); renameSync(`${file}.tmp`, file); };
  return {
    list: () => [...rows].reverse(),
    add({ item, reason, by, byId }) {
      const row = { id: Math.max(0, ...rows.map((r) => r.id)) + 1, item, reason, by, byId, status: 'open', decidedBy: null, at: now() };
      rows = [...rows, row].slice(-MAX_REQUESTS);
      save();
      return row;
    },
    decide(id, status, decidedBy) {
      const row = rows.find((r) => r.id === id);
      if (!row) return null;
      row.status = status;
      row.decidedBy = decidedBy;
      save();
      return row;
    },
  };
}
