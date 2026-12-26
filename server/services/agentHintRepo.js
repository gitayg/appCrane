// Reads one file of a managed app's repository for agentHint.js.
import { readManagedRepoFile } from './managedRepo.js';

export const readRepoFile = (app, path) => readManagedRepoFile(app, path, { branch: app.branch || undefined });

/** The repository answered, and the file is not in it. Anything else is a failed read. */
export const isAbsent = (e) => e?.status === 404 && /^FILE_NOT_FOUND|does not exist in this app's managed repository/.test(e.message || '');
