import { parentPort, workerData } from 'worker_threads';
import { extractZipHere } from './safeExtract.js';

// adm-zip inflates and writes synchronously; on the main thread a large bundle
// stopped every other request until it was done.
try {
  extractZipHere(workerData.zipPath, workerData.destDir, workerData.maxBytes);
  parentPort.postMessage({ ok: true });
} catch (e) {
  parentPort.postMessage({ ok: false, message: e.message });
}
