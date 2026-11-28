// Per-app disk limits: a soft limit that warns and a hard limit the kernel
// enforces once the env's shared/ directory is a fixed-size disk image (root
// helper scripts/appcrane-app-disk.sh), plus a soft and hard limit on the
// container's writable layer, which AppCrane enforces by stopping it.
export { getDiskLimits } from './limits.js';
export { diskState, assertDiskReadyForStart, restartHoldReason, settleStaleConverts } from './state.js';
export { ensureDiskForFirstDeploy, beforeAppRename, cancelAppRename, onAppRenamed, onAppDeleted } from './lifecycle.js';
export { runDiskSweep } from './sweep.js';
