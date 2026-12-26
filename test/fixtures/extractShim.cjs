// What the restore helper container does (copyAppData.js EXTRACT_SCRIPT), for a
// fake `docker`: unpack the mounted archive into the mounted directory with the
// host's tar. Returns null when this is not that command, else its exit status.
const { spawnSync } = require('child_process');

module.exports = (argv) => {
  if (argv[0] !== 'run' || !String(argv.at(-1)).startsWith('tar -xzf /from')) return null;
  const mount = (target) => argv.map((a) => /^type=bind,source=(.*?),target=(\/\w+)/.exec(a)).find((m) => m && m[2] === target)[1];
  return spawnSync('tar', ['-xzf', mount('/from'), '-C', mount('/to')], { stdio: 'inherit' }).status;
};
