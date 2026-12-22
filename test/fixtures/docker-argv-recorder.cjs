// For the tests' recording `docker` shims: what a container is given, however
// it was handed over. docker.js passes an app's variables in an --env-file (and
// a multi-line value by name), which is gone once docker returns, so the shim
// records them as the `-e KEY=value` they amount to.
const fs = require('fs');

module.exports = function record(log, args) {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    if (args[0] === 'run' && args[i] === '--env-file') {
      for (const line of fs.readFileSync(args[++i], 'utf8').split('\n').filter(Boolean)) out.push('-e', line);
    } else if (args[0] === 'run' && args[i] === '-e' && !args[i + 1].includes('=')) {
      const name = args[++i];
      out.push('-e', `${name}=${process.env[name]}`);
    } else out.push(args[i]);
  }
  fs.appendFileSync(log, `${JSON.stringify(out)}\n`);
};
