import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { createHandler } from './app.js';
import { openStore } from './store.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const { version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const store = openStore(process.env.DATA_FILE || '/data/requests.json');
const port = Number(process.env.PORT) || 3000;

createServer(createHandler({ version, store, publicDir: join(root, 'public') }))
  .listen(port, '0.0.0.0', () => console.log(`__APP_SLUG__ v${version} listening on ${port}`));
