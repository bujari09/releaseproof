// Tiny static server for the ReleaseProof verify page. No dependencies.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { startPublisherSites } from './demo/publishers.js';

const root = dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.PORT ?? 3000);

// Only these files are served.
const routes = {
  '/': ['web/index.html', 'text/html; charset=utf-8'],
  '/index.html': ['web/index.html', 'text/html; charset=utf-8'],
  '/app.js': ['web/app.js', 'text/javascript; charset=utf-8'],
  '/core.js': ['src/core.js', 'text/javascript; charset=utf-8'],
};

createServer(async (req, res) => {
  const route = routes[new URL(req.url, 'http://x').pathname];
  if (!route) {
    res.writeHead(404, { 'Content-Type': 'text/plain' }).end('Not found');
    return;
  }
  try {
    const body = await readFile(join(root, route[0]));
    res.writeHead(200, { 'Content-Type': route[1], 'Cache-Control': 'no-store' }).end(body);
  } catch {
    res.writeHead(500, { 'Content-Type': 'text/plain' }).end('Cannot read file');
  }
}).listen(port, () => console.log(`ReleaseProof verify page: http://localhost:${port}`));

// Local demo: also serve the demo publishers' key files (set RP_DEMO_PUBLISHERS=0 to skip).
if (process.env.RP_DEMO_PUBLISHERS !== '0') {
  startPublisherSites().catch((err) => console.error(`Demo publisher sites not started: ${err.message}`));
}
