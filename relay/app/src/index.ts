import { createRelay } from './app.js';
import { loadConfig } from './config.js';

const config = loadConfig();
const bootstrapAdminPassword = process.env.RELAY_BOOTSTRAP_ADMIN_PASSWORD ?? '';
const app = await createRelay(config, { bootstrapAdminPassword });
let closing = false;

async function shutdown(): Promise<void> {
  if (closing) return;
  closing = true;
  await app.close();
  process.exit(0);
}

process.on('SIGTERM', () => {
  void shutdown();
});
process.on('SIGINT', () => {
  void shutdown();
});

await app.listen({ host: config.host, port: config.port });
