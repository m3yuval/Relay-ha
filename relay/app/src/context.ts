import type { FastifyBaseLogger, FastifyInstance } from 'fastify';
import type { Config } from './config.js';
import type { DB } from './db.js';

export type Worker = {
  kick(): void;
  stop(): Promise<void>;
};

export type Ctx = {
  app: FastifyInstance;
  db: DB;
  config: Config;
  masterKey: Buffer;
  log: FastifyBaseLogger;
  worker: Worker;
};
