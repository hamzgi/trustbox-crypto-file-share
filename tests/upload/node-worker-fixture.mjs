import './register-types.mjs';
import { parentPort } from 'node:worker_threads';
const { createWorkerHandler } = await import('../../apps/web/features/upload/worker-engine.ts');

parentPort.on('message', createWorkerHandler((message, transfer) => parentPort.postMessage(message, transfer)));
