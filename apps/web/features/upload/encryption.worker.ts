import { createWorkerHandler } from "./worker-engine";
import type { FromUploadWorker, ToUploadWorker } from "./worker-protocol";

const scope = globalThis as unknown as {
  postMessage(message: FromUploadWorker, transfer?: Transferable[]): void;
  addEventListener(type: "message", listener: (event: MessageEvent<ToUploadWorker>) => void): void;
};
const handle = createWorkerHandler((message, transfer) => scope.postMessage(message, transfer ?? []));
scope.addEventListener("message", event => handle(event.data));
