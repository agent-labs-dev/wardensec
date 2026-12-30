import { promisify } from "node:util";
import { gunzip } from "node:zlib";

const gunzipOffLoop = promisify(gunzip);
// A chunk is one trip to the thread pool; zlib's 16 KiB doubles a large object's time.
const INFLATE_CHUNK_BYTES = 256 * 1024;
let lastInflate: Promise<void> = Promise.resolve();
let unsettled = 0;

// Off the event loop, one at a time: side by side, every large object would be held inflated at once.
export function inflate(bytes: Uint8Array, maxOutputLength: number): Promise<Buffer> {
  const turn = lastInflate.then(() => gunzipOffLoop(bytes, { maxOutputLength, chunkSize: INFLATE_CHUNK_BYTES }));
  const settle = (): void => {
    unsettled -= 1;
  };
  unsettled += 1;
  // Settles to nothing: the queue keeps no object, and a failed inflate does not stop the next.
  lastInflate = turn.then(settle, settle);
  return turn;
}

/** The end of the inflates queued so far, or null when there are none. */
export function inflatesInFlight(): Promise<void> | null {
  return unsettled === 0 ? null : lastInflate;
}
