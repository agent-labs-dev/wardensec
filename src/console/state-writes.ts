import { errorInfo } from "../obs/errors.js";
import type { ObsLog } from "../obs/log.js";
import { isStateError } from "../state/errors.js";
import { StateStore, type StateStoreOptions } from "../state/s3.js";
import { answering } from "./read-context.js";

/**
 * The console's state store. A page answers a failed write with fixed words, so the cause is said here, once, for every
 * write the console makes: the closed error (S3's code and status), the request and the route. Never the key, which can
 * carry a person or a plan. A lost condition is an answer the caller asked for, not a failure.
 */
export class ConsoleStateStore extends StateStore {
  constructor(
    options: StateStoreOptions,
    private readonly writes: Pick<ObsLog, "error">,
  ) {
    super(options);
  }

  override putBytesConditional(...write: Parameters<StateStore["putBytesConditional"]>): Promise<void> {
    return this.said(() => super.putBytesConditional(...write));
  }

  override putBytesOnce(...write: Parameters<StateStore["putBytesOnce"]>): ReturnType<StateStore["putBytesOnce"]> {
    return this.said(() => super.putBytesOnce(...write));
  }

  private async said<T>(write: () => Promise<T>): Promise<T> {
    try {
      return await write();
    } catch (e) {
      const at = answering.getStore();
      if (!isStateError(e, "STATE_PRECONDITION_FAILED") && !isStateError(e, "STATE_OVERWRITE_REFUSED"))
        this.writes.error("console.write.failed", {
          request_id: at?.request_id ?? null,
          path: at?.path ?? null,
          error: errorInfo(e),
        });
      throw e;
    }
  }
}
