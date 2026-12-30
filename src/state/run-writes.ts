import { beforeDeadline, DETAIL_DEADLINE_MS, pendingOptionalWrites } from "./optional-details.js";

// One run's writes, shared by all its state stores. A writer may catch its error and go on; persist reads this record
// before it seals a refused report's board.

// A plain failure here leaves the run whole: persist has codes for the first three, the next run retries the readback,
// a lost blast cache is swept again, and readers are told of details not saved. A conflict still counts.
// Each is a whole path beneath the writing store's prefix: an instance may be named after any part of one.
const OPTIONAL_PATHS: readonly RegExp[] = [
  /^runs\/[^/]+\.telemetry\.json\.gz$/,
  /^obs\/counters\//,
  /^agent\/memory\//,
  /^notify\/readback\//,
  /^blast\/sweep\.json$/,
  /^dashboard\//,
  /^footprint\/[^/]+\.json\.[^/]+$/,
];

/** A key and the prefix of the store that writes it. */
export interface StoreKey {
  readonly prefix: string;
  readonly key: string;
}

// A key that is not beneath its prefix is required.
function optional({ prefix, key }: StoreKey): boolean {
  const root = `${prefix}/`;
  return key.startsWith(root) && OPTIONAL_PATHS.some((path) => path.test(key.slice(root.length)));
}

// Only `track` makes one, and StateStore.send takes one, so no PutObject goes out unrecorded.
class OpenWrite {
  constructor(
    private readonly refused: () => void,
    private readonly said: (digest: string) => void,
  ) {}

  /** The bytes this write is of, once they are made. A later write that lands them clears this one's failure. */
  carries(digest: string): void {
    this.said(digest);
  }

  /** S3 refused the condition. Called before any readback; only proof that the key holds these bytes clears it. */
  conflicted(): void {
    this.refused();
  }
}

export type { OpenWrite };

export class RunWrites {
  private readonly inFlight = new Map<Promise<void>, string>();
  private readonly conflicts = new Map<symbol, string>();
  private readonly lost = new Map<string, string>();

  /**
   * Records one write from before its bytes are made until `write` settles. Returning says the key holds its bytes. One
   * that fails before it says which bytes it carries stays lost: no later write can be known to land them.
   */
  async track<T>(at: StoreKey, write: (open: OpenWrite) => Promise<T>): Promise<T> {
    const attempt = Symbol(at.key);
    let digest: string | undefined;
    let done = (): void => undefined;
    const flight = new Promise<void>((resolve) => {
      done = resolve;
    });
    this.inFlight.set(flight, at.key);
    try {
      const refused = () => void this.conflicts.set(attempt, at.key);
      const out = await write(
        new OpenWrite(refused, (made) => {
          digest = made;
        }),
      );
      this.conflicts.delete(attempt);
      if (digest !== undefined) this.lost.delete(`${at.key}\n${digest}`);
      return out;
    } catch (e) {
      if (!this.conflicts.has(attempt)) this.lose(at, digest);
      throw e;
    } finally {
      this.inFlight.delete(flight);
      done();
    }
  }

  /** A write that failed, until the same bytes land under the key. */
  lose(at: StoreKey, digest = ""): void {
    if (!optional(at)) this.lost.set(`${at.key}\n${digest}`, at.key);
  }

  unproven(): string[] {
    return [...new Set([...this.conflicts.values(), ...this.lost.values(), ...this.inFlight.values()])].sort();
  }

  /** Waits a bounded time for the writes in flight; one that outlasts it did not land. */
  async allLanded(signal?: AbortSignal): Promise<boolean> {
    // One deadline for an optional write, one for the record of its outcome.
    const deadline = performance.now() + 2 * DETAIL_DEADLINE_MS;
    const open = () => [...this.inFlight.keys(), ...pendingOptionalWrites()];
    try {
      while (open().length > 0) await beforeDeadline(() => Promise.allSettled(open()), deadline, signal);
    } catch {
      return false;
    }
    return this.unproven().length === 0;
  }
}
