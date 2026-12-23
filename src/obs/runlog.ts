// The run log buffer (closes AB M11). A line that names no catalogue event (only a cast or a broken line can make one)
// is kept under `log.event.refused`, with that event's quota.

import { isLogEvent, type LogEvent } from "./events.js";

export const QUOTA_FIRST = 20;
export const QUOTA_LAST = 5;
export const RUN_LOG_CAP_BYTES = 2 * 1024 * 1024;

const RESERVED_PREFIXES = Object.freeze(["run.", "persist.", "telemetry.", "analytics.", "export."] as const);
const RESERVED_NAMES: ReadonlySet<string> = new Set(["died.found", "stdout.foreign"]);

// Whether an event is in the reserved set: never dropped by the quota.
export function isReservedEvent(event: string): boolean {
  return RESERVED_NAMES.has(event) || RESERVED_PREFIXES.some((p) => event.startsWith(p));
}

// The levels below info. pino writes the label (src/log.ts); a numeric level is pino's default form.
const BELOW_INFO: ReadonlySet<unknown> = new Set(["debug", "trace", 20, 10]);

export interface RunLogSnapshot {
  // The kept lines, in the order they arrived, each without its newline.
  readonly lines: readonly string[];
  // Lines not kept, per event name; an event with none is absent.
  readonly dropped: Readonly<Partial<Record<LogEvent, number>>>;
  // UTF-8 bytes of the kept lines, a newline each.
  readonly bytes: number;
}

export interface RunLogOptions {
  // The cap in bytes. Default RUN_LOG_CAP_BYTES; a test may pass a smaller one.
  capBytes?: number;
}

interface Entry {
  readonly seq: number;
  readonly line: string;
  readonly bytes: number;
}

// A queue that takes from the front in constant time: the lines of an event after its first 20.
class Queue {
  private items: Entry[] = [];
  private start = 0;

  get length(): number {
    return this.items.length - this.start;
  }

  push(e: Entry): void {
    this.items.push(e);
  }

  shift(): Entry | undefined {
    if (this.start >= this.items.length) return undefined;
    const e = this.items[this.start];
    this.start += 1;
    if (this.start > 1024 && this.start * 2 > this.items.length) {
      this.items = this.items.slice(this.start);
      this.start = 0;
    }
    return e;
  }

  entries(): readonly Entry[] {
    return this.items.slice(this.start);
  }
}

interface EventLog {
  readonly event: LogEvent;
  readonly reserved: boolean;
  readonly head: Entry[];
  readonly rest: Queue;
  bytes: number;
  dropped: number;
}

const ENCODER = new TextEncoder();

function eventOf(line: string): { event: LogEvent; debug: boolean } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    return { event: "log.event.refused", debug: false };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { event: "log.event.refused", debug: false };
  }
  const r = parsed as Record<string, unknown>;
  return { event: isLogEvent(r.msg) ? r.msg : "log.event.refused", debug: BELOW_INFO.has(r.level) };
}

export class RunLogBuffer {
  private readonly cap: number;
  private readonly events = new Map<LogEvent, EventLog>();
  private seq = 0;
  private total = 0;

  constructor(options: RunLogOptions = {}) {
    this.cap = options.capBytes ?? RUN_LOG_CAP_BYTES;
  }

  // A destination write: one or more lines, each ending in a newline, as pino writes them.
  write(chunk: string): void {
    for (const line of chunk.split("\n")) if (line !== "") this.keep(line);
  }

  snapshot(): RunLogSnapshot {
    const kept: Entry[] = [];
    const dropped: Partial<Record<LogEvent, number>> = {};
    for (const log of this.events.values()) {
      kept.push(...log.head, ...log.rest.entries());
      if (log.dropped > 0) dropped[log.event] = log.dropped;
    }
    kept.sort((a, b) => a.seq - b.seq);
    return { lines: kept.map((e) => e.line), dropped, bytes: this.total };
  }

  private logOf(event: LogEvent): EventLog {
    let log = this.events.get(event);
    if (log === undefined) {
      log = { event, reserved: isReservedEvent(event), head: [], rest: new Queue(), bytes: 0, dropped: 0 };
      this.events.set(event, log);
    }
    return log;
  }

  private keep(line: string): void {
    const { event, debug } = eventOf(line);
    if (debug) return;
    const log = this.logOf(event);
    this.seq += 1;
    const entry: Entry = { seq: this.seq, line, bytes: ENCODER.encode(line).byteLength + 1 };
    if (log.head.length < QUOTA_FIRST) log.head.push(entry);
    else log.rest.push(entry);
    log.bytes += entry.bytes;
    this.total += entry.bytes;
    if (!log.reserved && log.rest.length > QUOTA_LAST) this.evictFrom(log);
    while (this.total > this.cap) {
      const victim = this.largest();
      if (victim === undefined) break;
      this.evictFrom(victim);
    }
  }

  // The event holding the most kept bytes; the name that sorts first breaks a tie, so the choice is the same on
  // every run.
  private largest(): EventLog | undefined {
    let best: EventLog | undefined;
    for (const log of this.events.values()) {
      if (log.bytes === 0) continue;
      if (best === undefined || log.bytes > best.bytes || (log.bytes === best.bytes && log.event < best.event)) {
        best = log;
      }
    }
    return best;
  }

  // Drop one line of an event: its oldest after its first 20, or, with none there, its newest.
  private evictFrom(log: EventLog): void {
    const gone = log.rest.length > 0 ? log.rest.shift() : log.head.pop();
    if (gone === undefined) return;
    log.bytes -= gone.bytes;
    this.total -= gone.bytes;
    log.dropped += 1;
  }
}
