import { AsyncLocalStorage } from "node:async_hooks";
import type { LogId } from "../obs/fields.js";
import type { ReadCause } from "./words/read-failures.js";

// Presentation observations live only for the current request. No result here
// participates in authentication, a write decision, or a signed record.
export const pending = new AsyncLocalStorage<{
  failures: Map<string, ReadCause>;
  shown: Set<string>;
  board?: Promise<unknown>;
}>();
export function displayCause(source: string): ReadCause | undefined {
  return pending.getStore()?.failures.get(source);
}

/** The request being answered, for log lines written below the routes: its id and its route's template. */
export const answering = new AsyncLocalStorage<{
  readonly request_id: LogId<"trace_id"> | null;
  readonly path: LogId<"route"> | null;
}>();
