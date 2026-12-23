import type { AwsTimeService, AwsTimeSink, TrustedClock } from "../../time/trusted.js";

// Every wait and deadline in the collectors goes through a Clock so tests run without wall time.
export interface Clock {
  now(): number;
  sleep(ms: number, signal?: AbortSignal): Promise<void>;
}

export const systemClock: Clock = {
  now: () => Date.now(),
  sleep: (ms, signal) =>
    new Promise<void>((resolve, reject) => {
      signal?.throwIfAborted();
      const abort = () => {
        clearTimeout(timer);
        reject(signal?.reason);
      };
      const timer = setTimeout(
        () => {
          signal?.removeEventListener("abort", abort);
          resolve();
        },
        Math.max(0, ms),
      );
      signal?.addEventListener("abort", abort, { once: true });
    }),
};

// AWS time for the SDK clients. The SDK reads each response's `Date` header to correct its own signing clock and then
// drops it, so a wrong node clock never shows.

type Handler<A, R> = (args: A) => Promise<R>;
type Middleware = <A, R>(next: Handler<A, R>) => Handler<A, R>;

// The part of an SDK client this file touches.
export interface WatchableClient {
  middlewareStack: {
    add(middleware: Middleware, options: { step: "deserialize"; priority: "low"; name: string }): void;
  };
}

export const AWS_DATE_MIDDLEWARE = "wardenAwsDate";

// The `Date` header of a raw HTTP response, or undefined. Header names are matched without case. Nothing else of the
// response is read.
export function dateHeaderOf(response: unknown): unknown {
  if (typeof response !== "object" || response === null) return undefined;
  const headers = (response as { headers?: unknown }).headers;
  if (typeof headers !== "object" || headers === null) return undefined;
  const h = headers as Record<string, unknown>;
  if (Object.hasOwn(h, "date")) return h.date;
  for (const key of Object.keys(h)) if (key.toLowerCase() === "date") return h[key];
  return undefined;
}

// Reads the `Date` header of every attempt's raw response, error responses included, and reports it to the sink with
// the monotonic time the request was sent, so an answer held in transit widens the bounds rather than moving them.
export function awsDateMiddleware(sink: AwsTimeSink, service: AwsTimeService): Middleware {
  return (next) => async (args) => {
    const sent = sink.sent();
    const out = await next(args);
    sink.observe(service, dateHeaderOf((out as { response?: unknown }).response), sent);
    return out;
  };
}

// Attaches the middleware to one client. Call once per client.
export function watchAwsTime(client: WatchableClient, sink: AwsTimeSink, service: AwsTimeService): void {
  client.middlewareStack.add(awsDateMiddleware(sink, service), {
    step: "deserialize",
    priority: "low",
    name: AWS_DATE_MIDDLEWARE,
  });
}

// The run and the collectors now both pass cancellation through waits.
export type RunClock = Clock;

// A run clock on AWS time: `now()` is `awsNow()`, and waits go to `base`. It exists only once an STS answer has been
// read, so a run never starts on the node's clock and then jumps.
export function awsTimeClock(trusted: TrustedClock, base: RunClock): RunClock | null {
  if (trusted.awsNow() === null) return null;
  let floor = Number.NEGATIVE_INFINITY;
  return {
    now: () => {
      floor = Math.max(floor, trusted.awsNow() ?? floor);
      return floor;
    },
    sleep: (ms, signal) => base.sleep(ms, signal),
  };
}
