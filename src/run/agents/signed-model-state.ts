import { z } from "zod";
import { type MeteredUsage, priceOf } from "../../agent/model-price.js";
import type { Caps, ChoiceRef } from "../../authority/kernel/policykeys/model-target.js";
import { stateKeys } from "../../model/manifest.js";
import { awsErrorName, awsHttpStatus, isStateError } from "../../state/errors.js";
import type { StateStore } from "../../state/s3.js";

import { scanReadPass } from "../scan-read.js";

export { type MeteredUsage, priceOf, reserveMaximum } from "../../agent/model-price.js";

const Integer = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const Totals = z.strictObject({ input: Integer, output: Integer, microusd: Integer });
const Probe = z.strictObject({
  v: z.literal(1),
  at: Integer,
  status: z.enum(["pending", "ready", "denied", "invalid-schema", "unknown", "budget"]),
});
const Allowance = z.strictObject({
  v: z.literal(1),
  reserved: Totals,
  unpriced: z.boolean(),
  paused: z
    .strictObject({
      revision: z.string().regex(/^[a-f0-9]{64}$/),
      reason: z.enum(["budget", "throttled", "transient"]),
    })
    .nullable(),
  transientRevision: z
    .string()
    .regex(/^[a-f0-9]{64}$/)
    .optional(),
});
type Totals = z.infer<typeof Totals>;
type Probe = z.infer<typeof Probe>;
type ProbeResult = Exclude<Probe["status"], "pending">;
type Allowance = z.infer<typeof Allowance>;
type Consensus = Pick<StateStore, "scope" | "getBytesWithEtag" | "putBytesConditional">;
export type LanePause =
  | "pending"
  | "denied"
  | "invalid-schema"
  | "unknown"
  | "budget"
  | "throttled"
  | "transient"
  | "route";

export function measured(caps: Caps, used: MeteredUsage): Totals {
  return Totals.parse({
    input: used.input + used.cacheRead + used.cacheWrite,
    output: used.output,
    microusd: priceOf(caps, used),
  });
}

export function utcLaneDay(at: number): string {
  return new Date(at).toISOString().slice(0, 10);
}

// Leave time for the provider deadline and both durable writes before another scanner takes over.
export const PROBE_LEASE_MS = 5 * 60_000;
export function expiredProbe(probe: Probe, at: number): boolean {
  return probe.status === "pending" && at - probe.at >= PROBE_LEASE_MS;
}

function retryProbeWrite(error: unknown): boolean {
  if (isStateError(error, "STATE_PRECONDITION_FAILED")) return true;
  const cause = isStateError(error, "STATE_WRITE_FAILED") ? error.cause : error;
  const status = awsHttpStatus(cause);
  return status === undefined
    ? isStateError(error, "STATE_WRITE_FAILED") || awsErrorName(cause) === "TimeoutError"
    : status === 429 || status >= 500;
}

const zero: Allowance = { v: 1, reserved: { input: 0, output: 0, microusd: 0 }, paused: null, unpriced: false };

async function readSlot<S extends z.ZodType>(store: Consensus, schema: S, key: string) {
  const current = await scanReadPass("agents_reads", () => store.getBytesWithEtag(key, 4096));
  return current === null
    ? null
    : { etag: current.etag, value: schema.parse(JSON.parse(Buffer.from(current.bytes).toString("utf8"))) };
}

function writeSlot(store: Consensus, key: string, etag: string | null, value: Allowance | Probe): Promise<void> {
  return store.putBytesConditional(
    key,
    Buffer.from(JSON.stringify(value)),
    "application/json",
    etag === null ? { ifNoneMatch: true } : { ifMatch: etag },
  );
}

/** Includes outstanding reservations for ambiguous calls. Never claim a dollar total for an unpriced day. */
export async function signedLaneUsage(store: Consensus, choice: ChoiceRef, day: string) {
  const slot = await readSlot(store, Allowance, stateKeys.agentLaneAllowance(store.scope, choice.lane, day));
  if (!slot) return null;
  const { reserved, unpriced } = slot.value;
  return { day, input: reserved.input, output: reserved.output, microusd: unpriced ? null : reserved.microusd };
}

export function signedLaneState(store: Consensus, choice: ChoiceRef) {
  const probeKey = stateKeys.agentLaneProbe(store.scope, choice.lane, choice.revision);
  const updateProbe = async (status: ProbeResult, claimedAt?: number): Promise<void> => {
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const current = await readSlot(store, Probe, probeKey);
        if (claimedAt !== undefined) {
          if (current === null || current.value.at !== claimedAt)
            throw new Error("the investigation lane's probe claim changed");
          if (current.value.status === status) return;
          if (current.value.status !== "pending") throw new Error("the investigation lane's probe claim changed");
        } else if (!current || (current.value.status !== "ready" && current.value.status !== "budget")) return;
        await writeSlot(store, probeKey, current.etag, Probe.parse({ ...current.value, status }));
        return;
      } catch (error) {
        if (attempt === 2 || !retryProbeWrite(error)) throw error;
      }
    }
  };
  const allowanceKey = (day: string) => stateKeys.agentLaneAllowance(store.scope, choice.lane, day);
  const updateDay = async <T>(day: string, apply: (current: Allowance) => { next: Allowance; answer: T }) => {
    const key = allowanceKey(day);
    for (let attempt = 0; attempt < 3; attempt++) {
      const prior = await readSlot(store, Allowance, key);
      const { next, answer } = apply(prior?.value ?? zero);
      try {
        await writeSlot(store, key, prior?.etag ?? null, Allowance.parse(next));
        return answer;
      } catch (error) {
        if (!isStateError(error, "STATE_PRECONDITION_FAILED")) throw error;
      }
    }
    throw new Error("the investigation lane's allowance changed during reservation");
  };

  return {
    async probe() {
      return (await readSlot(store, Probe, probeKey))?.value ?? null;
    },
    async claimProbe(at: number, previousAt?: number) {
      let etag: string | null = null;
      if (previousAt !== undefined) {
        const prior = await readSlot(store, Probe, probeKey);
        if (prior === null || prior.value.at !== previousAt || !expiredProbe(prior.value, at)) return false;
        etag = prior.etag;
      }
      try {
        await writeSlot(store, probeKey, etag, Probe.parse({ v: 1, at, status: "pending" }));
        return true;
      } catch (error) {
        if (isStateError(error, "STATE_PRECONDITION_FAILED")) return false;
        throw error;
      }
    },
    finishProbe(at: number, status: ProbeResult) {
      return updateProbe(status, at);
    },
    reserve(day: string, caps: Caps, hold: Totals) {
      return updateDay(day, (current) => {
        if (current.paused?.revision === choice.revision) return { next: current, answer: current.paused.reason };
        const reserved = {
          input: current.reserved.input + hold.input,
          output: current.reserved.output + hold.output,
          microusd: current.reserved.microusd + hold.microusd,
        };
        if (
          reserved.input > caps.dayIn ||
          reserved.output > caps.dayOut ||
          !Number.isSafeInteger(reserved.microusd) ||
          (caps.price.mode === "strict" && (current.unpriced || reserved.microusd > caps.price.dayMicrousd))
        ) {
          return {
            next: { ...current, paused: { revision: choice.revision, reason: "budget" } },
            answer: "budget" as const,
          };
        }
        return {
          next: { ...current, reserved, paused: null, unpriced: current.unpriced || caps.price.mode === "tokens-only" },
          answer: null,
        };
      });
    },
    async settle(day: string, hold: Totals, actual: Totals) {
      await updateDay(day, (current) => ({
        next: {
          ...current,
          reserved: {
            input: current.reserved.input - hold.input + actual.input,
            output: current.reserved.output - hold.output + actual.output,
            microusd: current.reserved.microusd - hold.microusd + actual.microusd,
          },
        },
        answer: undefined,
      }));
    },
    async pauseDay(day: string, pause: "budget" | "throttled") {
      await updateDay(day, (current) => ({
        next: { ...current, paused: { revision: choice.revision, reason: pause } },
        answer: undefined,
      }));
    },
    async recordTransient(day: string) {
      await updateDay(day, (current) => {
        const repeated = current.transientRevision === choice.revision;
        return {
          next: {
            ...current,
            transientRevision: choice.revision,
            paused:
              repeated && current.paused?.revision !== choice.revision
                ? { revision: choice.revision, reason: "transient" }
                : current.paused,
          },
          answer: undefined,
        };
      });
    },
    pauseRevision(status: "denied" | "invalid-schema") {
      return updateProbe(status);
    },
  };
}

export type SignedLaneState = ReturnType<typeof signedLaneState>;
