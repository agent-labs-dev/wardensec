import { createHash } from "node:crypto";
import { canon, parseCanonical } from "../../authority/kernel/canon.js";
import { isObject } from "../../authority/kernel/kinds/read.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { GenerationRef } from "../../defend/creation-history-contract.js";
import {
  DAY_MS,
  dayStart,
  generationKey,
  HOUR_MS,
  pointerKey,
  sliceCount,
  sliceDay,
  sliceKey,
  windowOf,
} from "./creation-history.js";

export interface Build {
  readonly attempt: string;
  readonly started: number;
  readonly slices: readonly string[];
  readonly omissions: readonly number[];
}

export interface Pointer {
  readonly current: GenerationRef | null;
  readonly build: Build | null;
  readonly lease: number;
  readonly failures: number;
  readonly failure: string | null;
  readonly retry: number;
}

type SeenCreator = readonly [earliest: number, lastDay: number];

export interface Generation {
  readonly account: string;
  readonly number: number;
  readonly attempt: string;
  readonly start: number;
  readonly end: number;
  readonly started: number;
  readonly finished: number;
  readonly slices: readonly string[];
  readonly seen: Readonly<Record<string, SeenCreator>>;
  readonly disagrees: boolean;
  /** Days with an unresolved omission and their number of subsequent clean builds. */
  readonly days: Readonly<Record<string, 0 | 1>>;
}

export type HistoryRead = (key: string) => Promise<string | null>;
export const historyHash = (text: string) => createHash("sha256").update(text).digest("hex");
const natural = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const hex = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const attempt = (v: unknown): v is string =>
  typeof v === "string" && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(v);
function record(text: string) {
  const parsed = parseCanonical(text);
  if (!parsed.ok || !isObject(parsed.value)) throw new Error("Invalid creator history record");
  return parsed.value;
}

function isGenerationRef(ref: Json | undefined): boolean {
  return (
    isObject(ref) &&
    Object.keys(ref).length === 3 &&
    natural(ref.number) &&
    ref.number > 0 &&
    hex(ref.sha256) &&
    attempt(ref.attempt)
  );
}

export function parsePointer(text: string): Pointer {
  const p = record(text);
  const { current, build } = p;
  if (
    (current !== null && !isGenerationRef(current)) ||
    (build !== null &&
      (!isObject(build) ||
        !attempt(build.attempt) ||
        !natural(build.started) ||
        !Array.isArray(build.slices) ||
        !build.slices.every(hex) ||
        build.slices.length > sliceCount(windowOf(build.started).start, windowOf(build.started).end) ||
        !Array.isArray(build.omissions) ||
        !build.omissions.every((i) => natural(i) && i < (build.slices as readonly Json[]).length))) ||
    !natural(p.lease) ||
    !natural(p.failures) ||
    (p.failure !== null && typeof p.failure !== "string") ||
    !natural(p.retry)
  )
    throw new Error("Invalid creator history pointer");
  return p as unknown as Pointer;
}

export function parseGeneration(text: string, account: string, number: number): Generation {
  const g = record(text);
  if (
    g.account !== account ||
    g.number !== number ||
    !attempt(g.attempt) ||
    !natural(g.started) ||
    !natural(g.finished) ||
    g.finished < g.started
  )
    throw new Error("Invalid creator history generation");
  const { start, end } = windowOf(g.started);
  if (
    g.start !== start ||
    g.end !== end ||
    !Array.isArray(g.slices) ||
    g.slices.length !== sliceCount(start, end) ||
    !g.slices.every(hex) ||
    !isObject(g.seen) ||
    !isObject(g.days) ||
    g.disagrees !== Object.keys(g.days).length > 0
  )
    throw new Error("Invalid creator history coverage");
  const inside = (day: number) => natural(day) && dayStart(day) === day && day >= start && day < end;
  for (const [id, seen] of Object.entries(g.seen)) {
    if (!/^[a-f0-9]{32}$/.test(id) || !Array.isArray(seen) || seen.length !== 2)
      throw new Error("Invalid seen creator");
    const [first, day] = seen;
    if (!natural(first) || !natural(day) || !inside(day) || first >= Math.min(end, day + DAY_MS))
      throw new Error("Invalid seen creator");
  }
  for (const [day, clean] of Object.entries(g.days))
    if (String(Number(day)) !== day || !inside(Number(day)) || (clean !== 0 && clean !== 1))
      throw new Error("Invalid disagreement day");
  return g as unknown as Generation;
}

export async function readGeneration(get: HistoryRead, account: string, ref: GenerationRef): Promise<Generation> {
  const text = await get(generationKey(account, ref.number, ref.attempt));
  if (text === null || historyHash(text) !== ref.sha256) throw new Error("Creator history generation is unavailable");
  const generation = parseGeneration(text, account, ref.number);
  if (generation.attempt !== ref.attempt) throw new Error("Creator history generation belongs to another attempt");
  return generation;
}

export async function readPointer(get: HistoryRead, account: string): Promise<Pointer | null> {
  const text = await get(pointerKey(account));
  return text === null ? null : parsePointer(text);
}

export async function readCurrent(get: HistoryRead, account: string) {
  const pointer = await readPointer(get, account);
  const ref = pointer?.current ?? null;
  const generation = ref === null ? null : await readGeneration(get, account, ref);
  return { pointer, ref, generation };
}

// The build reads the full baseline under the current scope. The query ends an hour
// earlier for delivery lag, well inside the 24-hour cutoff even at maximum freshness.
export const builtInScope = (started: number, since: number | null) => since !== null && started > since;

export const freshGeneration = (g: Generation, at: number) => g.started <= at && at - g.started <= 6 * HOUR_MS;

export type Observation = readonly [id: string, creator: string, at: number];
export type Slice = { readonly observations: readonly Observation[] };
export const encodeHistory = (value: object) => canon(value as never);

export function readSlice(text: string): Slice {
  const row = record(text);
  if (Object.keys(row).length !== 1 || !Array.isArray(row.observations)) throw new Error("Invalid history slice");
  for (const o of row.observations as readonly Json[]) {
    if (
      !Array.isArray(o) ||
      o.length !== 3 ||
      typeof o[0] !== "string" ||
      !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(o[0]) ||
      typeof o[1] !== "string" ||
      !/^[a-f0-9]{32}$/.test(o[1]) ||
      !natural(o[2])
    )
      throw new Error("Invalid history observation");
  }
  return row as unknown as Slice;
}

export function sliceOmits(prior: string, hash: string | undefined, end: number, observations: readonly Observation[]) {
  if (historyHash(prior) !== hash) throw new Error("Previous history slice hash changed");
  const present = new Set(observations.map(encodeHistory));
  return readSlice(prior).observations.some((o) => o[2] < end && !present.has(encodeHistory(o)));
}

/** Read each distinct immutable slice once, bounding simultaneous object reads. */
export async function readBuildSlices(
  get: HistoryRead,
  account: string,
  hashes: readonly string[],
  open: () => boolean,
) {
  const loaded = new Map<string, string>();
  const keys = [...new Set(hashes)];
  for (let i = 0; i < keys.length; i += 8) {
    if (!open()) return null;
    await Promise.all(
      keys.slice(i, i + 8).map(async (hash) => {
        const text = await get(sliceKey(account, hash));
        if (text === null) throw new Error("Finished history slice is unavailable");
        loaded.set(hash, text);
      }),
    );
  }
  return hashes.map((hash) => loaded.get(hash) as string);
}

/** Merge completed slices and the preceding generation's retained facts. */
export function makeGeneration(
  account: string,
  number: number,
  { attempt, started, slices, omissions }: Build,
  finished: number,
  texts: readonly string[],
  prior: Generation | null,
): Generation {
  const { start, end } = windowOf(started);
  const seen: Record<string, SeenCreator> = {};
  const days: Record<string, 0 | 1> = {};
  for (const index of omissions) days[sliceDay(start, index)] = 0;
  for (const [id, entry] of Object.entries(prior?.seen ?? {})) if (entry[1] >= start) seen[id] = entry;
  for (const [i, text] of texts.entries()) {
    if (historyHash(text) !== slices[i]) throw new Error("Finished history slice hash changed");
    const day = sliceDay(start, i);
    const slice = readSlice(text);
    for (const [, id, at] of slice.observations) {
      if (at < day || at >= Math.min(day + DAY_MS, end)) throw new Error("Observation outside history slice");
      const [first, lastDay] = seen[id] ?? [at, day];
      seen[id] = [Math.min(first, at), Math.max(lastDay, day)];
    }
  }
  // A clean build finds no new omission against its immediate predecessor. A dirty build resets every outstanding day.
  const clean = omissions.length === 0;
  for (const [day, streak] of Object.entries(prior?.days ?? {})) {
    if (Number(day) < start) continue;
    if (!clean) days[day] = 0;
    else if (streak === 0) days[day] = 1;
  }
  return {
    account,
    number,
    attempt,
    started,
    start,
    end,
    finished,
    slices,
    seen,
    days,
    disagrees: Object.keys(days).length > 0,
  };
}
