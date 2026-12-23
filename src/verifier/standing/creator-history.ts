import { randomUUID } from "node:crypto";
import {
  CREATION_EVENTS,
  DAY_MS,
  generationKey,
  HISTORY_MAX_BYTES,
  HOUR_MS,
  pointerKey,
  sliceCount,
  sliceDay,
  sliceIndex,
  sliceKey,
  windowOf,
} from "../../rules/clauses/creation-history.js";
import {
  type Build,
  builtInScope,
  encodeHistory,
  type Generation,
  historyHash,
  makeGeneration,
  type Pointer,
  parseGeneration,
  parsePointer,
  readBuildSlices,
  readGeneration,
  sliceOmits,
} from "../../rules/clauses/creation-history-record.js";
import { HISTORY_VISIT_MS, readSlicePages, type SliceReads } from "../../rules/clauses/creation-history-slice.js";
import type { IntakeStore } from "../intake/event-index.js";

const WAVE = 12;
const REFRESH_MS = 2 * HOUR_MS;
interface Sweep extends SliceReads {
  readonly store: Pick<IntakeStore, "get" | "putIfAbsent" | "putIfMatch">;
  readonly accounts: readonly string[];
  readonly scopeSince: number | null;
  readonly deadline: number;
}

const EMPTY: Pointer = { current: null, build: null, lease: 0, failures: 0, failure: null, retry: 0 };
type Claim = { pointer: Pointer; build: Build; etag: string };
type Progress = { state: "ready" | "yield"; build: Build };

async function claim(d: Sweep, key: string): Promise<Claim | null> {
  const stored = await d.store.get(key);
  const pointer = stored === null ? EMPTY : parsePointer(stored.text);
  const now = d.now();
  if (pointer.lease > now || !builtInScope(now, d.scopeSince)) return null;
  // A successful publish schedules refresh from its first read. A new scope can skip
  // that wait, but never a failure backoff or another writer's lease.
  if (pointer.retry > now && (pointer.failures > 0 || builtInScope(pointer.retry - REFRESH_MS, d.scopeSince)))
    return null;
  const build =
    pointer.build && builtInScope(pointer.build.started, d.scopeSince)
      ? pointer.build
      : { attempt: randomUUID(), started: now, slices: [], omissions: [] };
  const locked = encodeHistory({ ...pointer, build, lease: d.deadline + 60_000 });
  const put = stored === null ? d.store.putIfAbsent(key, locked) : d.store.putIfMatch(key, locked, stored.etag);
  // Resumed visits can propose identical lock bytes. Only a confirmed CAS winner owns the lease.
  if ((await put) !== "ok") return null;
  const owned = await d.store.get(key);
  return owned?.text === locked ? { pointer, build, etag: owned.etag } : null;
}

async function advance(d: Sweep, account: string, b: Build, prior: Generation | null): Promise<Progress> {
  const { start, end } = windowOf(b.started);
  const count = sliceCount(start, end);
  const slices = [...b.slices];
  const omissions = [...b.omissions];
  const stored = new Set([...slices, ...(prior?.slices ?? [])]);
  const nextRead = { at: 0 };
  while (slices.length < count && d.deadline - Math.max(d.now(), nextRead.at) >= HISTORY_VISIT_MS) {
    const index = slices.length;
    const nameIndex = index % CREATION_EVENTS.length;
    const day = sliceDay(start, index);
    const name = CREATION_EVENTS[nameIndex];
    if (name === undefined) throw new Error("Invalid history event");
    const q = { account, name, start: day, end: Math.min(day + DAY_MS, end) };
    const observations = await readSlicePages(d, q, nextRead);
    if (typeof observations === "string") throw new Error(observations);
    const text = encodeHistory({ observations });
    if (Buffer.byteLength(text) > HISTORY_MAX_BYTES) throw new Error("slice size");
    const hash = historyHash(text);
    const previous = prior?.slices[sliceIndex(prior.start, day, nameIndex)];
    if (previous !== undefined && previous !== hash) {
      const read = await d.store.get(sliceKey(account, previous));
      if (read === null) throw new Error("Previous history slice is unavailable");
      if (sliceOmits(read.text, previous, q.end, observations)) omissions.push(index);
    }
    if (!stored.has(hash)) {
      const key = sliceKey(account, hash);
      try {
        if ((await d.store.putIfAbsent(key, text)) === "conflict") throw new Error("History slice write conflicted");
      } catch (e) {
        if ((await d.store.get(key))?.text !== text) throw e;
      }
      stored.add(hash);
    }
    slices.push(hash);
  }
  return { state: slices.length === count ? "ready" : "yield", build: { ...b, slices, omissions } };
}

async function publish(
  d: Sweep,
  account: string,
  number: number,
  b: Build,
  prior: Generation | null,
): Promise<Pointer | null> {
  const key = generationKey(account, number, b.attempt);
  let text = (await d.store.get(key))?.text;
  if (text === undefined) {
    const texts = await readBuildSlices(
      async (k) => (await d.store.get(k))?.text ?? null,
      account,
      b.slices,
      () => d.deadline - d.now() >= 4_000,
    );
    if (texts === null) return null;
    text = encodeHistory(makeGeneration(account, number, b, d.now(), texts, prior));
    if (Buffer.byteLength(text) > HISTORY_MAX_BYTES) throw new Error("generation size");
    const put = await d.store.putIfAbsent(key, text).catch(() => "conflict");
    if (put !== "ok") {
      text = (await d.store.get(key))?.text;
      if (text === undefined) throw new Error("History generation write failed");
    }
  }
  const g = parseGeneration(text, account, number);
  if (d.now() - b.started >= 4 * HOUR_MS) throw new Error("build deadline");
  if (g.attempt !== b.attempt || g.started !== b.started || g.slices.some((hash, i) => hash !== b.slices[i]))
    throw new Error("Unexpected generation");
  return {
    ...EMPTY,
    current: { number, attempt: b.attempt, sha256: historyHash(text) },
    retry: b.started + REFRESH_MS,
  };
}

async function visit(d: Sweep, account: string): Promise<void> {
  const key = pointerKey(account);
  const c = await claim(d, key);
  if (c === null) return;
  const { pointer: p, etag } = c;
  let build = c.build;
  let candidate: Pointer | null = null;
  const save = (next: Pointer) => d.store.putIfMatch(key, encodeHistory({ ...next, lease: 0 }), etag);
  // If the candidate exists, retry only its publication. Source failures start a fresh attempt.
  const fail = (failure: string) => {
    const retryBuild = candidate === null ? null : build;
    return save({ ...p, build: retryBuild, failures: p.failures + 1, failure, retry: d.now() + 60_000 });
  };
  try {
    if (d.now() - build.started >= 4 * HOUR_MS) throw new Error("build deadline");
    const get = async (k: string) => (await d.store.get(k))?.text ?? null;
    const prior = p.current === null ? null : await readGeneration(get, account, p.current);
    const next = await advance(d, account, build, prior);
    build = next.build;
    if (next.state === "ready") candidate = await publish(d, account, (p.current?.number ?? 0) + 1, build, prior);
    await save(candidate ?? { ...p, build });
  } catch (e) {
    await fail(e instanceof Error ? e.message : "unexpected history error");
  }
}

export async function sweepCreatorHistory(d: Sweep): Promise<void> {
  if (d.accounts.length === 0 || d.deadline - d.now() < HISTORY_VISIT_MS) return;
  const start = (Math.floor(d.now() / 60_000) * WAVE) % d.accounts.length;
  const wave = [...d.accounts.slice(start), ...d.accounts.slice(0, start)].slice(0, WAVE);
  await Promise.all(wave.map((account) => visit(d, account).catch(() => undefined)));
}
