import { z } from "zod";
import { Sha256Hex, sha256Hex } from "../../model/primitives.js";
import {
  beforeDeadline,
  type DetailFailure,
  DetailReadError,
  detailDeadline,
  detailReason,
  newOutcome,
  optionalWrite,
  readDetails,
  resolveOutcome,
  unavailableDetails,
} from "../../state/optional-details.js";
import type { StateStore } from "../../state/s3.js";
import { replaceableDetail } from "../../state/stored-merge.js";
import { BlastRadius, type LiveSnapshot, PqReadinessDoc, PqReadinessOutcome } from "./cases.js";

import { isReachTestWord, noEvaluation, noStoredCounts, reachFailureWords } from "./reach-test.js";

export const reachFields = {
  observed_ids: true,
  principal_ids: true,
  tested_count: true,
  denied_count: true,
  hidden_count: true,
  jewel_ids: true,
  hidden_ids: true,
  evaluations: true,
} as const;
export const SnapshotReach = z.array(BlastRadius.pick(reachFields).extend({ case_id: Sha256Hex })).max(50);

/** An advisory case as stored: its reach details have no reach object of their own, so they are left uncomputed. */
export function withoutReach<C extends Pick<LiveSnapshot["cases"][number], "blast_radius">>(c: C): C {
  const radius = { ...c.blast_radius };
  for (const field of Object.keys(reachFields) as (keyof typeof reachFields)[]) delete radius[field];
  return { ...c, blast_radius: radius };
}

const sibling = (key: string, digest: string) => key.replace(/snapshot\.json$/, `reach-v1/${digest}.json`);
// One readiness report per run, shared by the run's snapshot revisions (code, agents, advisory): a later
// revision that carries no report of its own still restores the run's report, and no other run's.
export const pqRunOf = (version: string): string => version.replace(/\.(?:code|agents|advisory)$/, "");
const pqSibling = (key: string, version: string) => key.replace(/snapshot\.json$/, `pq-v1/${pqRunOf(version)}.json`);
const pqLegacySibling = (key: string, version: string) => key.replace(/snapshot\.json$/, `pq-v1/${version}.json`);
const pqOutcomeKey = (key: string, version: string) =>
  key.replace(/snapshot\.json$/, `pq-v1/${pqRunOf(version)}.outcome`);
const PQ_PENDING_MS = 15 * 60_000;

/** A restored placeholder for a report that was recorded but is not readable here, never a stored shape. */
export const isPqPlaceholder = (pq: LiveSnapshot["pq_readiness"]): boolean =>
  pq !== undefined && (pq.report_unread === true || pq.report_state !== undefined);

/**
 * The report a merged snapshot carries: the incoming run's own when it recorded one, else the last full
 * scan's under that scan's explicit run and time. A placeholder is retained as nothing.
 */
export function mergedPqReadiness(
  fullSnap: Pick<LiveSnapshot, "pq_readiness" | "version" | "at">,
  own: Pick<LiveSnapshot, "pq_readiness">,
): LiveSnapshot["pq_readiness"] {
  const ownPq = isPqPlaceholder(own.pq_readiness) ? undefined : own.pq_readiness;
  if (ownPq !== undefined) return ownPq;
  const fullPq = isPqPlaceholder(fullSnap.pq_readiness) ? undefined : fullSnap.pq_readiness;
  if (fullPq === undefined) return undefined;
  return {
    ...fullPq,
    source_version: fullPq.source_version ?? pqRunOf(fullSnap.version),
    source_at: fullPq.source_at ?? fullSnap.at,
  };
}

const scopedOutcome = /^(outcome:(\d{13}):([0-9a-f-]{36})):([01]{1,50})$/;

const slots = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmn";
const mixedPrefix = "v2;";

function caseReferences(reference: string | undefined, length: number): (string | undefined)[] {
  if (!reference) return [];
  const scoped = scopedOutcome.exec(reference);
  if (scoped) return Array.from({ length }, (_, i) => (scoped[4]?.[i] === "1" ? scoped[1] : undefined));
  if (!reference.startsWith(mixedPrefix)) return Array.from({ length }, () => reference);
  const [, indexes, ...packed] = reference.split(";");
  const references = packed.map((part) => {
    const match = /^([a-z0-9]+)\.([A-Za-z0-9_-]{22})$/.exec(part);
    if (!match?.[1] || !match[2]) return part;
    const hex = Buffer.from(match[2], "base64url").toString("hex");
    const uuid = hex.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
    return `outcome:${parseInt(match[1], 36)}:${uuid}`;
  });
  return Array.from({ length }, (_, i) => references[slots.indexOf(indexes?.[i] ?? "-")]);
}

function combinedReference(perCase: readonly (string | undefined)[]): string | undefined {
  const unique = [...new Set(perCase.filter((entry) => entry !== undefined))];
  if (!unique.length) return undefined;
  const [first] = unique;
  if (unique.length === 1 && first?.startsWith("outcome:")) {
    return `${first}:${perCase.map((r) => (r ? "1" : "0")).join("")}`;
  }
  if (unique.length === 1 && perCase.every((r) => r === first)) return first;
  // Fifty independent outcomes and one legacy digest fit within the S3 user metadata limit.
  const packed = unique.map((ref) => {
    const outcome = scopedOutcome.exec(`${ref}:1`);
    if (!outcome?.[2] || !outcome[3]) return ref;
    const id = Buffer.from(outcome[3].replaceAll("-", ""), "hex").toString("base64url");
    return `${Number(outcome[2]).toString(36)}.${id}`;
  });
  const indexes = perCase.map((r) => (r ? slots[unique.indexOf(r)] : "-")).join("");
  return [mixedPrefix.slice(0, -1), indexes, ...packed].join(";");
}

export async function reachVersion(key: string, etag: string | null, head: (key: string) => Promise<string | null>) {
  if (!etag) return etag;
  const match = /^[^:]+:(.*(?:v2;|outcome:).*)$/.exec(etag);
  if (!match?.[1]) return etag;
  const deadline = detailDeadline();
  const references = new Set(match[1].split("|", 2).flatMap((part) => caseReferences(part, 50)));
  const stamps = await Promise.all(
    [...references].map(async (reference) => {
      const scoped = reference && scopedOutcome.exec(`${reference}:1`);
      if (!scoped) return "";
      const stamp = await beforeDeadline(() => head(sibling(key, `${scoped[3]}.outcome`)), deadline).catch(
        () => "unread",
      );
      return stamp ?? (Date.now() < Number(scoped[2]) ? "pending" : "unrecorded");
    }),
  );
  return `${etag}:${stamps.join(":")}`;
}

export type PriorReach = { snapshot: LiveSnapshot; reference?: string; touched: ReadonlySet<string> };

export function changedReachCases(
  snapshot: LiveSnapshot,
  prior: ReadonlyMap<string, LiveSnapshot["cases"][number]>,
  touched: Set<string>,
): Set<string> {
  const fields = Object.keys(reachFields) as (keyof typeof reachFields)[];
  for (const c of snapshot.cases) {
    const was = prior.get(c.case_id)?.blast_radius;
    if (was && fields.every((field) => JSON.stringify(was[field]) === JSON.stringify(c.blast_radius[field]))) {
      touched.delete(c.case_id);
    }
  }
  return touched;
}

export function storedSnapshot(
  snapshot: LiveSnapshot,
  store: Partial<Pick<StateStore, "liveSnapshotKey" | "putBytesOnce">>,
  prior?: PriorReach,
): { snapshot: LiveSnapshot; reference?: string; pqExpected: boolean } {
  const rows: z.infer<typeof SnapshotReach> = [];
  const priorRefs = caseReferences(prior?.reference, prior?.snapshot.cases.length ?? 0);
  const byCase = new Map(prior?.snapshot.cases.map((c, i) => [c.case_id, priorRefs[i]]));
  const fields = Object.keys(reachFields) as (keyof typeof reachFields)[];
  const inline = new Map(prior?.snapshot.cases.map((c) => [c.case_id, c.blast_radius]));
  const cases = snapshot.cases.map((c) => {
    const {
      tested_count,
      denied_count,
      hidden_count,
      hidden_ids,
      jewel_ids,
      observed_ids,
      principal_ids,
      evaluations,
      ...base
    } = c.blast_radius;
    const details = {
      tested_count,
      denied_count,
      hidden_count,
      hidden_ids,
      jewel_ids,
      observed_ids,
      principal_ids,
      evaluations,
    };
    if (
      (!byCase.get(c.case_id) || prior?.touched.has(c.case_id)) &&
      Object.values(details).some((value) => value !== undefined)
    )
      rows.push({ case_id: c.case_id, ...details });
    const earlier = inline.get(c.case_id);
    const fallback = earlier && Object.fromEntries(fields.map((field) => [field, earlier[field]]));
    const radius =
      tested_count === undefined
        ? base
        : { ...base, missing: base.missing.filter((gap) => gap.length !== 1 || !isReachTestWord(gap[0])) };
    return { ...c, blast_radius: { ...radius, ...fallback } };
  });
  const advisory = snapshot.advisory_cases?.map(withoutReach);
  const withCases = { ...snapshot, cases, ...(advisory && { advisory_cases: advisory }) };
  // The readiness report rests in its own object, keyed by the run that recorded it, so the stored snapshot keeps
  // the shape previous readers accept.
  const { pq_readiness, ...base } = withCases;
  // Whether this base write must carry the expectation marker: a report was recorded here and its sibling
  // write was attempted, so a reader can tell its absence apart from a snapshot that never recorded one.
  let pqExpected = false;
  if (pq_readiness !== undefined && !isPqPlaceholder(pq_readiness) && store.putBytesOnce && store.liveSnapshotKey) {
    pqExpected = true;
    const key = store.liveSnapshotKey();
    const put = store.putBytesOnce.bind(store);
    const pqDeadline = detailDeadline();
    const run = pqRunOf(snapshot.version);
    const sourceRun = pq_readiness.source_version === undefined ? undefined : pqRunOf(pq_readiness.source_version);
    if (sourceRun !== undefined && sourceRun !== run && pq_readiness.source_at !== undefined) {
      // A report retained from an earlier full scan: its rows stay under that scan's own key and version.
      // This run records only a pointer to them, never a copy under its own run.
      const sourceAt = pq_readiness.source_at;
      optionalWrite(
        async () => {
          const bytes = Buffer.from(
            JSON.stringify(
              PqReadinessOutcome.parse({ state: "saved", source_version: sourceRun, source_at: sourceAt }),
            ),
          );
          await put(pqOutcomeKey(key, snapshot.version), bytes, "application/json");
          return "saved";
        },
        () => undefined,
        pqDeadline,
      );
    } else {
      const {
        source_version: _sourceVersion,
        source_at: _sourceAt,
        report_unread: _reportUnread,
        report_state: _reportState,
        ...own
      } = pq_readiness;
      optionalWrite(
        async () => {
          const bytes = Buffer.from(JSON.stringify(PqReadinessDoc.parse({ ...own, version: run })));
          await put(pqSibling(key, snapshot.version), bytes, "application/json");
          return "saved";
        },
        async (outcome) => {
          const record: PqReadinessOutcome =
            outcome.state === "saved" ? { state: "saved" } : { state: "failed", reason: outcome.reason };
          await put(
            pqOutcomeKey(key, snapshot.version),
            Buffer.from(JSON.stringify(PqReadinessOutcome.parse(record))),
            "application/json",
          );
        },
        pqDeadline,
      );
    }
  }
  const perCase = cases.map((c) => byCase.get(c.case_id));
  if (!rows.length) return { snapshot: base, reference: combinedReference(perCase), pqExpected };
  const outcome = newOutcome();
  const { reference, id } = outcome;
  const targets = new Set(rows.map((row) => row.case_id));
  const existing = combinedReference(
    cases.map((c, i) => perCase[i] ?? (targets.has(c.case_id) ? reference : undefined)),
  );
  const replacement = combinedReference(
    cases.map((c, i) => (perCase[i] && targets.has(c.case_id) ? reference : undefined)),
  );
  const combined = replacement ? `${existing}|${replacement}` : existing;
  optionalWrite(
    async () => {
      const bytes = Buffer.from(JSON.stringify(SnapshotReach.parse(rows)));
      const digest = sha256Hex(bytes);
      if (!store.putBytesOnce || !store.liveSnapshotKey) throw new Error("Missing snapshot reach store");
      await store.putBytesOnce(sibling(store.liveSnapshotKey(), digest), bytes, "application/json");
      return digest;
    },
    async (outcome) => {
      if (store.putBytesOnce && store.liveSnapshotKey)
        await store.putBytesOnce(
          sibling(store.liveSnapshotKey(), `${id}.outcome`),
          Buffer.from(JSON.stringify(outcome)),
          "application/json",
        );
    },
    outcome.deadline,
  );
  return { snapshot: base, reference: combined, pqExpected };
}

function reachGap(c: LiveSnapshot["cases"][number], failure: DetailFailure, settled: boolean): typeof c {
  if (
    c.blast_radius.tested_count !== undefined ||
    c.blast_radius.missing.some((gap) => gap.length === 1 && gap[0] === noEvaluation)
  )
    return c;
  const reason = reachFailureWords(failure);
  return {
    ...c,
    blast_radius: {
      ...c.blast_radius,
      complete: false,
      missing: [
        [reason],
        ...(settled ? [[noStoredCounts]] : []),
        ...c.blast_radius.missing
          .filter((g) => g[0] !== reason && g[0] !== noEvaluation && g[0] !== noStoredCounts)
          .slice(0, settled ? 10 : 11),
      ],
    },
  };
}

type PqLoad =
  | { readonly pq: NonNullable<LiveSnapshot["pq_readiness"]> }
  | { readonly failure: DetailFailure }
  | { readonly missing: true };

async function loadPqDoc(
  candidates: readonly string[],
  expectedRun: string,
  get: (key: string) => Promise<Uint8Array | null>,
  deadline: number,
): Promise<PqLoad> {
  let bytes: Uint8Array | null = null;
  for (const candidate of candidates) {
    try {
      bytes = await beforeDeadline(() => get(candidate), deadline);
    } catch (error) {
      return { failure: detailReason(error) };
    }
    if (bytes !== null && bytes !== undefined) break;
  }
  if (bytes === null || bytes === undefined) return { missing: true };
  let parsed: ReturnType<typeof PqReadinessDoc.safeParse>;
  try {
    parsed = PqReadinessDoc.safeParse(JSON.parse(Buffer.from(bytes).toString("utf8")));
  } catch (error) {
    return { failure: detailReason(error) };
  }
  if (!parsed.success) return { failure: "invalid fields" };
  if (pqRunOf(parsed.data.version) !== expectedRun) return { failure: "invalid reference" };
  const { version: _docVersion, ...pq } = parsed.data;
  return { pq };
}

const pqPlaceholder = (
  s: LiveSnapshot,
  flag: { readonly report_unread: true } | { readonly report_state: "pending" | "failed" },
): LiveSnapshot => ({ ...s, pq_readiness: { items: [], unread: [], total: 0, more: 0, ...flag } });

/**
 * The optional readiness sibling, restored beside the required reach details. Every failure here is the
 * report's alone: it is named through `notify` (never the merge path's required-read failure), shown on the
 * panel as pending, failed or unread, and a missing object on a current-format snapshot retries from its
 * recorded publication outcome however old the snapshot is. `expected` is the base write's marker: with it,
 * no sibling and no outcome is a publication that has not landed (pending while fresh, failed after), never
 * a legacy absence; without it, that same absence is a legacy snapshot, named through `absent`.
 */
export async function loadPqReadiness(
  s: LiveSnapshot,
  key: string,
  get: (key: string) => Promise<Uint8Array | null>,
  deadline: number,
  notify?: (reason: DetailFailure) => void,
  absent?: () => void,
  expected = false,
): Promise<LiveSnapshot> {
  if (s.pq_readiness !== undefined) return s;
  const run = pqRunOf(s.version);
  const own = await loadPqDoc(
    [
      pqSibling(key, s.version),
      ...(pqLegacySibling(key, s.version) === pqSibling(key, s.version) ? [] : [pqLegacySibling(key, s.version)]),
    ],
    run,
    get,
    deadline,
  );
  if ("pq" in own) return { ...s, pq_readiness: own.pq };
  if ("failure" in own) {
    notify?.(own.failure);
    return pqPlaceholder(s, { report_unread: true });
  }
  let outcomeBytes: Uint8Array | null = null;
  try {
    outcomeBytes = await beforeDeadline(() => get(pqOutcomeKey(key, s.version)), deadline);
  } catch (error) {
    notify?.(detailReason(error));
    return pqPlaceholder(s, { report_unread: true });
  }
  if (outcomeBytes !== null && outcomeBytes !== undefined) {
    let outcome: ReturnType<typeof PqReadinessOutcome.safeParse>;
    try {
      outcome = PqReadinessOutcome.safeParse(JSON.parse(Buffer.from(outcomeBytes).toString("utf8")));
    } catch (error) {
      notify?.(detailReason(error));
      return pqPlaceholder(s, { report_unread: true });
    }
    if (!outcome.success) {
      notify?.("invalid fields");
      return pqPlaceholder(s, { report_unread: true });
    }
    if (outcome.data.state === "failed") {
      // A failed publication is marked for retry like a pending one: a write that timed out here can still
      // land in the store, and a later recheck must be able to replace this placeholder with the report.
      notify?.(outcome.data.reason);
      return pqPlaceholder(s, { report_state: "failed" });
    }
    if ("source_version" in outcome.data && "source_at" in outcome.data) {
      const sourceRun = pqRunOf(outcome.data.source_version);
      const source = await loadPqDoc([pqSibling(key, sourceRun)], sourceRun, get, deadline);
      if ("pq" in source) {
        return {
          ...s,
          pq_readiness: { ...source.pq, source_version: sourceRun, source_at: outcome.data.source_at },
        };
      }
      if ("failure" in source) {
        notify?.(source.failure);
        return pqPlaceholder(s, { report_unread: true });
      }
    }
    // Recorded as saved, but the object itself has not landed where this read can see it: pending, and the
    // caller retries however old the snapshot is.
    notify?.("pending");
    return pqPlaceholder(s, { report_state: "pending" });
  }
  const at = Date.parse(s.at);
  const fresh = Number.isFinite(at) && Date.now() - at >= 0 && Date.now() - at < PQ_PENDING_MS;
  if (fresh) {
    notify?.("pending");
    return pqPlaceholder(s, { report_state: "pending" });
  }
  if (expected) {
    // The base write promised a report and neither it nor its outcome landed: a failed publication, told
    // apart from a legacy snapshot by the marker alone, and marked for a timed recheck.
    notify?.("outcome not recorded");
    return pqPlaceholder(s, { report_state: "failed" });
  }
  absent?.();
  return s;
}

export async function restoreSnapshot(
  s: LiveSnapshot,
  key: string,
  digest: string | undefined,
  get: (key: string) => Promise<Uint8Array | null>,
  onUnread?: (reason: DetailFailure) => void,
  deadline = detailDeadline(),
  onReference?: (reference: string | undefined) => void,
  onPqUnread?: (reason: DetailFailure) => void,
  onPqAbsent?: () => void,
  skipPq = false,
  pqExpected = false,
): Promise<LiveSnapshot> {
  // The readiness report and the reach details restore independently, each on its own deadline and both
  // started together: a slow report can never spend the budget the reach rows need, nor the reverse. A base
  // with no expectation marker recorded no report, so it makes no readiness reads at all.
  const pqPromise: Promise<LiveSnapshot> =
    skipPq || !pqExpected || s.pq_readiness !== undefined
      ? Promise.resolve(s)
      : loadPqReadiness(s, key, get, detailDeadline(), onPqUnread ?? onUnread, onPqAbsent, pqExpected);
  if (!digest) return pqPromise;
  const withReach = restoreReach(s, key, digest, get, deadline, onUnread, onReference);
  const [withPq, reachSnapshot] = await Promise.all([pqPromise, withReach]);
  return withPq.pq_readiness === undefined ? reachSnapshot : { ...reachSnapshot, pq_readiness: withPq.pq_readiness };
}

async function restoreReach(
  withPq: LiveSnapshot,
  key: string,
  digest: string,
  get: (key: string) => Promise<Uint8Array | null>,
  deadline: number,
  onUnread?: (reason: DetailFailure) => void,
  onReference?: (reference: string | undefined) => void,
): Promise<LiveSnapshot> {
  const [base, replacement] = digest.split("|", 2);
  const prior = caseReferences(base, withPq.cases.length);
  const next = caseReferences(replacement, withPq.cases.length);
  const groups = await Promise.all(
    [...new Set([...prior, ...next])].map(async (reference) => {
      if (reference === undefined) return [reference, undefined] as const;
      const resolved = await resolveOutcome(reference, (id) => get(sibling(key, `${id}.outcome`)), deadline);
      const reason = unavailableDetails(resolved);
      const details = reason
        ? { reason }
        : resolved && Sha256Hex.safeParse(resolved).success
          ? await readDetails(SnapshotReach, () => get(sibling(key, resolved)), resolved, deadline)
          : ({ reason: "invalid reference" } as const);
      if ("reason" in details) return [reference, details] as const;
      return [reference, new Map(details.value.map(({ case_id, ...counts }) => [case_id, counts]))] as const;
    }),
  );
  const byReference = new Map<string | undefined, (typeof groups)[number][1]>(groups);
  const selected = [...prior];
  const cases = withPq.cases.map((c, i) => {
    const fresh = byReference.get(next[i]);
    const earlier = byReference.get(prior[i]);
    const current = fresh instanceof Map && fresh.has(c.case_id);
    const freshFailure = fresh instanceof Map ? (current ? undefined : "invalid reference") : fresh?.reason;
    if (freshFailure) onUnread?.(freshFailure);
    if (current) selected[i] = next[i];
    const details = current ? fresh : earlier;
    const counts = details instanceof Map ? details.get(c.case_id) : undefined;
    const failure = details instanceof Map ? (counts ? undefined : "invalid reference") : details?.reason;
    if (failure) onUnread?.(failure);
    if (!counts) {
      selected[i] = undefined;
      const reason = failure ?? freshFailure;
      return reason ? reachGap(c, reason, onReference !== undefined) : c;
    }
    const radius = { ...c.blast_radius };
    if ((current ? next[i] : prior[i])?.startsWith("outcome:")) {
      for (const field of Object.keys(reachFields) as (keyof typeof reachFields)[]) delete radius[field];
    }
    Object.assign(radius, counts);
    if (radius.tested_count !== undefined)
      radius.missing = radius.missing.filter((gap) => gap.length !== 1 || !isReachTestWord(gap[0]));
    if (freshFailure) radius.missing = [[reachFailureWords(freshFailure)], ...radius.missing].slice(0, 12);
    return { ...c, blast_radius: radius };
  });
  onReference?.(combinedReference(selected));
  return { ...withPq, cases };
}

export async function readReachForMerge(
  snapshot: LiveSnapshot,
  key: string,
  reference: string | undefined,
  get: (key: string) => Promise<Uint8Array | null>,
  deadline: number,
  opts?: { readonly pqExpected?: boolean; readonly skipPq?: boolean },
): Promise<{ snapshot: LiveSnapshot; reference?: string }> {
  let resolved = reference;
  // The reach details are required merge inputs and keep the caller's deadline and failure path whole. The
  // readiness sibling is optional recovery only: it is read afterwards, on its own deadline, and no outcome
  // of it — missing, slow or failed — can refuse the case publication this merge exists to make.
  const restored = await restoreSnapshot(
    snapshot,
    key,
    reference,
    get,
    (reason) => {
      if (!replaceableDetail(reason)) throw new DetailReadError(reason);
    },
    deadline,
    (settled) => {
      resolved = settled;
    },
    () => undefined,
    undefined,
    true,
  );
  // Optional recovery is skipped outright when the caller does not need the prior report (its own run
  // recorded one, or the merge never reads it) and when the prior base promised none.
  const withPq =
    restored.pq_readiness !== undefined || opts?.skipPq === true || opts?.pqExpected !== true
      ? restored
      : await loadPqReadiness(restored, key, get, detailDeadline(), () => undefined, undefined, true);
  return { snapshot: withPq, reference: resolved };
}
