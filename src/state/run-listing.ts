import { RUN_OBJECT_SUFFIX, type RunObjectKind } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import { ulid } from "../model/ulid.js";
import { type DetailFailure, detailDeadline, readListingPage } from "./optional-details.js";

// One object per ULID under console/runs/ and runs-requested/.
export const ULID_KEY_RE = /^([0-9A-HJKMNP-TV-Z]{26})\.json$/;
export const PREVIEW_KEY_RE = /^preview-([0-9A-HJKMNP-TV-Z]{26})\.json$/;
export const MEASURE_KEY_RE = /^measure-([0-9A-HJKMNP-TV-Z]{26})\.json$/;

// The ten-character ULID time prefix: as an exclusive StartAfter it sorts before every ULID of that millisecond.
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function ulidFloor(ms: number): string {
  return ulid(Math.max(0, Math.floor(ms)), new Uint8Array(10)).slice(0, 10);
}

// A ULID's 48-bit time. Never trusted as a clock: it only says which window a console key claims, to bound listings.
export function ulidTimeMs(id: string): number {
  let ms = 0;
  for (const c of id.slice(0, 10)) ms = ms * 32 + CROCKFORD.indexOf(c);
  return ms;
}

export interface RunListing {
  run_id: RunId;
  manifest: boolean;
  post: boolean;
  // The tick gate's marker; `started` without `manifest` is an unfinished run.
  started: boolean;
  // A run with a died record and nothing else is not listed: it never started.
  died?: boolean;
  // runs/<run_id>.unrecorded.json.
  unrecorded?: boolean;
  failed?: true;
}

// The kinds come from the writers' own table (model/manifest.ts RUN_OBJECT_SUFFIX): an unmatched key is foreign.
const RUN_ID_RE = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const RUN_KIND_OF: ReadonlyMap<string, RunObjectKind> = new Map(
  Object.entries(RUN_OBJECT_SUFFIX).map(([kind, suffix]) => [suffix, kind as RunObjectKind]),
);

export function runKeyKind(rest: string): { run_id: RunId; kind: RunObjectKind } | null {
  const id = rest.slice(0, 26);
  const kind = rest[26] === "." ? RUN_KIND_OF.get(rest.slice(27)) : undefined;
  return kind === undefined || !RUN_ID_RE.test(id) ? null : { run_id: id, kind };
}

export interface ListingFailure {
  readonly page: number;
  readonly reason: DetailFailure | "missing continuation";
}

export const listingFailureWords = ({ page, reason }: ListingFailure): string =>
  `Page ${page} could not be read (${reason}).`;

// Only the marker kinds list a run; every other object sits beside a manifest or a start marker and marks nothing. A
// died record marks an entry; it never makes one (listedRuns).
export function addRunKey(runs: Map<RunId, RunListing>, m: { run_id: RunId; kind: RunObjectKind }): void {
  const entry = runs.get(m.run_id) ?? { run_id: m.run_id, manifest: false, post: false, started: false };
  if (m.kind === "manifest") entry.manifest = true;
  else if (m.kind === "started") entry.started = true;
  else if (m.kind === "post") entry.post = true;
  else if (m.kind === "died") entry.died = true;
  else if (m.kind === "unrecorded") entry.unrecorded = true;
  else if (m.kind === "failed") entry.failed = true;
  else return;
  runs.set(m.run_id, entry);
}

// Newest first. An id with only a died record is a Job that died before its marker: a death, never a run.
export function listedRuns(runs: Map<RunId, RunListing>): RunListing[] {
  return [...runs.values()]
    .filter((r) => r.manifest || r.post || r.started || r.failed === true)
    .sort((a, b) => (a.run_id < b.run_id ? 1 : a.run_id > b.run_id ? -1 : 0));
}

export interface RequestListOptions {
  readonly maxKeys?: number;
  readonly maxPages?: number;
  readonly keepPartial?: true;
  readonly signal?: AbortSignal;
}

export interface RequestListPage {
  readonly Contents?: readonly { readonly Key?: string }[];
  readonly IsTruncated?: boolean;
  readonly NextContinuationToken?: string;
}

export async function collectRequestPages(opts: {
  readonly root: string;
  readonly fromMs: number;
  readonly toMs: number;
  readonly maxPages: number;
  readonly keepPartial?: true;
  readonly signal?: AbortSignal;
  readonly parseId: (name: string) => string | null;
  readonly timeOf: (id: string) => number;
  readonly onUnexpected: (name: string, key: string) => void;
  readonly fetchPage: (token: string | undefined) => Promise<RequestListPage>;
}): Promise<{ ids: string[]; truncated: boolean; failure?: ListingFailure }> {
  const ids: string[] = [];
  let token: string | undefined;
  for (let page = 1; page <= opts.maxPages; page += 1) {
    opts.signal?.throwIfAborted();
    const next = () => opts.fetchPage(token);
    const read = opts.keepPartial
      ? await readListingPage(next, detailDeadline(), opts.signal)
      : { value: await next() };
    if ("reason" in read) return { ids: ids.sort(), truncated: true, failure: { page, reason: read.reason } };
    for (const obj of read.value.Contents ?? []) {
      const name = obj.Key?.slice(opts.root.length) ?? "";
      const id = opts.parseId(name);
      if (id === null) {
        opts.onUnexpected(name, obj.Key ?? "");
        continue;
      }
      const at = opts.timeOf(id);
      if (at >= opts.fromMs && at <= opts.toMs) ids.push(id);
    }
    if (read.value.IsTruncated !== true) return { ids: ids.sort(), truncated: false };
    token = read.value.NextContinuationToken;
    if (token === undefined) {
      return { ids: ids.sort(), truncated: true, failure: { page, reason: "missing continuation" } };
    }
  }
  return { ids: ids.sort(), truncated: true };
}
