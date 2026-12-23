import { deflateRawSync } from "node:zlib";
import { isAuthorityKind } from "../../authority/kernel/body.js";
import { canon } from "../../authority/kernel/canon.js";
import { MAX_CLAIMS } from "../../authority/kernel/enrol.js";
import { MAX_GENESIS_RECORD_BYTES, sizeCapFor } from "../../authority/kernel/record.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { MAX_FORM_BYTES, MAX_LINK } from "../../authority/words/registration-limits.js";
import { sha256Hex } from "../../model/primitives.js";

/** A record larger than any body a person can review is not read. */
export const MAX_RECORD_CHARS = 48 * 1024;

/** One passkey's claim and ceremony: about 2 KB measured, twice that held back. */
const CLAIM_CHARS = 4 * 1024;
const FORM_SLACK = 1024;

/**
 * The most the signer's return form adds around a record: its intent token (8 + 13 + 43 characters and its two
 * dots), the record field's name, and a door token of at most 800 characters with its name. Every other byte of
 * that form is the record itself, percent-encoded: at most three bytes for each byte of it.
 */
const RETURN_FORM_FIXED_BYTES = "intent=".length + 66 + "&record=".length + "&door=".length + 800;

/** Only the founding kinds and the two records carrying their canonical text need the larger form. */
function largeRecord(kind: string): boolean {
  return isAuthorityKind(kind) && sizeCapFor(kind) === MAX_GENESIS_RECORD_BYTES;
}

export function returnRecordCharsForKind(kind: string): number {
  return largeRecord(kind) ? MAX_GENESIS_RECORD_BYTES : MAX_RECORD_CHARS;
}

export function returnFormBytesForKind(kind: string): number {
  return largeRecord(kind) ? 3 * MAX_GENESIS_RECORD_BYTES + RETURN_FORM_FIXED_BYTES : MAX_FORM_BYTES;
}

/** Only confirmation posts an acceptance (including its invitation) in the draft's hidden fields. */
export function draftFormBytesForKind(kind: string): number {
  return kind === "keeper.confirm" ? returnFormBytesForKind(kind) : MAX_FORM_BYTES;
}

export function draftFieldsCharsForKind(kind: string): number {
  return kind === "keeper.confirm" ? returnRecordCharsForKind(kind) : 16 * 1024;
}

/** Whether the record for a pre-body, with every passkey a first signature may carry, comes back whole. */
export function recordFits(body: string): boolean {
  const escaped = JSON.stringify(body);
  const claims = MAX_CLAIMS * CLAIM_CHARS;
  return (
    escaped.length + claims <= MAX_RECORD_CHARS &&
    encodeURIComponent(escaped).length + claims + FORM_SLACK <= MAX_FORM_BYTES
  );
}

/**
 * The signer opens a record only inline in its link (MAX_LINK characters of fragment, the one number the signer
 * and every drafter import). A draft whose finished link is longer is refused here, before the person is sent to
 * the signer, never there.
 */
export function signingLinkChars(link: unknown): number {
  return Buffer.from(JSON.stringify(link), "utf8").toString("base64url").length;
}

/**
 * Whether a genesis pre-body, with every passkey claim and ceremony a first signature may carry, fits the
 * kernel's genesis envelope and the console decide route's derived return bound for its kind.
 */
export function genesisRecordFits(body: string): boolean {
  const escaped = JSON.stringify(body);
  const claims = MAX_CLAIMS * CLAIM_CHARS;
  return (
    Buffer.byteLength(escaped, "utf8") + claims <= MAX_GENESIS_RECORD_BYTES &&
    encodeURIComponent(escaped).length + claims + FORM_SLACK <= returnFormBytesForKind("genesis")
  );
}

/**
 * The link object carrying a body: plain (version 2) while that fits, so ordinary links stay readable and
 * unchanged, and compressed (version 3) only when the plain link would pass MAX_LINK. Version 3 carries the
 * body's kind (the signer caps inflation by it, then checks the inflated body's own kind against it), the raw
 * DEFLATE bytes of the body as base64url, and the body's SHA-256. The canonical body itself never changes:
 * it is what is hashed, shown and signed once inflated.
 */
export function linkWithBody(
  rest: Readonly<Record<string, unknown>>,
  bodyText: string,
  kind: string,
): Record<string, unknown> {
  const plain = { v: 2, body: bodyText, ...rest };
  if (signingLinkChars(plain) <= MAX_LINK) return plain;
  const bodyz = deflateRawSync(Buffer.from(bodyText, "utf8"), { level: 9 }).toString("base64url");
  return { v: 3, kind, bodyz, body_sha256: sha256Hex(bodyText), ...rest };
}

function kindOfBody(bodyText: string): string {
  try {
    const parsed = JSON.parse(bodyText) as { kind?: unknown };
    return typeof parsed.kind === "string" ? parsed.kind : "";
  } catch {
    return "";
  }
}

function restOfLink(link: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const { v: _v, body: _body, bodyz: _bodyz, body_sha256: _sha, kind: _kind, ...rest } = link;
  return rest;
}

/** The list that makes a record too large to draft, its count, and a count of its first entries that fits. */
export interface TooLargeDetail {
  readonly field: string;
  readonly count: number;
  readonly max: number;
  /** Whether a record holding the first `max` entries was itself measured and fits. */
  readonly maxVerified?: boolean;
}

const FIELD_LABELS: Readonly<Record<string, string>> = {
  path_targets: "deployment targets",
  path_access: "deployment access rows",
  stack_targets: "stacks to remove",
  regions: "regions",
  accounts: "accounts",
  clusters: "clusters",
  channels: "notice channels",
  params: "install parameters",
  policy: "policy changes",
  changes: "changes",
  targets: "targets",
  deploy_assumers: "roles that may use the deployment role",
  alarm_targets: "alarm destinations",
  network: "network facts",
};

// What a person does instead, where the product already has a way; a field absent here has none in this record.
const FIELD_NEXT: Readonly<Record<string, string>> = {
  path_targets: "You can set up without Defend now and turn it on later.",
  path_access: "You can set up without Defend now and turn it on later.",
  channels: "Add the rest in a later record.",
  policy: "Sign the rest as later records.",
  changes: "Sign the rest as later records.",
};

function grouped(n: number): string {
  return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

/**
 * The one sentence a too-large draft is refused with, wherever it was drafted. It never names a maximum: a
 * compressed link's size is not guaranteed to grow with each added entry, so no searched count is known to be
 * the largest that fits. It names only what was measured — the count that does not fit, and, when one was
 * measured, a count of the first entries that does.
 */
export function tooLargeSentence(detail: TooLargeDetail): string {
  const next = FIELD_NEXT[detail.field] === undefined ? "" : ` ${FIELD_NEXT[detail.field]}`;
  if (detail.field === "characters")
    return `This record is ${grouped(detail.count)} characters; that is too large for one record to sign.${next}`;
  const label = FIELD_LABELS[detail.field] ?? detail.field.replaceAll("_", " ");
  const fitted =
    detail.maxVerified === true && detail.max > 0 ? ` The first ${grouped(detail.max)} fit in one record.` : "";
  return `This record lists ${grouped(detail.count)} ${label}; that is too large for one record.${fitted}${next}`;
}

type Segments = readonly (string | number)[];

function listsIn(value: Json, at: Segments, out: { at: Segments; size: number; count: number }[]): void {
  if (Array.isArray(value)) {
    if (value.length > 0) out.push({ at, size: JSON.stringify(value).length, count: value.length });
    value.forEach((item, i) => {
      listsIn(item, [...at, i], out);
    });
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) listsIn(v as Json, [...at, k], out);
  }
}

function withListCount(body: Json, at: Segments, count: number): string | null {
  const clone = JSON.parse(JSON.stringify(body)) as Record<string, unknown>;
  let atParent: unknown = clone;
  for (const segment of at.slice(0, -1)) {
    atParent = (atParent as Record<string, unknown>)[segment as string];
    if (atParent === null || typeof atParent !== "object") return null;
  }
  const key = at[at.length - 1];
  if (key === undefined) return null;
  const list = (atParent as Record<string, unknown>)[key as string];
  if (!Array.isArray(list)) return null;
  (atParent as Record<string, unknown>)[key as string] = list.slice(0, count);
  try {
    return canon(clone as Json);
  } catch {
    return null;
  }
}

/**
 * The largest list in a body, with a count of its first entries for which `fits` was measured to hold, or null
 * when the body holds no list. `fits` is the caller's whole bound for the re-spelled body (its link, and the
 * record's way back). The search probes counts by halves, which assumes `fits` only turns false as the list
 * grows; a compressed size can break that, so the count found is measured once more before it is named, and
 * walked down until it fits. The named count is therefore always one that fits, never claimed the largest.
 */
export function largestListTooLarge(bodyText: string, fits: (candidate: string) => boolean): TooLargeDetail | null {
  let body: Json;
  try {
    body = JSON.parse(bodyText) as Json;
  } catch {
    return null;
  }
  const lists: { at: Segments; size: number; count: number }[] = [];
  listsIn(body, [], lists);
  lists.sort((a, b) => b.size - a.size || b.count - a.count);
  const largest = lists[0];
  if (largest === undefined) return null;
  const measured = (count: number): boolean => {
    const candidate = withListCount(body, largest.at, count);
    return candidate !== null && fits(candidate);
  };
  let lo = 0;
  let hi = largest.count;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (measured(mid)) lo = mid;
    else hi = mid - 1;
  }
  while (lo > 0 && !measured(lo)) lo -= 1;
  const field = [...largest.at].reverse().find((s) => typeof s === "string") ?? "fields";
  return { field: String(field), count: largest.count, max: lo, maxVerified: measured(lo) };
}

/**
 * Whether a finished signer link is too large for the signer to open, and which list makes it so. `link` is the
 * exact object the link's fragment carries; its `body` is `bodyText`.
 */
export function tooLargeForLink(bodyText: string, link: Readonly<Record<string, unknown>>): TooLargeDetail | null {
  const chars = signingLinkChars(link);
  if (chars <= MAX_LINK) return null;
  const rest = restOfLink(link);
  const kind = typeof link.kind === "string" ? link.kind : kindOfBody(bodyText);
  const detail = largestListTooLarge(
    bodyText,
    (candidate) => signingLinkChars(linkWithBody(rest, candidate, kind)) <= MAX_LINK,
  );
  if (detail !== null) return detail;
  const excess = Math.ceil(((chars - MAX_LINK) * 3) / 4);
  return { field: "characters", count: bodyText.length, max: Math.max(0, bodyText.length - excess) };
}

/**
 * The whole bound a drafter holds a body to before issuing it: the finished link (compressed when plain would
 * not fit) is one the signer opens, and the signed record fits its return bound. Null when the body may be
 * drafted; otherwise the list to name in the refusal.
 */
export function tooLargeForDraft(
  bodyText: string,
  rest: Readonly<Record<string, unknown>>,
  kind: string,
  recordBound: (candidate: string) => boolean = largeRecord(kind) ? genesisRecordFits : recordFits,
): TooLargeDetail | null {
  const fits = (candidate: string): boolean =>
    recordBound(candidate) && signingLinkChars(linkWithBody(rest, candidate, kind)) <= MAX_LINK;
  if (fits(bodyText)) return null;
  const detail = largestListTooLarge(bodyText, fits);
  if (detail !== null) return detail;
  return {
    field: "characters",
    count: bodyText.length,
    max: Math.min(bodyText.length, returnRecordCharsForKind(kind)),
  };
}
