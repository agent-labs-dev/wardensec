import { createHash } from "node:crypto";
import { parseCanonical } from "../../authority/kernel/canon.js";
import { parseEnvelope, recordKey } from "../../authority/kernel/record.js";
import { raiseSetupRefusal } from "../refusal.js";

// The organisation hand-off bundle. A name outside the four sections, or a file the reader would not take, is refused
// here rather than written.

export const HANDOFF_FILE = "wardensec-org-handoff.tar";
export const HANDOFF_SECTIONS = ["release", "roots", "index", "authority"] as const;

export type HandoffCode =
  | "HANDOFF_NO_ORGANISATION"
  | "HANDOFF_NO_RELEASE"
  | "HANDOFF_NO_ROOTS"
  | "HANDOFF_NO_INDEX"
  | "HANDOFF_BAD_NAME"
  | "HANDOFF_DUPLICATE"
  | "HANDOFF_NO_GENESIS"
  | "HANDOFF_RECORD_INVALID"
  | "HANDOFF_RECORDS_GAP";

export interface NamedBytes {
  readonly name: string;
  readonly bytes: Uint8Array;
}

export interface HandoffInput {
  /** The organisation this account is in (organizations:DescribeOrganization), or null when it is in none. */
  readonly organisationId: string | null;
  readonly release: readonly NamedBytes[];
  readonly roots: readonly NamedBytes[];
  readonly index: readonly NamedBytes[];
  /** Authority records by their bucket key (`r/<12 digits>.json`), in any order. */
  readonly records: readonly { readonly key: string; readonly bytes: Uint8Array }[];
}

export type HandoffResult =
  | { readonly ok: true; readonly tar: Buffer; readonly sha256: string; readonly records: number }
  | { readonly ok: false; readonly code: HandoffCode; readonly why: string };

const ORG_ID = /^o-[a-z0-9]{10,32}$/;
// The launcher's own file-name grammar: a plain lowercase name, never a path.
const NAME = /^[a-z0-9][a-z0-9._-]{0,99}$/;
const RELEASE_NAME = /^release\.txt(\.[a-z0-9][a-z0-9._-]*\.sig)?$/;
const MAX_FILES = 4096;

/** Whether the hand-off is offered at all: only for an account inside an organisation. */
export function handoffOffered(organisationId: string | null): boolean {
  return organisationId !== null && ORG_ID.test(organisationId);
}

function refuse(code: HandoffCode, why: string): HandoffResult {
  return { ok: false, code, why };
}

function kindOf(bodyC14n: string): string | null {
  const parsed = parseCanonical(bodyC14n);
  if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null || Array.isArray(parsed.value))
    return null;
  const kind = (parsed.value as Record<string, unknown>).kind;
  return typeof kind === "string" ? kind : null;
}

/** The bundle, or the reason it cannot be written. Pure: every read is the caller's. */
export function writeHandoff(input: HandoffInput): HandoffResult {
  if (!handoffOffered(input.organisationId)) {
    return refuse(
      raiseSetupRefusal("HANDOFF_NO_ORGANISATION", "APPROVED"),
      "this account is in no organization, so there is no organization admin to hand off to",
    );
  }
  const entries: { path: string; bytes: Uint8Array }[] = [];
  const sections: [string, readonly NamedBytes[]][] = [
    ["release", input.release],
    ["roots", input.roots],
    ["index", input.index],
  ];
  for (const [section, files] of sections) {
    for (const f of files) {
      if (typeof f.name !== "string" || !NAME.test(f.name) || f.name.includes("..")) {
        return refuse(
          raiseSetupRefusal("HANDOFF_BAD_NAME", "APPROVED"),
          `${section}: a file name is not a plain lowercase name`,
        );
      }
      if (section === "release" && !RELEASE_NAME.test(f.name)) {
        return refuse(
          raiseSetupRefusal("HANDOFF_BAD_NAME", "APPROVED"),
          `release: ${f.name} is neither release.txt nor one of its signatures`,
        );
      }
      entries.push({ path: `${section}/${f.name}`, bytes: f.bytes });
    }
  }
  if (!input.release.some((f) => f.name === "release.txt"))
    return refuse(raiseSetupRefusal("HANDOFF_NO_RELEASE", "APPROVED"), "release.txt is missing");
  if (!input.release.some((f) => f.name !== "release.txt"))
    return refuse(raiseSetupRefusal("HANDOFF_NO_RELEASE", "APPROVED"), "release.txt has no signature");
  if (input.roots.length === 0) return refuse(raiseSetupRefusal("HANDOFF_NO_ROOTS", "APPROVED"), "no root file");
  if (input.index.length === 0) return refuse(raiseSetupRefusal("HANDOFF_NO_INDEX", "APPROVED"), "no index file");

  const bySeq = new Map<number, { key: string; bytes: Uint8Array; body: string }>();
  for (const r of input.records) {
    const parsed = parseEnvelope(r.bytes, { source: "hub", key: r.key });
    if (!parsed.ok)
      return refuse(
        raiseSetupRefusal("HANDOFF_RECORD_INVALID", "APPROVED"),
        `a signed record is not one (${parsed.stray})`,
      );
    const seq = parsed.record.seq as number;
    if (bySeq.has(seq))
      return refuse(raiseSetupRefusal("HANDOFF_DUPLICATE", "APPROVED"), `signed record ${seq} appears twice`);
    bySeq.set(seq, { key: r.key, bytes: r.bytes, body: parsed.record.body_c14n });
  }
  const first = bySeq.get(0);
  if (first === undefined || kindOf(first.body) !== "genesis") {
    return refuse(
      raiseSetupRefusal("HANDOFF_NO_GENESIS", "APPROVED"),
      "the records do not start with the first signature at position 0",
    );
  }
  for (let seq = 0; seq < bySeq.size; seq += 1) {
    const r = bySeq.get(seq);
    if (r === undefined)
      return refuse(raiseSetupRefusal("HANDOFF_RECORDS_GAP", "APPROVED"), `signed record ${seq} is missing`);
    entries.push({ path: `authority/${recordKey(seq)}`, bytes: r.bytes });
  }

  if (entries.length > MAX_FILES) return refuse(raiseSetupRefusal("HANDOFF_BAD_NAME", "APPROVED"), "too many files");
  const paths = new Set<string>();
  for (const e of entries) {
    if (paths.has(e.path)) return refuse(raiseSetupRefusal("HANDOFF_DUPLICATE", "APPROVED"), `${e.path} appears twice`);
    paths.add(e.path);
  }
  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const tar = ustar(entries);
  return { ok: true, tar, sha256: createHash("sha256").update(tar).digest("hex"), records: bySeq.size };
}

// ---- the archive's one form ----

const BLOCK = 512;

function octal(value: number, width: number): string {
  return `${value.toString(8).padStart(width - 1, "0")}\0`;
}

function header(path: string, size: number): Buffer {
  const h = Buffer.alloc(BLOCK, 0);
  h.write(path, 0, 100, "ascii");
  h.write(octal(0o644, 8), 100, "ascii");
  h.write(octal(0, 8), 108, "ascii");
  h.write(octal(0, 8), 116, "ascii");
  h.write(octal(size, 12), 124, "ascii");
  h.write(octal(0, 12), 136, "ascii");
  h.fill(0x20, 148, 156);
  h.write("0", 156, "ascii");
  h.write("ustar\0", 257, "ascii");
  h.write("00", 263, "ascii");
  let sum = 0;
  for (const b of h) sum += b;
  h.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, "ascii");
  return h;
}

function ustar(entries: readonly { path: string; bytes: Uint8Array }[]): Buffer {
  const parts: Buffer[] = [];
  for (const e of entries) {
    if (e.path.length > 100) throw new Error("a hand-off path is longer than a tar header holds");
    parts.push(header(e.path, e.bytes.length), Buffer.from(e.bytes));
    const pad = (BLOCK - (e.bytes.length % BLOCK)) % BLOCK;
    if (pad > 0) parts.push(Buffer.alloc(pad, 0));
  }
  parts.push(Buffer.alloc(BLOCK * 2, 0));
  return Buffer.concat(parts);
}
