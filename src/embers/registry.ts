// The ember registry. The scanner, never a laptop, computes a registration from the Secret and refuses one whose embers
// do not all resolve to live resources, so a phantom cannot be registered.

import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parseUnknown } from "../json/parse.js";
import { EMBER_KINDS, EMBER_TYPE_LABELS, type EmberKind, EmberRegistry, MAX_EMBERS } from "../model/config.js";

export const EMBERS_SECRET_NAME = "wardensec-embers";
export const EMBERS_SECRET_KEY = "embers.json";
export const EMBER_SET_MISMATCH = "EMBER_SET_MISMATCH";

/** The scanner or lane worker's mounted registry as text. */
export function readEmberSecret(dir: string): string | null {
  try {
    return readFileSync(join(dir, EMBERS_SECRET_KEY), "utf8");
  } catch {
    return null;
  }
}

/** The Secrets Manager path of an install's ember identifiers. */
export function secretsManagerPath(installId: string): string {
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(installId)) throw new Error("install id is not a path segment");
  return `wardensec/${installId}/embers`;
}

// The canonical identifier per kind: the key id for an access key, the ARN for everything else.
const PARTITION = "arn:aws(?:-[a-z]+)*";
const ACCOUNT_REGION = "[a-z]{2}(?:-[a-z]+)+-[0-9]:[0-9]{12}";
const ID_FORMS: Readonly<Record<EmberKind, RegExp>> = Object.freeze({
  access_key: /^AKIA[A-Z0-9]{16}$/,
  role: new RegExp(`^${PARTITION}:iam::[0-9]{12}:role/(?:[\\x21-\\x7E]{1,510}/)?[A-Za-z0-9+=,.@_-]{1,64}$`),
  parameter: new RegExp(`^${PARTITION}:ssm:${ACCOUNT_REGION}:parameter/[A-Za-z0-9_.\\-/]{1,2048}$`),
  secret: new RegExp(`^${PARTITION}:secretsmanager:${ACCOUNT_REGION}:secret:[A-Za-z0-9/_+=.@-]{1,512}$`),
  kms_key: new RegExp(`^${PARTITION}:kms:${ACCOUNT_REGION}:key/(?:mrk-)?[0-9a-f-]{32,36}$`),
});
const MAX_ID = 2048;

export interface SecretEmber {
  readonly kind: EmberKind;
  readonly id: string;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
}

function exactKeys(o: Record<string, unknown>, keys: readonly string[]): boolean {
  const own = Object.keys(o);
  return own.length === keys.length && keys.every((k) => Object.hasOwn(o, k));
}

/**
 * The Secret's `embers.json`: `{"v":1,"embers":[{"kind","id"}]}`, at most MAX_EMBERS entries, each once. Anything else
 * is null. Never throws.
 */
export function parseEmberDocument(text: unknown): readonly SecretEmber[] | null {
  if (typeof text !== "string") return null;
  let doc: unknown;
  try {
    doc = parseUnknown(text);
  } catch {
    return null;
  }
  if (!isPlainObject(doc) || !exactKeys(doc, ["v", "embers"]) || doc.v !== 1) return null;
  const list = doc.embers;
  if (!Array.isArray(list) || list.length > MAX_EMBERS) return null;
  const out: SecretEmber[] = [];
  const seen = new Set<string>();
  for (const e of list) {
    if (!isPlainObject(e) || !exactKeys(e, ["kind", "id"])) return null;
    const { kind, id } = e;
    if (typeof kind !== "string" || !(EMBER_KINDS as readonly string[]).includes(kind)) return null;
    if (typeof id !== "string" || id.length > MAX_ID || !ID_FORMS[kind as EmberKind].test(id)) return null;
    const k = `${kind}\0${id}`;
    if (seen.has(k)) return null;
    seen.add(k);
    out.push(Object.freeze({ kind: kind as EmberKind, id }));
  }
  return Object.freeze(out);
}

/** A registry with identifiers, or null when empty or unreadable. */
export function parseEmberSecret(text: unknown): readonly SecretEmber[] | null {
  const entries = parseEmberDocument(text);
  return entries?.length ? entries : null;
}

/** `sha256(salt ‖ kind ‖ NUL ‖ id)` as lower-case hex; the salt is 32 bytes of lower-case hex. */
export function emberHash(saltHex: string, kind: EmberKind, id: string): string {
  if (!/^[0-9a-f]{64}$/.test(saltHex)) throw new Error("decoy salt must be 32 bytes of lower-case hex");
  return createHash("sha256")
    .update(Buffer.from(saltHex, "hex"))
    .update(`${kind}\0`, "utf8")
    .update(id, "utf8")
    .digest("hex");
}

/**
 * Whether the latest wholesale snapshot holds this resource, matched locally. "unknown" when the snapshot cannot say
 * (no collector for the kind, or the read was incomplete): a registration is refused on it, as on "absent".
 */
export type LiveCheck = (kind: EmberKind, id: string) => "live" | "absent" | "unknown";

export interface TypeCount {
  readonly type_label: string;
  readonly n: number;
}

export type Proposal =
  | {
      readonly ok: true;
      readonly value: EmberRegistry;
      /** What the keeper is shown before signing: a count and the resource types. */
      readonly summary: { readonly count: number; readonly types: readonly TypeCount[] };
    }
  | { readonly ok: false; readonly reason: "secret_unreadable" | "salt_unavailable" }
  | { readonly ok: false; readonly reason: "not_live" | "unverifiable"; readonly types: readonly TypeCount[] };

function typeCounts(kinds: readonly EmberKind[]): readonly TypeCount[] {
  return Object.freeze(
    EMBER_KINDS.map((k) => ({ type_label: EMBER_TYPE_LABELS[k], n: kinds.filter((x) => x === k).length }))
      .filter((t) => t.n > 0)
      .map((t) => Object.freeze(t)),
  );
}

/**
 * The `assets.embers` value for the Secret's set under a fresh salt, or the refusal. Every ember must be live in the
 * snapshot; a throwing check counts as unknown.
 */
export function proposeRegistration(
  secret: readonly SecretEmber[] | null,
  isLive: LiveCheck,
  salt: () => Uint8Array = () => randomBytes(32),
): Proposal {
  if (secret === null || secret.length === 0) return { ok: false, reason: "secret_unreadable" };
  const absent: EmberKind[] = [];
  const unknown: EmberKind[] = [];
  for (const e of secret) {
    let v: ReturnType<LiveCheck>;
    try {
      v = isLive(e.kind, e.id);
    } catch {
      v = "unknown";
    }
    if (v === "absent") absent.push(e.kind);
    else if (v !== "live") unknown.push(e.kind);
  }
  if (absent.length > 0) return { ok: false, reason: "not_live", types: typeCounts(absent) };
  if (unknown.length > 0) return { ok: false, reason: "unverifiable", types: typeCounts(unknown) };
  const bytes = salt();
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) return { ok: false, reason: "salt_unavailable" };
  const saltHex = Buffer.from(bytes).toString("hex");
  const value = EmberRegistry.parse({
    salt: saltHex,
    embers: secret.map((e) => ({
      kind: e.kind,
      h: emberHash(saltHex, e.kind, e.id),
      type_label: EMBER_TYPE_LABELS[e.kind],
    })),
    count: secret.length,
  });
  return {
    ok: true,
    value,
    summary: Object.freeze({ count: secret.length, types: typeCounts(secret.map((e) => e.kind)) }),
  };
}

export interface WatchedEmber {
  readonly kind: EmberKind;
  readonly h: string;
}

export interface Reconciled {
  readonly state: "registered" | "unregistered";
  /** EMBER_SET_MISMATCH (high): the Secret and the signed set differ, or the Secret cannot be read. */
  readonly mismatch: {
    readonly code: typeof EMBER_SET_MISMATCH;
    readonly severity: "high";
    readonly extra: number;
    readonly missing: number;
  } | null;
  /** What this run watches: the signed set, plus any extra the Secret holds. */
  readonly watch: readonly WatchedEmber[];
}

/** One run's comparison of the Secret with the signed `assets.embers`. Nothing registered watches nothing. */
export function reconcileEmbers(signed: EmberRegistry | null, secret: readonly SecretEmber[] | null): Reconciled {
  if (signed === null) return Object.freeze({ state: "unregistered", mismatch: null, watch: Object.freeze([]) });
  const key = (kind: string, h: string): string => `${kind}:${h}`;
  const watch: WatchedEmber[] = signed.embers.map((e) => Object.freeze({ kind: e.kind, h: e.h }));
  const signedKeys = new Set(watch.map((e) => key(e.kind, e.h)));
  const secretKeys = new Set<string>();
  let extra = 0;
  for (const e of secret ?? []) {
    const h = emberHash(signed.salt, e.kind, e.id);
    secretKeys.add(key(e.kind, h));
    if (!signedKeys.has(key(e.kind, h))) {
      extra++;
      watch.push(Object.freeze({ kind: e.kind, h }));
    }
  }
  const missing = [...signedKeys].filter((k) => !secretKeys.has(k)).length;
  const mismatch =
    secret === null || extra > 0 || missing > 0
      ? Object.freeze({ code: EMBER_SET_MISMATCH, severity: "high" as const, extra, missing })
      : null;
  return Object.freeze({ state: "registered", mismatch, watch: Object.freeze(watch) });
}
