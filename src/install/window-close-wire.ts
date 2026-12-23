import { createHash } from "node:crypto";
import { canon } from "../authority/kernel/canon.js";
import { serializeQuery } from "../awslite/query.js";
import {
  SERIAL_DEPLOY_ROLE_NAME,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  WINDOW_TAG_PREFIX,
  WindowJournalHold,
} from "./deploy-window.js";
import { type Schema, s } from "./schema-lite.js";

const families = ["gate", "retire", "admin", "targets:gate", "targets:retire", "targets:admin", "stack"];
const ownedKey =
  /^wardensec:window:(gate|retire|admin|targets:gate|targets:retire|targets:admin|stack):([0-9a-f]{16})$/;
const invalidKeys = () => new WindowJournalHold("The sealed deploy window has invalid or unordered owned keys.");

export type PackedOwnedKeys = string;

export function packOwnedKeys(keys: readonly string[]): PackedOwnedKeys {
  if (keys.length < 1 || keys.length > 30) throw invalidKeys();
  const descriptors: Buffer[] = [];
  let previous = "";
  for (const key of keys) {
    const found = ownedKey.exec(key);
    const family = found?.[1];
    const suffix = found?.[2];
    if (family === undefined || suffix === undefined || key <= previous) throw invalidKeys();
    descriptors.push(Buffer.from([families.indexOf(family)]), Buffer.from(suffix, "hex"));
    previous = key;
  }
  return Buffer.concat(descriptors).toString("base64url");
}

export function unpackOwnedKeys(packed: PackedOwnedKeys): readonly string[] {
  if (!/^[A-Za-z0-9_-]{12,360}$/.test(packed) || packed.length % 12 !== 0) throw invalidKeys();
  const bytes = Buffer.from(packed, "base64url");
  const keys: string[] = [];
  for (let at = 0; at < bytes.length; at += 9) {
    const family = families[bytes[at] ?? -1];
    if (family === undefined) throw invalidKeys();
    keys.push(`${WINDOW_TAG_PREFIX}${family}:${bytes.subarray(at + 1, at + 9).toString("hex")}`);
  }
  if (packOwnedKeys(keys) !== packed) throw invalidKeys();
  return Object.freeze(keys);
}

export function windowCloseBytes(value: Parameters<typeof canon>[0]): Buffer {
  return Buffer.from(canon(value));
}

export const windowCloseDigest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

export function untagRoleBytes(roleName: string, keys: readonly string[]): Buffer {
  if (roleName !== SERIAL_DEPLOY_ROLE_NAME || keys.length === 0) throw invalidKeys();
  packOwnedKeys(keys);
  return Buffer.from(serializeQuery("query", "UntagRole", "2010-05-08", { RoleName: roleName, TagKeys: keys }));
}

type Decoded<S> = S extends Schema<infer T> ? T : never;
type Fields = Readonly<Record<string, Schema>>;
type DecodedFields<F> = { [K in keyof F]: Decoded<F[K]> };

export function predicate<T>(test: (value: unknown) => value is T): Schema<T> {
  return {
    safeParse: (value) => (test(value) ? { success: true, data: value } : { success: false }),
  };
}

function refine<T>(shape: Schema<T>, check: (value: T) => boolean): Schema<T> {
  return predicate((value): value is T => {
    const parsed = shape.safeParse(value);
    return parsed.success && check(parsed.data);
  });
}

export function literal<const T extends string | number | null>(expected: T): Schema<T> {
  return predicate((value): value is T => value === expected);
}

function either<A, B>(first: Schema<A>, second: Schema<B>): Schema<A | B> {
  return predicate((value): value is A | B => first.safeParse(value).success || second.safeParse(value).success);
}

function nullable<T>(shape: Schema<T>): Schema<T | null> {
  return either(shape, literal(null));
}

export function tuple<const F extends readonly Schema[]>(fields: F): Schema<Readonly<DecodedFields<F>>> {
  return predicate(
    (value): value is Readonly<DecodedFields<F>> =>
      Array.isArray(value) &&
      value.length === fields.length &&
      fields.every((field, index) => field.safeParse(value[index]).success),
  );
}

export function exactObject<F extends Fields, O extends Fields = Record<never, never>>(
  required: F,
  optional?: O,
): Schema<DecodedFields<F> & Partial<DecodedFields<O>>> {
  type Exact = DecodedFields<F> & Partial<DecodedFields<O>>;
  return predicate((value): value is Exact => {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) return false;
    if (
      Object.entries(required).some(
        ([key, shape]) => !Object.hasOwn(value, key) || !shape.safeParse(Reflect.get(value, key)).success,
      )
    )
      return false;
    return Object.entries(value).every(
      ([key, field]) =>
        Object.hasOwn(required, key) ||
        (optional !== undefined && Object.hasOwn(optional, key) && optional[key]?.safeParse(field).success === true),
    );
  });
}

const id = s.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
const digest = s.string().regex(/^[0-9a-f]{64}$/);
export const milliseconds = predicate(
  (value): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0,
);
const boundedUtf8 = (s: string, max: number) =>
  s.length > 0 && Buffer.byteLength(s) <= max && Buffer.from(s).toString("utf8") === s;
const version = s.string().refine((v) => v !== "null" && boundedUtf8(v, 1024));
const packed = s.string().refine((v) => {
  try {
    unpackOwnedKeys(v);
    return true;
  } catch {
    return false;
  }
});

export function encodeInitialVersion(raw: string): string {
  if (!version.safeParse(raw).success)
    throw new WindowJournalHold("The original deploy window admission version is unreadable.");
  return Buffer.from(raw).toString("base64url");
}

export function decodeInitialVersion(encoded: string): string {
  const bytes = Buffer.from(encoded, "base64url");
  const raw = bytes.toString("utf8");
  if (encodeInitialVersion(raw) !== encoded)
    throw new WindowJournalHold("The original deploy window admission version is not canonical.");
  return raw;
}

const initialVersion = s
  .string()
  .regex(/^[A-Za-z0-9_-]{2,1366}$/)
  .refine((v) => {
    try {
      decodeInitialVersion(v);
      return true;
    } catch {
      return false;
    }
  });

export const WINDOW_CLOSE_GAP_MS = WINDOW_CLOSURE_SETTLEMENT_MS + 1_000;
const sample = refine(
  exactObject({
    id,
    sourceEpoch: id,
    first: milliseconds,
    second: nullable(milliseconds),
    keys: packed,
    values: digest,
    firstRead: digest,
    secondRead: nullable(digest),
    manifest: digest,
  }),
  (s) =>
    (s.second === null) === (s.secondRead === null) && (s.second === null || s.second - s.first >= WINDOW_CLOSE_GAP_MS),
);

const recoverySample = refine(
  exactObject({
    kind: literal("recovery-empty-v1"),
    id,
    sourceEpoch: id,
    first: milliseconds,
    second: nullable(milliseconds),
    expires: milliseconds,
    settledAfter: milliseconds,
    terminal: digest,
    fuse: digest,
    evidence: digest,
  }),
  (s) =>
    s.settledAfter <= s.first &&
    s.first < s.expires &&
    (s.second === null || (s.second - s.first >= WINDOW_CLOSE_GAP_MS && s.second < s.expires)),
);

const pending = refine(
  exactObject({
    id,
    action: s.enum(["tag", "attach", "detach", "untag"]),
    payload: digest,
    at: milliseconds,
    state: s.enum(["reserved", "submitting", "unknown"]),
    attempts: milliseconds,
    lastSignedAmzDate: nullable(milliseconds),
  }),
  (p) =>
    (p.attempts === 0) === (p.lastSignedAmzDate === null) &&
    (p.state === "reserved") === (p.lastSignedAmzDate === null),
);

const claim = exactObject({
  id,
  target: digest,
  arn: nullable(digest),
  request: digest,
  state: s.enum(["granted", "submitting", "accepted", "unknown", "terminal", "reconciled"]),
});
const claims: Schema<readonly Decoded<typeof claim>[]> = s.array(claim).max(1);

const activePhases = ["opening", "active", "closing", "parked", "reopening"] as const;
const journal = refine(
  exactObject(
    {
      protocol: literal(3),
      revision: id,
      previous: nullable(id),
      transition: id,
      run: id,
      plan: digest,
      scope: digest,
      role: digest,
      owner: id,
      epoch: nullable(id),
      initialVersion,
      manifest: nullable(digest),
      phase: s.enum(["admitted", ...activePhases, "sample1", "finalizing", "released", "recovery", "frozen"]),
      lease: nullable(
        refine(
          exactObject({
            key: s.string().regex(/^wardensec:window:(gate|retire|admin):[0-9a-f]{16}$/),
            issued: milliseconds,
            until: milliseconds,
            firstAttach: nullable(milliseconds),
            parkUntil: nullable(milliseconds),
          }),
          (l) => l.issued < l.until && (l.parkUntil === null || l.parkUntil <= l.until),
        ),
      ),
      claims,
      pending: nullable(pending),
      sample: nullable(either(sample, recoverySample)),
      frozen: nullable(exactObject({ id, inventory: digest })),
      final: nullable(digest),
    },
    {
      baseUpdate: exactObject({
        id,
        stackHash: digest,
        changeSetHash: digest,
        token: s.string().regex(/^[a-zA-Z0-9][-a-zA-Z0-9]{0,99}$/),
      }),
    },
  ),
  (j) => {
    const idle = j.lease === null && j.pending === null && j.claims.length === 0;
    if ((j.phase === "frozen") !== (j.frozen !== null) || (j.phase === "released") !== (j.final !== null)) return false;
    if (j.baseUpdate && (!idle || (j.phase !== "admitted" && j.phase !== "released"))) return false;
    if (j.phase === "admitted") return idle && j.epoch === null && j.manifest === null && j.sample === null;
    if (j.phase === "released") return idle && j.sample?.second != null;
    if (j.phase === "recovery" && j.sample !== null)
      return idle && "kind" in j.sample && j.sample.second === null && j.epoch !== null;
    if (j.phase === "sample1" || j.phase === "finalizing") {
      const s = j.sample;
      if (!s || "kind" in s || !j.lease || !j.epoch || s.manifest !== j.manifest || j.claims.length !== 0) return false;
      return j.phase === "sample1"
        ? s.second === null && j.epoch === s.sourceEpoch && j.pending === null
        : s.second !== null && j.epoch !== s.sourceEpoch && (j.pending === null || j.pending.action === "untag");
    }
    if (j.sample !== null) return false;
    if (j.phase === "parked")
      return j.pending === null && j.lease?.parkUntil != null && j.epoch !== null && j.manifest !== null;
    if (j.phase === "recovery" || j.phase === "frozen") return true;
    return j.lease !== null && j.epoch !== null && j.manifest !== null;
  },
);

export type Sample = Decoded<typeof sample>;
export type RecoverySample = Decoded<typeof recoverySample>;
export type Pending = Decoded<typeof pending>;
export type Journal = Decoded<typeof journal>;

export function readWindowCloseEvidence<T>(shape: Schema<T>, value: unknown): T {
  const decoded = shape.safeParse(value);
  if (!decoded.success) throw new WindowJournalHold("The sealed deployment evidence is malformed.");
  return decoded.data;
}

export function decodeCloseJournal(value: unknown): Journal {
  const decoded = journal.safeParse(value);
  if (!decoded.success) throw new WindowJournalHold("The protocol-3 deployment journal contains conflicting evidence.");
  return decoded.data;
}

export function closeJournalBytes(state: Journal): Buffer {
  const bytes = windowCloseBytes(decodeCloseJournal(state));
  if (bytes.length + 768 > 4096)
    throw new WindowJournalHold("The protocol-3 deployment journal has no room to record closure.");
  return bytes;
}

const identity = s.string().refine((v) => boundedUtf8(v, 2048));
const exactValue = s.string().refine((v) => v === "" || boundedUtf8(v, 1024));
const source = tuple([
  id,
  s.string().regex(/^[a-z2-7]{8}$/),
  digest,
  s.string().regex(/^aws(?:-[a-z]+)*$/),
  s.string().regex(/^\d{12}$/),
  s.string().regex(/^[a-z0-9-]+$/),
  identity,
  identity,
  s.string().regex(/^AROA[A-Z0-9]{8,124}$/),
  literal("2"),
  id,
  id,
  version,
  identity,
  digest,
  digest,
]);
const pairs: Schema<readonly (readonly [string, string])[]> = s
  .array(tuple([s.string().regex(ownedKey), exactValue]))
  .min(1)
  .max(30);
export const closeManifest = tuple([literal("manifest-v3"), source, literal(SERIAL_DEPLOY_ROLE_NAME), pairs]);
export const firstReceipt = tuple([literal("sample1-v3"), id, source, digest, digest, packed, digest]);

export type Source = Decoded<typeof source>;
export type Pairs = Decoded<typeof pairs>;
export type Manifest = Decoded<typeof closeManifest>;
export type FirstReceipt = Decoded<typeof firstReceipt>;
