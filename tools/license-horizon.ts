import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { formatUtcSeconds, parseUtcSeconds } from "../src/authority/kernel/clock.js";
import { HYBRID_LICENSE_ALG, type LicenseKeyEntry, parseLicenseKeys } from "../src/authority/kernel/license.js";
import { parseStrict } from "../src/authority/kernel/strictjson.js";

// Gives every built-in license key a horizon at release build (D41). A release that trusted such a key with no end date
// would let a stolen key forge licenses for ever on any install that never upgrades.

export const KEYS_FILE = "src/authority/kernel/data/license-keys.json";
export const HORIZON_MAX_DAYS = 730;
export const HORIZON_MIN_DAYS = 365;

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const DAY_MS = 86_400_000;
const FIELDS = ["kid", "alg", "public_key", "not_after"] as const;
const HYBRID_FIELDS = [...FIELDS, "pq_kid", "pq_public_key"];

export interface KeysFile {
  readonly keys: readonly LicenseKeyEntry[];
}

export class UsageError extends Error {}

/** `YYYY-MM-DD` as midnight UTC in epoch milliseconds. Anything else throws. */
export function parseBuildDate(text: string): number {
  const ms = /^\d{4}-\d{2}-\d{2}$/.test(text) ? parseUtcSeconds(`${text}T00:00:00Z`) : null;
  if (ms === null) throw new UsageError("the build date is YYYY-MM-DD");
  return ms;
}

/** The build date from --build-date, else from SOURCE_DATE_EPOCH (seconds) floored to its day, else refused. */
export function buildDateFrom(flag: string | null, env: Readonly<Record<string, string | undefined>>): number {
  if (flag !== null) return parseBuildDate(flag);
  const epoch = env.SOURCE_DATE_EPOCH;
  if (epoch === undefined) throw new UsageError("a build date is needed: --build-date YYYY-MM-DD or SOURCE_DATE_EPOCH");
  if (!/^\d{1,12}$/.test(epoch)) throw new UsageError("SOURCE_DATE_EPOCH is whole seconds since 1970");
  return Math.floor((Number(epoch) * 1000) / DAY_MS) * DAY_MS;
}

/** The file's bytes as the tool writes them. */
export function formatKeysFile(file: KeysFile): string {
  const keys = file.keys.map((k) => {
    const entry = { kid: k.kid, alg: k.alg, public_key: k.public_key, not_after: k.not_after };
    return k.alg === HYBRID_LICENSE_ALG ? { ...entry, pq_kid: k.pq_kid, pq_public_key: k.pq_public_key } : entry;
  });
  return `${JSON.stringify({ keys }, null, 2)}\n`;
}

/** Reads a key file with the kernel's strict parser. Throws when it is not strict JSON in the website's shape. */
export function parseKeysFile(text: string): KeysFile {
  const parsed = parseStrict(text);
  if (!parsed.ok) throw new UsageError(`the key file is not strict JSON (${parsed.fault})`);
  const shape = shapeProblems(parsed.value);
  if (shape.length > 0) throw new UsageError(shape.join("; "));
  return parsed.value as unknown as KeysFile;
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function shapeProblems(value: unknown): string[] {
  if (!isObject(value) || Object.keys(value).join() !== "keys" || !Array.isArray(value.keys)) {
    return ['the key file\'s shape is {"keys": [...]} and nothing else'];
  }
  const out: string[] = [];
  value.keys.forEach((k: unknown, i: number) => {
    const fields = isObject(k) && k.alg === HYBRID_LICENSE_ALG ? HYBRID_FIELDS : FIELDS;
    if (!isObject(k) || Object.keys(k).join() !== fields.join()) {
      out.push(`key ${i}: the fields are exactly ${fields.join(", ")}, in that order`);
    } else if (k.not_after !== null && (typeof k.not_after !== "string" || parseUtcSeconds(k.not_after) === null)) {
      out.push(`key ${i}: not_after is null or YYYY-MM-DDTHH:MM:SSZ`);
    }
  });
  return out;
}

export interface HorizonOptions {
  /** The horizon in days after the build date, 365 to 730. Default 730. */
  readonly days?: number;
  /** Kids whose not_after may move later, up to the horizon. */
  readonly renew?: readonly string[];
}

/** The file with every key's horizon set. Never moves a not_after later unless the kid is in `renew`. */
export function applyHorizon(file: KeysFile, buildMs: number, options: HorizonOptions = {}): KeysFile {
  const days = options.days ?? HORIZON_MAX_DAYS;
  if (!Number.isInteger(days) || days < HORIZON_MIN_DAYS || days > HORIZON_MAX_DAYS) {
    throw new UsageError(`the horizon is a whole number of days from ${HORIZON_MIN_DAYS} to ${HORIZON_MAX_DAYS}`);
  }
  const horizon = buildMs + days * DAY_MS;
  const renew = new Set(options.renew ?? []);
  for (const kid of renew) {
    if (!file.keys.some((k) => k.kid === kid)) throw new UsageError(`--renew ${kid}: that kid is not in the key file`);
  }
  const keys = file.keys.map((k): LicenseKeyEntry => {
    const current = k.not_after === null ? null : parseUtcSeconds(k.not_after);
    if (k.not_after !== null && current === null) throw new UsageError(`${k.kid}: not_after does not parse`);
    let next: number;
    if (current === null) {
      next = horizon;
    } else if (renew.has(k.kid)) {
      if (current <= buildMs) {
        throw new UsageError(
          `--renew ${k.kid}: its not_after has passed, so the key is retired; renewing it is refused`,
        );
      }
      next = horizon;
    } else {
      next = Math.min(current, horizon);
    }
    return { ...k, not_after: formatUtcSeconds(next) };
  });
  return { keys };
}

/** Every way the key file breaks the release rule at `buildMs`, as plain sentences. Empty when it keeps it. */
export function checkHorizon(text: string, buildMs: number): string[] {
  const parsed = parseStrict(text);
  if (!parsed.ok) return [`the key file is not strict JSON (${parsed.fault})`];
  const shape = shapeProblems(parsed.value);
  if (shape.length > 0) return shape;
  const list = parseLicenseKeys(parsed.value);
  if (!list.ok) return [`the key list does not parse: ${list.fault} at key ${list.index}`];
  if (list.keys.length === 0) return ["the key file holds no keys"];
  const out: string[] = [];
  const max = buildMs + HORIZON_MAX_DAYS * DAY_MS;
  const min = buildMs + HORIZON_MIN_DAYS * DAY_MS;
  let reach = Number.NEGATIVE_INFINITY;
  list.keys.forEach((k, i) => {
    const hybrid = k.alg === HYBRID_LICENSE_ALG;
    const ed = hybrid ? k.keyObject.export({ format: "der", type: "spki" }) : Buffer.from(k.public_key, "base64url");
    const derived = `${hybrid ? "wdl" : "wd1"}-${keyFingerprint(ed)}`;
    if (k.kid !== derived) {
      out.push(`key ${i}: the kid does not match the Ed25519 public key (${derived})`);
      return;
    }
    if (hybrid && k.pq_kid !== `wdp-${keyFingerprint(Buffer.from(k.pq_public_key, "base64url"))}`) {
      out.push(`key ${i}: the pq_kid does not match the ML-DSA public key`);
      return;
    }
    if (k.notAfterMs === null) {
      out.push(`${k.kid}: no not_after; every built-in key carries a horizon`);
      return;
    }
    if (k.notAfterMs > max) out.push(`${k.kid}: not_after is more than ${HORIZON_MAX_DAYS} days after the build date`);
    reach = Math.max(reach, k.notAfterMs);
  });
  if (out.length === 0 && reach < min) {
    out.push(`no key reaches ${HORIZON_MIN_DAYS} days after the build date; renew the signing key (--renew)`);
  }
  const bytes = formatKeysFile(parsed.value as unknown as KeysFile);
  if (bytes !== text) out.push("the file's bytes are not the tool's own form; rewrite it with --write");
  return out;
}

function keyFingerprint(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex").slice(0, 16);
}

interface Args {
  file: string;
  buildDate: string | null;
  days: number | undefined;
  renew: string[];
  write: boolean;
}

export function parseArgs(argv: readonly string[]): Args {
  const args: Args = { file: resolve(ROOT, KEYS_FILE), buildDate: null, days: undefined, renew: [], write: false };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i] as string;
    if (flag === "--write") {
      args.write = true;
      continue;
    }
    const value = argv[i + 1];
    if (!["--file", "--build-date", "--days", "--renew"].includes(flag)) {
      throw new UsageError(`unknown argument ${flag}`);
    }
    if (value === undefined || value.startsWith("--")) throw new UsageError(`${flag} needs a value`);
    i += 1;
    if (flag === "--file") args.file = resolve(value);
    else if (flag === "--build-date") args.buildDate = value;
    else if (flag === "--days") args.days = Number(value);
    else args.renew.push(value);
  }
  return args;
}

function run(argv: readonly string[], out: (s: string) => void, env: Readonly<Record<string, string | undefined>>) {
  const args = parseArgs(argv);
  const buildMs = buildDateFrom(args.buildDate, env);
  const label = resolve(args.file) === resolve(ROOT, KEYS_FILE) ? KEYS_FILE : args.file;
  const before = readFileSync(args.file, "utf8");
  let text = before;
  if (args.write) {
    text = formatKeysFile(applyHorizon(parseKeysFile(before), buildMs, { days: args.days, renew: args.renew }));
  }
  const problems = checkHorizon(text, buildMs);
  for (const p of problems) out(`${label}: ${p}\n`);
  if (problems.length > 0) {
    if (args.write) out(`${label}: not written\n`);
    return 1;
  }
  if (args.write && text !== before) writeFileSync(args.file, text);
  const sha = createHash("sha256").update(text, "utf8").digest("hex");
  out(`${label}: every key has a horizon for build date ${formatUtcSeconds(buildMs).slice(0, 10)}; sha256 ${sha}\n`);
  if (args.write && text !== before) {
    out("Update LICENSE_KEYS_SHA256 in src/authority/kernel/license-keys.test.ts and in the website's copy.\n");
  }
  return 0;
}

// Every failure is a rejection (the entry point below prints it), never a synchronous throw.
export function main(
  argv: readonly string[],
  out: (s: string) => void = (s) => process.stdout.write(s),
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<number> {
  return new Promise((resolveCode) => resolveCode(run(argv, out, env)));
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (e: unknown) => {
      process.stderr.write(`license-horizon: ${e instanceof Error ? e.message : String(e)}\n`);
      process.exitCode = e instanceof UsageError ? 2 : 1;
    },
  );
}
