// The license boot: one check and one line at the start of every command ("Verified at boot in every entry point";
// principles 1 and 8).

import { closeSync, openSync, readSync } from "node:fs";
import { earlyOf, type Now, type NowQuestion } from "../authority/kernel/clock.js";
import {
  type LicenseKeyListResult,
  meetLicenseKeys,
  parseLicenseKeys,
  verifyLicense,
} from "../authority/kernel/license.js";
import {
  builtInLicenseKeys,
  type InstalledLicense,
  type LicenseBinding,
  type LicenseEvaluation,
  type LicenseStatus,
  licenseStatus,
  usableLicenseKeys,
} from "../authority/kernel/licstate.js";
import type { CommandName } from "../cli/args.js";
import { readTrusted } from "../time/trusted.js";

/** Every entry point the boot runs in: each deployed command, and setup. */
export type BootEntry = CommandName | "setup";

/** How long the boot waits for its source before it says "not read" and lets the command start. */
export const LICENSE_BOOT_TIMEOUT_MS = 5_000;

/** The most setup reads of a `--license` file. */
export const MAX_LICENSE_FILE_BYTES = 64 * 1024;

/** What an entry's own fold hands the boot: the licenses it accepted, the binding, and its trusted time. */
export interface LicenseRead {
  readonly installed: readonly InstalledLicense[];
  readonly binding: LicenseBinding;
  readonly now: Now;
  /** The license keys the ledger has adopted, when the fold has them. The boot meets them with its own. */
  readonly adopted_keys?: LicenseKeyListResult;
}

/** The entry's fold. Null when there is nothing to read; a throw, a rejection or a late answer is "not read". */
export type LicenseSource = (entry: CommandName) => Promise<LicenseRead | null>;

export interface LicenseBootDeps {
  readonly stderr: (text: string) => void;
  /** The CLI entries: the fold. Absent until the entry has one, and then the line says "license: not read". */
  readonly source?: LicenseSource;
  readonly timeoutMs?: number;
  /** Setup only: the path given with `--license`. */
  readonly file?: string;
  /** Setup only: the wall clock the file is judged by. */
  readonly now?: () => number;
}

export type LicenseBoot =
  | {
      readonly kind: "checked";
      readonly status: LicenseStatus;
      /** The license questions `early` and `late` answered differently, for CLOCK_SKEW_DECISIVE. */
      readonly decisive: readonly NowQuestion[];
      /** The hub account a verified license names, or null when it names none. */
      readonly bound_to: string | null;
      readonly now: Now;
    }
  | { readonly kind: "not_read" }
  | { readonly kind: "not_given" }
  | { readonly kind: "unreadable" };

export interface BootResult {
  readonly boot: LicenseBoot;
  /** False when this release's own key list cannot be used. */
  readonly keys_usable: boolean;
  /** The line printed on stderr, without its newline, or null when there was nothing to say. */
  readonly line: string | null;
}

// ---------------------------------------------------------------------------------------------------------------
//
// Keys

/** The key list licenses are verified against. With nothing adopted it is this release's built-in list. */
export function effectiveLicenseKeys(adopted?: LicenseKeyListResult): LicenseKeyListResult {
  const own = builtInLicenseKeys();
  if (adopted === undefined || !own.ok) return own;
  if (!adopted.ok) return adopted;
  return parseLicenseKeys(meetLicenseKeys(own.keys, adopted.keys));
}

/** The license state from a fold's read, judged with the effective keys. Throws RangeError on a malformed read. */
export function evaluateLicense(read: LicenseRead): LicenseEvaluation {
  return licenseStatus(read.installed, effectiveLicenseKeys(read.adopted_keys), read.binding, read.now);
}

// ---------------------------------------------------------------------------------------------------------------
//
// The boot

const NOT_READ: LicenseBoot = Object.freeze({ kind: "not_read" });
const TIMED_OUT = Symbol("timed out");

/** Runs the boot for one entry and prints its line. Never throws; its answer is for the entry to record, not to obey. */
export async function bootLicense(entry: BootEntry, deps: LicenseBootDeps): Promise<BootResult> {
  let keysUsable = true;
  let boot: LicenseBoot = NOT_READ;
  try {
    keysUsable = usableLicenseKeys(effectiveLicenseKeys()) !== null;
    boot = await decide(entry, deps);
  } catch {
    boot = NOT_READ;
  }
  let line: string | null = null;
  try {
    line = lineOf(entry, boot, keysUsable);
    if (line !== null) deps.stderr(`${line}\n`);
  } catch {
    // A closed stderr is not a reason to stop a command.
  }
  return Object.freeze({ boot, keys_usable: keysUsable, line });
}

async function decide(entry: BootEntry, deps: LicenseBootDeps): Promise<LicenseBoot> {
  if (entry === "setup") return setupBoot(deps);
  if (deps.source === undefined) return NOT_READ;
  const read = await withDeadline(() => deps.source?.(entry) ?? Promise.resolve(null), deps.timeoutMs);
  if (read === TIMED_OUT || read === null) return NOT_READ;
  const ev = evaluateLicense(read);
  return checked(ev, read.now);
}

function checked(ev: LicenseEvaluation, now: Now): LicenseBoot {
  return Object.freeze({
    kind: "checked",
    status: ev.status,
    decisive: ev.decisive,
    bound_to: ev.status.license?.hub_account_id ?? null,
    now,
  });
}

// The timer is a referenced one on purpose: a source that never settles must not let the event loop drain under a
// command that is still waiting, which would end the process with a code nobody chose.
function withDeadline<T>(start: () => Promise<T>, timeoutMs = LICENSE_BOOT_TIMEOUT_MS): Promise<T | typeof TIMED_OUT> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => resolve(TIMED_OUT), timeoutMs);
    const settle = (fn: () => void) => {
      clearTimeout(timer);
      fn();
    };
    try {
      start().then(
        (v) => settle(() => resolve(v)),
        (e: unknown) => settle(() => reject(e)),
      );
    } catch (e) {
      settle(() => reject(e));
    }
  });
}

// ---------------------------------------------------------------------------------------------------------------
//
// Setup: `--license <file>`, judged before anything else, with no account to compare yet

// Only ever stands in for an account when the license names none, or did not verify far enough to name one.
const NO_ACCOUNT = "000000000000";

const NO_AWS_READINGS = Object.freeze({
  anchor_offset_ms: null,
  min_offset_ms: null,
  max_offset_ms: null,
  slow_readings: 0,
});

function setupBoot(deps: LicenseBootDeps): LicenseBoot {
  if (deps.file === undefined) return Object.freeze({ kind: "not_given" });
  const text = readLicenseFile(deps.file);
  if (text === null) return Object.freeze({ kind: "unreadable" });
  return checkSetupLicenseText(text, (deps.now ?? Date.now)());
}

/** The setup boot's offline check, also used before saving a redeemed licence. */
export function checkSetupLicenseText(text: string, wallMs: number): LicenseBoot {
  // Setup has no AWS answer yet, so its Now is the local clock, outward to whole seconds.
  const now = readTrusted(NO_AWS_READINGS, { wall_ms: wallMs, mono_ms: 0 }).now;
  const keys = effectiveLicenseKeys();
  const usable = usableLicenseKeys(keys);
  // The account the license names, read only once its signature and fields verify.
  const named = usable === null ? null : (verifyLicense(text, usable, earlyOf(now)).payload?.hub_account_id ?? null);
  const binding: LicenseBinding = { genesis_hub_account_id: named ?? NO_ACCOUNT, sts_account_id: null };
  return checked(licenseStatus([{ text, position: 0 }], keys, binding, now), now);
}

// Reads at most MAX_LICENSE_FILE_BYTES + 1 bytes. Null when the path cannot be opened or read: a missing file, a
// directory, or a path outside what the setup container may read.
export function readLicenseFile(path: string): string | null {
  let fd: number | undefined;
  try {
    fd = openSync(path, "r");
    const buf = Buffer.alloc(MAX_LICENSE_FILE_BYTES + 1);
    let got = 0;
    while (got < buf.length) {
      const n = readSync(fd, buf, got, buf.length - got, null);
      if (n === 0) break;
      got += n;
    }
    return buf.subarray(0, got).toString("utf8");
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Nothing to do: the descriptor is gone either way.
      }
    }
  }
}

const ACCOUNT_RE = /^\d{12}$/;

/**
 * Setup's account comparison, once GetCallerIdentity has answered: a line when the license given with `--license` names
 * another account than the session's, otherwise null.
 */
export function licenseAccountLine(result: BootResult, account: string): string | null {
  const b = result.boot;
  if (b.kind !== "checked" || b.bound_to === null || b.bound_to === account) return null;
  const session = ACCOUNT_RE.test(account) ? `account ${account}` : "another account";
  return `license: bound to account ${b.bound_to}, but this session is in ${session}, so it is not valid here (wrong_hub_account); the watch installs without it`;
}

// ---------------------------------------------------------------------------------------------------------------
//
// Words

const KEYS_UNUSABLE = "this release's license keys cannot be used (keys_unusable)";
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;
const DAY_MS = 86_400_000;

function dayInWords(ms: number): string {
  const d = new Date(ms);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()] ?? "?"} ${d.getUTCFullYear()}`;
}

function lineOf(entry: BootEntry, boot: LicenseBoot, keysUsable: boolean): string | null {
  const keys = keysUsable ? "" : `; ${KEYS_UNUSABLE}`;
  switch (boot.kind) {
    case "not_read":
      return `license: not read${keys}`;
    case "not_given":
      // Setup with no --license says nothing, unless this release's key list itself is broken.
      return keysUsable ? null : `license: none given${keys}`;
    case "unreadable":
      return "license: could not read the file given with --license (in the container, put it in the journal folder); watching only";
    case "checked":
      return `license: ${licenseStateWords(boot.status, boot.now)}${entry === "setup" ? bindingWords(boot) : ""}`;
  }
}

/** The state in closed words and dates: what the boot line, `license` and `authority verify` say. */
export function licenseStateWords(status: LicenseStatus, now: Now): string {
  const plan = (status.features ?? []).includes("defend") ? "Defend" : "Watch";
  const expires = Date.parse(status.license?.expires_at ?? "");
  switch (status.state) {
    case "valid":
      return `${plan}, valid until ${dayInWords(expires)}`;
    case "expiring": {
      const days = Math.max(1, Math.ceil((expires - now.early) / DAY_MS));
      return `${plan}, expires in ${days} ${days === 1 ? "day" : "days"} (${dayInWords(expires)})`;
    }
    case "expired":
      return `${plan}, expired on ${dayInWords(expires)}; watching only`;
    case "unlicensed":
      return "none installed; watching only";
    case "invalid":
      return status.reason === "keys_unusable"
        ? `not valid: ${KEYS_UNUSABLE}; watching only`
        : `not valid (${status.reason ?? "malformed"}); watching only`;
  }
}

function bindingWords(boot: Extract<LicenseBoot, { kind: "checked" }>): string {
  if (boot.status.license === undefined) return "";
  return boot.bound_to === null ? "; not bound to an account" : `; bound to account ${boot.bound_to}`;
}
