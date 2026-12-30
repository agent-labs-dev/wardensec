// `warden license` and `warden license check <file> [--hub <12 digits>]`. `license` folds this install's
// ledger, exactly as `authority verify` does, and prints the license the fold judged: where the ledger lives is the
// only place a license lives.

import { earlyOf, type Now } from "../authority/kernel/clock.js";
import { verifyLicense } from "../authority/kernel/license.js";
import {
  entitlementsOf,
  type LicenseBinding,
  type LicenseStatus,
  licenseKeysHorizon,
  licenseStatus,
  usableLicenseKeys,
} from "../authority/kernel/licstate.js";
import { effectiveLicenseKeys, licenseStateWords, MAX_LICENSE_FILE_BYTES } from "../license/boot.js";
import { UsageError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { ownStderr, ownStdout } from "../obs/stdio-guard.js";
import { shortCommand } from "../release/command.js";
import { readTrusted } from "../time/trusted.js";
import type { LicenseCommand } from "./args.js";
import { type AuthorityCliDeps, asciiEscape, readBounded, readLedger, unreadWhy } from "./authority.js";
import { SEP } from "./bundle.js";
import { writeStop } from "./stop-format.js";
import type { CommandHandler, CommandResult } from "./types.js";
import { LICENSE_DEPLOYMENT_UNREAD, licenseUnreadLines } from "./words.js";

export interface LicenseCliDeps {
  /** How `license` reads the ledger (tests hand in their own). */
  readonly authority?: AuthorityCliDeps;
  /** The wall clock `license check` judges a file by. */
  readonly now?: () => number;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;
const FEATURE = /^[a-z0-9-]{1,32}$/;
// Stands in for an account only when the license names none, or did not verify far enough to name one.
const NO_ACCOUNT = "000000000000";
const NO_AWS_READINGS = Object.freeze({
  anchor_offset_ms: null,
  min_offset_ms: null,
  max_offset_ms: null,
  slow_readings: 0,
});

function day(text: string): string {
  const ms = Date.parse(text);
  if (!Number.isFinite(ms)) return "?";
  const d = new Date(ms);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()] ?? "?"} ${d.getUTCFullYear()}`;
}

const dayMs = (ms: number): string => day(new Date(ms).toISOString());

/** What a state turns off, in the console's words. */
export function turnsOff(status: LicenseStatus): string {
  const e = entitlementsOf(status);
  if (!e.policy_writes) {
    return "turns off: changes to what it watches or does, and Defend. Warden keeps watching. Keys, approvers, stops and vetoes always work.";
  }
  return e.defend ? LICENSE_DEPLOYMENT_UNREAD : "License does not include Defend.";
}

function keysLine(): string {
  const keys = usableLicenseKeys(effectiveLicenseKeys());
  if (keys === null) return "keys: this release's license keys cannot be used (keys_unusable)";
  const horizon = licenseKeysHorizon(keys);
  return `keys: ${keys.map((k) => k.kid).join(", ")}${SEP}horizon ${horizon === null ? "none" : dayMs(horizon)}`;
}

export function renderLicense(status: LicenseStatus, now: Now): string[] {
  const lines = [`license: ${licenseStateWords(status, now)}`];
  const l = status.license;
  if (l !== undefined) {
    const plan = (status.features ?? []).includes("defend") ? "Defend" : "Watch";
    const position = status.position === undefined ? "" : `${SEP}position ${status.position}`;
    lines.push(`  id ${l.license_id}${SEP}key ${l.kid}${SEP}plan ${plan}${position}`);
    lines.push(`  issued ${day(l.issued_at)}${SEP}valid from ${day(l.not_before)}${SEP}until ${day(l.expires_at)}`);
    lines.push(l.hub_account_id === null ? "  not bound to an account" : `  bound to account ${l.hub_account_id}`);
    const features = (status.features ?? []).filter((f) => FEATURE.test(f));
    lines.push(`  features: ${features.length === 0 ? "none" : features.join(", ")}`);
  }
  lines.push(turnsOff(status));
  lines.push(keysLine());
  return lines;
}

const good = (s: LicenseStatus): boolean => s.state === "valid" || s.state === "expiring";

/** A license file judged on its own: this release's keys, the local clock, and the account given with --hub. */
export function checkLicenseText(
  text: string,
  hub: string | undefined,
  wallMs: number,
): { status: LicenseStatus; now: Now } {
  const now = readTrusted(NO_AWS_READINGS, { wall_ms: wallMs, mono_ms: 0 }).now;
  const keys = effectiveLicenseKeys();
  const usable = usableLicenseKeys(keys);
  const named = usable === null ? null : (verifyLicense(text, usable, earlyOf(now)).payload?.hub_account_id ?? null);
  const binding: LicenseBinding = { genesis_hub_account_id: hub ?? named ?? NO_ACCOUNT, sts_account_id: null };
  return { status: licenseStatus([{ text, position: 0 }], keys, binding, now).status, now };
}

export function licenseCommandWith(deps: LicenseCliDeps = {}): CommandHandler {
  return async (ctx): Promise<CommandResult> => {
    const command = ctx.command as LicenseCommand;
    if (command.name !== "license") throw new UsageError("not a license command");
    const write = ctx.stdout ?? ownStdout;
    const fail = ctx.stderr ?? ownStderr;
    const out = (lines: readonly string[]): void => write(`${lines.join("\n")}\n`);
    if (command.action === "check") {
      const r = readBounded(command.file, MAX_LICENSE_FILE_BYTES);
      if (!r.ok) {
        const cause = `The license file could not be read (${r.why}).`;
        const next = shortCommand("help", "license");
        return { kind: "exit", code: writeStop(fail, { code: "FILE_UNREADABLE", cause, next }) };
      }
      const { status, now } = checkLicenseText(r.bytes.toString("utf8"), command.hub, (deps.now ?? Date.now)());
      out(renderLicense(status, now));
      return { kind: "exit", code: good(status) ? ExitCode.OK : ExitCode.FAILED };
    }
    const f = await readLedger(ctx, deps.authority ?? {});
    const refused = f.refusedCalls ?? [];
    if (refused.length > 0 || (f.state.degraded !== null && f.state.install === null)) {
      const why = unreadWhy(f, "hub");
      const caller = asciiEscape(f.caller ?? `The session in account ${f.input.sts_account_id ?? "unknown"}`);
      fail(`${licenseUnreadLines(caller, asciiEscape(f.input.bucket.name), why, refused).join("\n")}\n`);
      return { kind: "exit", code: ExitCode.FAILED };
    }
    const lines = renderLicense(f.state.license, f.now);
    if (f.state.degraded !== null) lines.push(`ledger: not clean (${f.state.degraded}); this is what could be read`);
    out(lines);
    return { kind: "exit", code: good(f.state.license) && f.state.degraded === null ? ExitCode.OK : ExitCode.FAILED };
  };
}

export const licenseCommand: CommandHandler = licenseCommandWith();
