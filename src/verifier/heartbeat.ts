// The verifier's heartbeat: one fixed-shape object the verifier rewrites at the end of every sweep, at
// `wardensec/{name}/defend/heartbeat.json` in the state bucket, which the signer reads (its one read,
// wardensec-edge.yaml SignerRole) so a keeper signing a plan is told when Defend is not running.
//
// - **Fixed shape.** `{"v":1,"kind":"defend.heartbeat","release":<the adopted release>}`, canonical, nothing else: no
//   count, no case, no name. The time is not in the body: the age is S3's own `Date` less the object's `Last-Modified`,
//   two instants AWS wrote, so neither the verifier's clock nor the signer's decides it.
// - **Over three minutes old** (one sweep interval and one whole sweep) the signer warns "Defend has not checked in
//   for ‹n› minutes; your signature is recorded and runs when it returns, only if the plan is still valid". An object
//   that cannot be read or is off its shape is said so ("could not be read"), never shown as fresh. The Defend
//   dead-man alarm pages as it already does.
// - The warning is advice to the person, never an authority: it changes nothing the judge decides.

import { canon, parseCanonical } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";

/** The heartbeat's key, relative to the install's root (`wardensec/{name}/`). */
export const HEARTBEAT_REL = "defend/heartbeat.json";
export const HEARTBEAT_KIND = "defend.heartbeat";
/** The sweep's schedule (wardensec-defend.yaml SweepRule) and its function's timeout (VerifierFunction), seconds. */
export const SWEEP_INTERVAL_S = 60;
export const SWEEP_TIMEOUT_S = 120;
/**
 * The signer warns once the heartbeat is older than this. Each heartbeat is written at its sweep's end, so two are at
 * most one interval and one whole sweep apart: a sweep that ran to its timeout after one that ended at once.
 */
export const HEARTBEAT_STALE_S = SWEEP_INTERVAL_S + SWEEP_TIMEOUT_S;
/** The heartbeat is a few dozen bytes; anything larger is not one. */
export const HEARTBEAT_MAX_BYTES = 256;
const RELEASE = /^[A-Za-z0-9._-]{1,64}$/;

/** The heartbeat's key in the state bucket for one install. */
export function heartbeatKey(instance: string): string {
  return `wardensec/${instance}/${HEARTBEAT_REL}`;
}

/** The heartbeat's bytes: canonical and fixed-shape. */
export function heartbeatBytes(release: string): Buffer {
  if (!RELEASE.test(release)) throw new RangeError("the release is not one a heartbeat can carry");
  return Buffer.from(canon({ v: 1, kind: HEARTBEAT_KIND, release } as Json), "utf8");
}

/** True only for the exact fixed shape. */
export function isHeartbeat(body: Uint8Array): boolean {
  if (body.byteLength > HEARTBEAT_MAX_BYTES) return false;
  const p = parseCanonical(Buffer.from(body).toString("utf8"));
  if (!p.ok) return false;
  const v: unknown = p.value;
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const o = v as Record<string, unknown>;
  const keys = Object.keys(o).sort();
  if (keys.join(",") !== "kind,release,v" || o.v !== 1 || o.kind !== HEARTBEAT_KIND) return false;
  if (typeof o.release !== "string" || !RELEASE.test(o.release)) return false;
  return Buffer.from(body).equals(heartbeatBytes(o.release));
}

/** What one read of the heartbeat object returned: S3's own instants and the body. */
export interface HeartbeatRead {
  readonly body: Uint8Array;
  readonly lastModified: Date | null;
  /** S3's `Date` response header. */
  readonly date: Date | null;
}

/** The heartbeat's age in whole seconds, from AWS's instants; null when it cannot be told (unread, off shape). */
export function heartbeatAgeS(read: HeartbeatRead | null): number | null {
  if (read === null || read.lastModified === null || read.date === null) return null;
  if (!isHeartbeat(read.body)) return null;
  const ms = read.date.getTime() - read.lastModified.getTime();
  if (!Number.isFinite(ms)) return null;
  return Math.max(0, Math.floor(ms / 1000));
}

/** The writer's port: one unconditional put of the fixed bytes (the object is rewritten every sweep). */
export interface HeartbeatPut {
  put(rel: string, body: Buffer): Promise<void>;
}

/** Writes the heartbeat. A failed write is swallowed: the dead-man alarm, not this object, says the verifier is down. */
export async function writeHeartbeat(port: HeartbeatPut, release: string): Promise<boolean> {
  try {
    await port.put(HEARTBEAT_REL, heartbeatBytes(release));
    return true;
  } catch {
    return false;
  }
}

/** The signer's words: null when fresh; otherwise the warning, in minutes, or that it could not be read. */
export function heartbeatWarning(age_s: number | null): string | null {
  if (age_s !== null && age_s <= HEARTBEAT_STALE_S) return null;
  const tail = "your signature is recorded and runs when it returns, only if the plan is still valid.";
  if (age_s === null) return `Warden could not read when Defend last checked in; ${tail}`;
  const min = Math.floor(age_s / 60);
  return `Defend has not checked in for ${min} ${min === 1 ? "minute" : "minutes"}; ${tail}`;
}
