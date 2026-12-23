import type { EventRecord } from "../model/index.js";

// The tooling fingerprint: what AWS records about how a call reached it, never what the caller sends.

export interface Fingerprint {
  readonly tls: string;
  readonly cipher: string;
  readonly host: string;
  readonly vpce: boolean;
  readonly identity: string;
  readonly key: string;
  readonly console: boolean;
  readonly mfa: boolean;
}

// How many distinct names, in order of first use, make an actor's call-sequence signature.
export const SIGNATURE_NAMES = 8;

/** A record's fingerprint, or undefined when AWS did not record every field (an older record, a service call). */
export function fingerprintOf(e: EventRecord): Fingerprint | undefined {
  const c = e.conn;
  if (c?.tls === undefined || c.cipher === undefined || c.host === undefined) return undefined;
  return {
    tls: c.tls,
    cipher: c.cipher,
    host: c.host,
    vpce: c.vpce,
    identity: e.principal.type,
    key: c.key,
    console: c.console,
    mfa: e.principal.mfa,
  };
}

/** A fingerprint as one comparable string, in field order. */
export function fingerprintKey(f: Fingerprint): string {
  return [f.tls, f.cipher, f.host, f.vpce, f.identity, f.key, f.console, f.mfa].join("|");
}

/** The first SIGNATURE_NAMES distinct event names an actor called, in order of first use. */
export function callSignature(calls: readonly EventRecord[]): readonly string[] {
  const out: string[] = [];
  for (const e of calls) {
    if (out.length >= SIGNATURE_NAMES) break;
    if (!out.includes(e.event_name)) out.push(e.event_name);
  }
  return out;
}

export interface Tooling {
  // Every complete fingerprint the actor's calls carry, as keys, sorted.
  readonly fingerprints: readonly string[];
  // Whether every call carried a complete fingerprint.
  readonly complete: boolean;
  readonly signature: readonly string[];
  // The weak extra: the user-agent classes seen, sorted.
  readonly ua_classes: readonly string[];
}

/** One actor's tooling, from its calls in time order. */
export function toolingOf(calls: readonly EventRecord[]): Tooling {
  const keys = new Set<string>();
  let complete = calls.length > 0;
  for (const e of calls) {
    const f = fingerprintOf(e);
    if (f === undefined) complete = false;
    else keys.add(fingerprintKey(f));
  }
  return {
    fingerprints: [...keys].sort(),
    complete,
    signature: callSignature(calls),
    ua_classes: [...new Set(calls.map((e) => e.ua_class))].sort(),
  };
}
