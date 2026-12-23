// Console objects are requests, never evidence of a vote until the matching keeper signature verifies.
import { canon, parseCanonical } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { ObsLine } from "../obs/line.js";
import { cancelHash, confirmHash } from "./challenge.js";
import { CONFIRM_REQUESTS_PREFIX } from "./confirm.js";
import { cancelDir } from "./hold.js";
import { judgeSignatures, type Roster } from "./judge/quorum.js";
import { parseStored } from "./parse.js";
import { readSignature } from "./signed-request.js";
import type { DefendStore } from "./store.js";

type Obj = { readonly [key: string]: Json };
const object = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

function credentials(roster: Roster) {
  return new Set(
    roster.keepers
      .filter((k) => k.state === "confirmed")
      .flatMap((k) =>
        k.credentials.filter((c) => c.state === "live" || c.state === "frozen").map((c) => c.credential_id),
      ),
  );
}

/** A credential has exactly one write-once slot. Unrelated keys never enter the search or consume a vote. */
export async function withKeeperSigs(
  store: DefendStore,
  prefix: string,
  original: readonly Json[],
  roster: Roster,
  check: Parameters<typeof judgeSignatures>[0],
  expires: number,
): Promise<Json[]> {
  const sigs = [...original];
  const have = new Set(sigs.map((s) => (object(s) ? s.credential_id : null)));
  for (const id of credentials(roster)) {
    if (sigs.length >= 4) break;
    if (have.has(id)) continue;
    const r = await store.read(`${prefix}${id}.json`);
    if (r.state === "tampered") throw new RangeError("signature history changed");
    if (r.state !== "present" || r.lm === undefined || r.lm > expires) continue;
    const sig = parseStored(r.text, readSignature, "sig");
    if (!sig.ok || sig.value.credential_id !== id || !judgeSignatures(check, [sig.value], roster).ok) continue;
    have.add(id);
    sigs.push(sig.value);
  }
  return sigs;
}

export interface FilingBudget {
  remaining: number;
  readonly invalid: Set<string>;
  readonly failed: Set<string>;
  timeLeft: () => boolean;
}

/** Do not memoize a failed request or verdict read as junk or a completed decision. */
export async function intakeRead(store: DefendStore, key: string, budget: FilingBudget) {
  const r = budget.timeLeft() ? await store.read(key).catch(() => null) : null;
  if (!r || r.state === "tampered") {
    budget.failed.add(key);
    return null;
  }
  return r;
}

/** One unread hour cannot hide a different hour or stop work on the trusted ledger. */
export async function requestKeys(store: DefendStore, prefixes: readonly string[], budget: FilingBudget, log: ObsLine) {
  const keys: string[] = [];
  for (const prefix of prefixes) {
    const scan = budget.timeLeft() ? await store.scan([prefix]).catch(() => null) : null;
    if (!scan || scan.tampered.length) {
      budget.failed.add(prefix);
      if (scan) log.error("defend.tamper.found", { count: scan.tampered.length });
    }
    if (scan) keys.push(...scan.keys);
  }
  return keys;
}

/** Never infer the absence of a cancel from a partial listing or a failed read. */
export async function* filings(
  store: DefendStore,
  hash: string,
  roster: Roster,
  kind: "confirm" | "cancel",
  budget: FilingBudget,
) {
  let reads = 0;
  if (!budget.timeLeft()) throw new RangeError("filing time exhausted");
  const confirm = kind === "confirm";
  const prefix = confirm ? `${CONFIRM_REQUESTS_PREFIX}${hash}/` : cancelDir(hash);
  const scan = await store.scan([prefix], true);
  if (scan.tampered.length) throw new RangeError("filing history changed");
  const ids = credentials(roster);
  for (const key of scan.keys) {
    if (budget.invalid.has(key)) continue;
    const path = key.slice(prefix.length);
    const match = /^(?:([A-Za-z0-9_-]+)\/)?([0-9a-f]{64})\.json$/.exec(path);
    if (!match || (confirm ? !match[1] || !ids.has(match[1]) : match[1] !== undefined)) continue;
    if (reads++ >= 32 || budget.remaining-- <= 0 || !budget.timeLeft()) throw new RangeError("filing walk incomplete");
    const r = await store.read(key);
    if (r.state !== "present" || r.lm === undefined) throw new RangeError("filing unread");
    const discard = (why: string) => {
      // Retry transient failures and changes in keeper standing. Only immutable, invalid filings can be skipped.
      if (why !== "schema" && why !== "signature") return;
      if (budget.invalid.size >= 20_000) budget.invalid.clear();
      budget.invalid.add(key);
    };
    const parsed = parseCanonical(r.text);
    const value = parsed.ok && object(parsed.value) ? parsed.value : null;
    if (
      value &&
      object(value.body) &&
      object(value.sig) &&
      (!confirm || value.sig.credential_id === match[1]) &&
      (confirm ? confirmHash : cancelHash)(canon(value.body)) === match[2]
    ) {
      yield { stored: r.text, last_modified_ms: r.lm, discard };
    } else discard("schema");
  }
}
