// Test-only: the adversarial act vectors (`src/verifier/__vectors__/acts/`) and the context each describes. A vector is
// data written by hand, one adversarial idea each. Keys are generated here by name (a signature cannot be recorded
// without a private key); everything else, the body edits, who signs what and how, the context, and the expected check
// and refusal, is in the file.

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { canon } from "../../authority/kernel/canon.js";
import type { LicenseStatus } from "../../authority/kernel/licstate.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { CounterMark } from "../../authority/kernel/webauthn.js";
import { parseUnknown } from "../../json/parse.js";
import type { ActContext } from "../judge/checks.js";
import type { JudgeCredential } from "../judge/quorum.js";
import {
  actBody,
  HUB,
  INSTANCE,
  keeper,
  passkey,
  request,
  roster,
  type SignOpts,
  signAct,
  type TestKey,
  terminalKey,
  withClass,
} from "./judge.js";

const DIR = join(import.meta.dirname, "..", "__vectors__", "acts");
const T = (iso: string): number => {
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) throw new RangeError(`not a time: ${iso}`);
  return ms;
};

type Path = readonly (string | number)[];
interface KeySpec {
  readonly name: string;
  readonly type?: "webauthn" | "sshsk";
  readonly key_class?: JudgeCredential["key_class"];
  readonly state?: JudgeCredential["state"];
  readonly backup_eligible?: boolean;
}
interface SignSpec {
  readonly key: string;
  readonly tag?: "WDD1" | "WDDC";
  readonly untagged?: boolean;
  readonly origin?: string;
  readonly flags?: number;
  readonly counter?: number;
  readonly namespace?: string;
  /** Sign a body with these edits instead of the stored one (a body swapped at the touch). */
  readonly over_set?: readonly [Path, Json][];
}
export interface ActVector {
  readonly name: string;
  readonly idea: string;
  readonly keepers: readonly {
    readonly id: string;
    readonly state?: "confirmed" | "pending_confirm" | "removed";
    readonly keys: readonly KeySpec[];
  }[];
  readonly policy?: Record<string, Json>;
  readonly body: { readonly class?: "standard" | "critical"; readonly set?: readonly [Path, Json][] };
  readonly sign: readonly SignSpec[];
  readonly ctx?: {
    readonly license?: "valid" | "unlicensed" | "no_feature" | "expired";
    readonly enablement?: ActContext["enablement"];
    readonly fold?: ActContext["fold"];
    readonly replay?: "verdict" | "decided";
    readonly last_modified?: string;
    readonly now?: { readonly early: string; readonly late: string };
    readonly env?: ActContext["env"];
    readonly cancelled?: boolean;
    readonly confirmations?: readonly { readonly key: string; readonly keeper?: string; readonly at: string }[];
    readonly live_act?: {
      readonly cls: "standard" | "critical";
      readonly started: string;
      readonly last_bridge?: string;
    };
    readonly defend_marks?: Record<string, { readonly last_counter: number; readonly last_counter_at: string }>;
    /** The act was judged before (pending or held): the counters its signatures counted then, by key name. */
    readonly counted?: Record<string, number>;
  };
  readonly expect:
    | { readonly outcome: "refused"; readonly check: number; readonly why: string }
    | { readonly outcome: "pending_quorum" | "held" | "passed" };
}

function setPath(o: Record<string, Json>, path: Path, value: Json): void {
  let cur: Json = o;
  for (const seg of path.slice(0, -1)) cur = (cur as Record<string, Json>)[seg as string] as Json;
  (cur as Record<string, Json>)[path[path.length - 1] as string] = value;
}

function edited(base: Record<string, Json>, set: readonly [Path, Json][] = []): Record<string, Json> {
  const copy = parseUnknown(canon(base)) as Record<string, Json>;
  for (const [p, v] of set) setPath(copy, p, v);
  return copy;
}

const LICENSES: Record<string, () => LicenseStatus> = {
  valid: () => ({ state: "valid", features: ["defend"] }),
  unlicensed: () => ({ state: "unlicensed" }),
  no_feature: () => ({ state: "valid", features: [] }),
  expired: () => ({
    state: "expired",
    features: ["defend"],
    license: {
      license_id: "l",
      kid: "k",
      plan: "p",
      hub_account_id: HUB,
      issued_at: "2025-09-01T00:00:00Z",
      not_before: "2025-09-01T00:00:00Z",
      expires_at: "2026-09-01T00:00:00Z",
    },
  }),
};

/** Builds the judge's context for one vector. Keys are fresh per call; counters start at zero. */
export function contextOf(v: ActVector): ActContext {
  const keys = new Map<string, TestKey>();
  const keepers = v.keepers.map((k) => {
    const made = k.keys.map((s) => {
      const o: Partial<JudgeCredential> = {
        ...(s.key_class === undefined ? {} : { key_class: s.key_class }),
        ...(s.state === undefined ? {} : { state: s.state }),
        ...(s.backup_eligible === undefined ? {} : { backup_eligible: s.backup_eligible }),
      };
      const key = s.type === "sshsk" ? terminalKey(k.id, o) : passkey(k.id, o);
      keys.set(s.name, key);
      return key;
    });
    return keeper(k.id, made, k.state ?? "confirmed");
  });
  const r = roster(keepers, v.policy ?? {});
  const key = (name: string): TestKey => {
    const k = keys.get(name);
    if (k === undefined) throw new RangeError(`${v.name}: no key ${name}`);
    return k;
  };
  const base = v.body.class === "critical" ? withClass(actBody(), "critical") : actBody();
  const body = edited(base, v.body.set);
  const sigs = v.sign.map((s) => {
    const o: SignOpts = {
      ...(s.tag === undefined ? {} : { tag: s.tag }),
      ...(s.untagged === undefined ? {} : { untagged: s.untagged }),
      ...(s.origin === undefined ? {} : { origin: s.origin }),
      ...(s.flags === undefined ? {} : { flags: s.flags }),
      ...(s.counter === undefined ? {} : { counter: s.counter }),
      ...(s.namespace === undefined ? {} : { namespace: s.namespace }),
    };
    return signAct(key(s.key), canon(s.over_set === undefined ? body : edited(body, s.over_set)), o);
  });
  const c = v.ctx ?? {};
  const marks = new Map<string, CounterMark>(
    Object.entries(c.defend_marks ?? {}).map(([name, m]) => [
      key(name).cred.credential_id,
      { last_counter: m.last_counter, last_counter_at: T(m.last_counter_at) },
    ]),
  );
  const replayed = c.replay;
  return {
    stored: request(body, sigs),
    last_modified_ms: T(c.last_modified ?? "2026-10-09T12:02:00Z"),
    now: c.now
      ? { early: T(c.now.early), late: T(c.now.late) }
      : { early: T("2026-10-09T12:04:00Z"), late: T("2026-10-09T12:04:02Z") },
    env: c.env ?? { instance_id: INSTANCE, hub_account_id: HUB },
    license: LICENSES[c.license ?? "valid"] as () => LicenseStatus,
    enablement: c.enablement ?? { state: "enabled", classes: ["standard", "critical"], paused: false },
    replay: { verdict_exists: () => replayed === "verdict", decided: () => replayed === "decided" },
    fold: c.fold ?? { state: "healthy", tampered: false },
    roster: { ...r, defend_marks: marks },
    confirmations: (c.confirmations ?? []).map((x) => ({
      keeper_id: x.keeper ?? key(x.key).keeper,
      credential_id: key(x.key).cred.credential_id,
      at_ms: T(x.at),
    })),
    cancelled: c.cancelled ?? false,
    live_act:
      c.live_act === undefined
        ? null
        : {
            cls: c.live_act.cls,
            started_ms: T(c.live_act.started),
            last_bridge_ms: c.live_act.last_bridge === undefined ? null : T(c.live_act.last_bridge),
          },
    ...(c.counted === undefined
      ? {}
      : { counted: new Map(Object.entries(c.counted).map(([name, n]) => [key(name).cred.credential_id, n])) }),
  };
}

export function loadActVectors(): readonly ActVector[] {
  return readdirSync(DIR)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => parseUnknown(readFileSync(join(DIR, f), "utf8")) as unknown as ActVector);
}

/** A vector by its exact name. */
export function actVector(name: string): ActVector {
  const v = loadActVectors().find((x) => x.name === name);
  if (v === undefined) throw new RangeError(`no action vector named ${name}`);
  return v;
}
