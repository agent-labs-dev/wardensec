import { createHash } from "node:crypto";
import { readBody } from "./kernel/body.js";
import type { FoldInput, FoldState } from "./kernel/fold.js";
import {
  type CarriedDefend,
  DEFEND_ENABLE_FIELDS,
  readDefendChoice,
  readDefendSettingsChange,
} from "./kernel/genesiscarry.js";
import { type DefendApplied, type DefendConfig, defendStatus } from "./kernel/kinds/defend.js";
import type { Json } from "./kernel/strictjson.js";

// The Defend configuration that stood just before Defend was turned off, for a draft that turns it on again. A
// `defend.enable` carries its own settings (kernel/kinds/defend.ts), so a draft that starts from the first signature
// drops every identity protected since. The fold keeps no configuration while Defend is off; this replays the same
// applied records, read from their signed bodies, through the kernel's own `defendStatus`. A record that cannot be read
// or a replay that disagrees with the fold is "unread": a draft is then refused, never built on less than was signed.

/** The canonical body signed under this hash, or null when it is not held. */
export type SignedBodyOf = (body_sha256: string) => string | null | Promise<string | null>;

const REPLAYED: ReadonlySet<string> = new Set(["defend.enable", "defend.disable", "defend.settings"]);
/** Every signed account and cluster counts: what watch scope hides today is still what the approvers signed. */
const SIGNED_SCOPE = { accounts: undefined, clusters: undefined } as const;

async function appliedRecord(d: FoldState["decisions"][number], bodyOf: SignedBodyOf): Promise<DefendApplied | null> {
  const at = { body_sha256: d.body_sha256, at_ms: d.effective_at ?? d.lm };
  if (d.kind === "defend.disable") return { kind: d.kind, ...at };
  const text = await bodyOf(d.body_sha256);
  if (text === null || createHash("sha256").update(text, "utf8").digest("hex") !== d.body_sha256) return null;
  const read = readBody(text);
  if (!read.ok || read.header.kind !== d.kind) return null;
  if (d.kind === "defend.enable") {
    const defend = readDefendChoice(Object.fromEntries(DEFEND_ENABLE_FIELDS.map((f) => [f, read.body[f] as Json])));
    return defend === null ? null : { kind: d.kind, ...at, defend };
  }
  if (d.kind !== "defend.settings") return null;
  const own = Object.entries(read.body).filter(([k]) => !Object.hasOwn(read.header, k));
  const change = readDefendSettingsChange(Object.fromEntries(own) as Json);
  return change === null ? null : { kind: d.kind, ...at, change };
}

/**
 * The configuration in effect, or while Defend is off the one the last `defend.disable` ended. Null when Defend was
 * never on; "unread" when a signed record behind it could not be read.
 */
export async function standingDefend(state: FoldState, bodyOf: SignedBodyOf): Promise<DefendConfig | null | "unread"> {
  const applied: DefendApplied[] = [];
  const rows = state.decisions
    .map((d, idx) => ({ d, idx }))
    // An applied preparation turns nothing on.
    .filter(({ d }) => REPLAYED.has(d.kind) && d.cls === "defend" && d.status === "applied")
    .filter(({ d }) => d.defend_preparation_expires_ms === undefined)
    // The fold's own order: when each took effect, then its place in the ledger.
    .sort((a, b) => (a.d.effective_at ?? a.d.lm) - (b.d.effective_at ?? b.d.lm) || a.idx - b.idx);
  try {
    for (const { d } of rows) {
      const r = await appliedRecord(d, bodyOf);
      if (r === null) return "unread";
      applied.push(r);
    }
  } catch {
    return "unread";
  }
  const genesis = state.genesis?.defend ?? null;
  const carried =
    genesis === null
      ? null
      : {
          defend: genesis,
          effective: state.genesis_defend?.effective === true,
          genesis_lm: state.install?.genesis_lm ?? null,
        };
  const replay = (upTo: number) =>
    defendStatus({ carried, applied: applied.slice(0, upTo), waiting: [], watch: SIGNED_SCOPE });
  const now = replay(applied.length);
  // The first signature's configuration is in force under no record, so presence is compared as well as the hash.
  if (
    state.degraded !== null ||
    Boolean(now.on) !== Boolean(state.defend.on) ||
    now.off_by !== state.defend.off_by ||
    (now.on?.by ?? null) !== (state.defend.on?.by ?? null)
  )
    return "unread";
  if (now.on !== null) return now.on;
  for (let i = applied.length - 1; i >= 0; i--) {
    if (applied[i]?.kind !== "defend.disable") continue;
    const before = replay(i).on;
    if (before !== null) return before;
  }
  return null;
}

/** What a Turn on form carries forward: null unless Defend was turned off, "unread" when no body reader is wired. */
export async function carriedWhileOff(
  state: FoldState,
  bodies: { body?(body_sha256: string): Promise<string | null> } | undefined,
): Promise<DefendConfig | null | "unread"> {
  if (state.defend.off_by === null) return null;
  return await standingDefend(state, async (sha) => (await bodies?.body?.(sha)) ?? null);
}

/** A configuration as a `defend.enable` body carries it. */
export function carryForward(cfg: DefendConfig): CarriedDefend {
  return {
    classes: cfg.classes,
    scope: cfg.signed_scope,
    hold: cfg.hold,
    release_keyset_sha256: cfg.release_keyset_sha256,
    settings: {
      breakglass: cfg.breakglass,
      other: { ...cfg.settings, ...(cfg.protected.length > 0 ? { protected_add: [...cfg.protected] } : {}) },
    },
  };
}

/** Signed bodies by hash, from the ledger objects one fold read. */
export function signedBodiesIn(input: Pick<FoldInput, "hub" | "mailbox">): SignedBodyOf {
  const out = new Map<string, string>();
  for (const v of [...(input.hub ?? []), ...(input.mailbox ?? [])]) {
    if (v.bytes === null) continue;
    try {
      const body = (JSON.parse(Buffer.from(v.bytes).toString("utf8")) as { body_c14n?: unknown } | null)?.body_c14n;
      if (typeof body === "string") out.set(createHash("sha256").update(body, "utf8").digest("hex"), body);
    } catch {
      // Not a record: the fold says so.
    }
  }
  return (sha) => out.get(sha) ?? null;
}
