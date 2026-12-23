import { canon } from "../../authority/kernel/canon.js";
import type { LockRowId } from "../../authority/kernel/classes.js";
import { formatUtcSeconds, parseUtcSeconds } from "../../authority/kernel/clock.js";
import { durationWords } from "../../authority/kernel/describe.js";
import { changeWaitRowFor, judgeDraftWait } from "../../authority/kernel/draft-wait.js";
import { ceilingRange, MAX_QUIETS } from "../../authority/kernel/effect.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { installScope } from "../../authority/kernel/genesis.js";
import { lockRowFor } from "../../authority/kernel/kinds/index.js";
import { PRICED_KEYS, projectedMonthlyCost } from "../../authority/kernel/policykeys/cost.js";
import { modelAuthorityOf } from "../../authority/kernel/policykeys/model-target.js";
import {
  type AssuranceFacts,
  evaluateChange,
  POLICY_DEFAULTS,
  type PolicyChange,
  type PolicyClass,
  type PolicyContext,
  permanentEmberRetirement,
  policyRow,
} from "../../authority/kernel/policykeys.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import type { KeyClass } from "../../authority/kernel/webauthn.js";
import { signedModelRuleDeclared } from "../../model/scanner-route.js";
import { readInRelease } from "../pages/settings/state.js";
import { EFFECT_WORDS, type EffectRefusalWord, WAIT_WORDS } from "../words/settings.js";
import { dateTimeWords } from "../words/when.js";
import { type AuthorityDraft, type DraftRefusal, draftAuthority } from "./draft.js";

// The effect of one setting change, computed in the console before anyone signs.
//
// The console folds, takes the key's value now, applies the change with the kernel's own `evaluateChange`, and signs
// into the body exactly what the kernel will recompute: the class, the hashes of the value before and after, and for
// a quieting change on an allowlist row the run it was judged against, what it quiets there and the ceiling the form
// chose. The kernel refuses any mismatch (`wrong_class`, `wrong_effect`), so this is courtesy, never authority.
//
// The cost and load rule is the kernel's: each priced row's classifier takes the stricter of its own class and the
// rule's, so the class `evaluateChange` returns already carries it. The console prices the change only for the
// warrant's cost line, with the kernel's own projection, so there is one price table.
//
// Nothing here is stored. A draft lives only in the review page and the intent issued for one person's session and
// one body hash; the warrant words are recomputed from the drafted body (`policyWarrantFromBody`), never from the form.

export type EffectDraftRefusal = EffectRefusalWord | DraftRefusal;

/** What a quieting change on an allowlist row was judged against: the newest finished run and what it quiets there. */
export interface QuietBasisInput {
  readonly run_id: string;
  readonly report_hash: string;
  /** Finding ids the change quiets in that run, at most MAX_QUIETS of them. */
  readonly quiets: readonly string[];
  readonly quiets_total: number;
}

export interface PolicyChangeInput {
  readonly change: PolicyChange;
  /** `YYYY-MM-DDTHH:MM:SSZ`, or null to let a quieting change take the default end. */
  readonly expires: string | null;
  /** The ceiling the form chose for an allowlist row; null takes the least (what it quiets now). */
  readonly ceiling: number | null;
  readonly basis: QuietBasisInput | null;
}

/**
 * What the change does to Warden's projected monthly bill, in USD, by the kernel's own projection (policykeys/cost.ts
 * `projectedMonthlyCost`): the one price table of 4.5. Null for a key the projection does not price.
 */
export interface CostLine {
  readonly before_usd: number;
  readonly after_usd: number;
}

const DAY_S = 86_400;

/** The bill line for one change of `key`, as the kernel prices it. */
export function costLine(key: string, before: Json, after: Json): CostLine | null {
  if (!PRICED_KEYS.includes(key)) return null;
  return {
    before_usd: projectedMonthlyCost({ key, value: before }) / 1_000_000,
    after_usd: projectedMonthlyCost({ key, value: after }) / 1_000_000,
  };
}

function valueNow(state: FoldState, key: string): Json {
  return Object.hasOwn(state.policy, key) ? (state.policy[key] as Json) : (POLICY_DEFAULTS[key] ?? null);
}

/** The effect as the console computed it, and what the warrant line is made of. */
export interface ComputedPolicyEffect {
  readonly key: string;
  readonly class: PolicyClass;
  readonly lock_row: LockRowId;
  readonly long: boolean;
  readonly away_end: boolean;
  readonly before: Json;
  readonly after: Json;
  readonly before_sha256: string;
  readonly after_sha256: string;
  readonly expires: string | null;
  readonly cost: CostLine | null;
  readonly fields: Readonly<Record<string, Json>>;
}

export type ComputeOutcome =
  | { readonly ok: true; readonly effect: ComputedPolicyEffect }
  | { readonly ok: false; readonly refusal: EffectDraftRefusal };

export interface ComputeOpts {
  /** The longest a quieting change may run by default, in seconds; the row's own bound is never exceeded. */
  readonly default_quiet_s?: number;
  /**
   * A pack body by the sha256 of its bytes, for `rules.vendor_pack`: the kernel classes a pack change from the two
   * pack bodies, and refuses it as unknown without them. The fold supplies the same through the release manifests it
   * holds; the console supplies what the gate has stocked.
   */
  readonly bodies?: (sha256: string) => Uint8Array | null;
}

/** A quiet row carries `expires`, at most 90 days ahead. */
export const MAX_QUIET_S = 90 * DAY_S;
const DEFAULT_QUIET_S = 30 * DAY_S;
const RUN_ID = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const SHA256 = /^[0-9a-f]{64}$/;

function assuranceOf(state: FoldState): AssuranceFacts {
  const frozen = new Set(state.freezes.filter((f) => f.in_force).map((f) => f.credential_id));
  const floor = valueNow(state, "assurance.key_floor.authority");
  return {
    keepers: state.roster.keepers.map((k) => ({
      confirmed: k.state === "confirmed",
      live: k.credentials.filter((c) => c.state === "live" && !frozen.has(c.credential_id)).map((c) => c.key_class),
      frozen: k.credentials.filter((c) => c.state === "live" && frozen.has(c.credential_id)).map((c) => c.key_class),
    })),
    floor_authority: (typeof floor === "string" ? floor : "synced") as KeyClass,
  };
}

/** What the kernel's admission checks know of this install at `nowMs`: its approvers, and the scope rows' facts. */
export function policyContextOf(state: FoldState, nowMs: number): PolicyContext {
  const noHolds =
    state.degraded === null &&
    state.install?.generation === 1 &&
    state.genesis_defend === null &&
    !state.decisions.some((d) => d.kind === "defend.enable")
      ? []
      : null;
  return {
    ...(state.install && signedModelRuleDeclared(state) ? { modelAuthority: modelAuthorityOf(state.install) } : {}),
    assurance: assuranceOf(state),
    at_ms: nowMs as never,
    scope: installScope(state.genesis, state.install?.hub_account_id ?? null, noHolds),
  };
}

function no(refusal: EffectDraftRefusal): { readonly ok: false; readonly refusal: EffectDraftRefusal } {
  return { ok: false, refusal };
}

/** The effect of one change against the fold, and the `policy.change` fields (all but the reason) it signs. */
export function computePolicyEffect(
  state: FoldState,
  input: PolicyChangeInput,
  now: Date,
  opts: ComputeOpts = {},
): ComputeOutcome {
  const row = policyRow(input.change.key);
  if (row === null) return no("unknown_key");
  if (!readInRelease(row)) return no("no_reader");
  const before = valueNow(state, row.key);
  const nowMs = Math.floor(now.getTime() / 1000) * 1000;
  let v: ReturnType<typeof evaluateChange>;
  try {
    v = evaluateChange(input.change, before, {
      ...policyContextOf(state, nowMs),
      ...(opts.bodies === undefined ? {} : { bodies: opts.bodies }),
    });
  } catch {
    return no("bad_change");
  }
  if (!v.ok) return no(v.reason);

  // The class is the kernel's: each priced row's classifier already takes the stricter of its own class and the cost
  // and load rule, so the console adds no rule of its own and only prices the change for the warrant.
  const cost = costLine(row.key, before, v.after);

  // The end: required for quiet and for a row that bounds it, refused for loud, at most 90 days and the row's own.
  const needsEnd =
    (v.class === "quiet" && !permanentEmberRetirement(v.change, v.class)) || v.expires?.required === true;
  const maxS = Math.min(MAX_QUIET_S, v.expires?.max_s ?? MAX_QUIET_S);
  let expires: string | null = null;
  if (input.expires !== null) {
    if (v.class === "loud" || row.key === "agents.model_target") return no("expires_refused");
    const at = parseUtcSeconds(input.expires);
    if (at === null || at <= nowMs) return no("bad_expires");
    if ((at - nowMs) / 1000 > maxS) return no("expires_too_long");
    expires = formatUtcSeconds(at);
  } else if (needsEnd) {
    expires = formatUtcSeconds(nowMs + Math.min(maxS, opts.default_quiet_s ?? DEFAULT_QUIET_S) * 1000);
  }

  const effect: Record<string, Json> = {
    class: v.class,
    before_sha256: v.before_sha256,
    after_sha256: v.after_sha256,
  };
  // Every quieting change names the run it was judged against (the kernel's `basis_required`); on an allowlist or
  // asset row it also names what it quiets there and the ceiling the form chose.
  if (v.class === "quiet") {
    const b = input.basis;
    if (b === null || !RUN_ID.test(b.run_id) || !SHA256.test(b.report_hash)) return no("basis_unavailable");
    effect.basis = { run_id: b.run_id, report_hash: b.report_hash };
    if (row.ceiling === true) {
      if (b.quiets.length > MAX_QUIETS || !b.quiets.every((q) => RUN_ID.test(q))) return no("basis_unavailable");
      if (new Set(b.quiets).size !== b.quiets.length) return no("basis_unavailable");
      if (!Number.isSafeInteger(b.quiets_total) || b.quiets_total < b.quiets.length) return no("basis_unavailable");
      const range = ceilingRange("policy.change", "quiet", b.quiets_total, true);
      const ceiling = input.ceiling ?? Math.max(1, range?.[0] ?? 1);
      if (range === null || !Number.isSafeInteger(ceiling) || ceiling < Math.max(1, range[0]) || ceiling > range[1]) {
        return no("bad_ceiling");
      }
      effect.quiets = [...b.quiets];
      effect.quiets_total = b.quiets_total;
      effect.ceiling = ceiling;
    } else if (input.ceiling !== null) return no("bad_ceiling");
  } else if (input.ceiling !== null) return no("bad_ceiling");

  const fields: Record<string, Json> = { change: v.change as unknown as Json, effect };
  if (expires !== null) fields.expires = expires;
  const lock_row = lockRowFor("policy.change", v.class, { long: v.long, away_end: v.away_end });
  return {
    ok: true,
    effect: Object.freeze({
      key: row.key,
      class: v.class,
      lock_row,
      long: v.long,
      away_end: v.away_end,
      before,
      after: v.after,
      before_sha256: v.before_sha256,
      after_sha256: v.after_sha256,
      expires,
      cost,
      fields: Object.freeze(fields),
    }),
  };
}

const MONTHS = [
  "January",
  "February",
  "March",
  "April",
  "May",
  "June",
  "July",
  "August",
  "September",
  "October",
  "November",
  "December",
] as const;

function dayWords(iso: string, now: Date): string {
  const d = new Date(iso);
  const words = `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]}`;
  return d.getUTCFullYear() === now.getUTCFullYear() ? words : `${words} ${d.getUTCFullYear()}`;
}

function usd(n: number): string {
  return `$${Math.round(Math.abs(n)).toLocaleString("en-US")}`;
}

/**
 * The warrant in plain words: what the change does, how long it waits and who hears of it, when it ends, and what it
 * costs. "Makes Warden quieter. Waits 1 hour, then takes effect. Ends on 18 January unless renewed."
 */
export function warrantWords(
  e: Pick<ComputedPolicyEffect, "key" | "class" | "lock_row" | "expires" | "cost">,
  facts: {
    readonly quorum: number;
    readonly lock_s: number;
    readonly solo_notice?: boolean;
    readonly away_hold_until_ms?: number | null;
  },
  now: Date,
): string {
  const out: string[] = [EFFECT_WORDS[e.class]];
  const wait = facts.lock_s;
  if (facts.quorum > 1) out.push(WAIT_WORDS.approvals(facts.quorum));
  if (wait > 0) {
    const widening = e.class === "access" && (e.key === "scope.accounts" || e.key === "scope.clusters");
    out.push(widening ? WAIT_WORDS.wider_scope(durationWords(wait)) : WAIT_WORDS.waits(durationWords(wait)));
    if (facts.solo_notice === true) out.push(WAIT_WORDS.from_notice);
    if (facts.away_hold_until_ms != null) out.push(WAIT_WORDS.held_away(dateTimeWords(facts.away_hold_until_ms)));
  } else out.push(facts.quorum > 1 ? WAIT_WORDS.on_approvals(facts.quorum) : WAIT_WORDS.at_once);
  if (e.expires !== null) out.push(WAIT_WORDS.ends(dayWords(e.expires, now)));
  if (e.cost !== null) {
    const delta = e.cost.after_usd - e.cost.before_usd;
    if (Math.round(delta) > 0) out.push(WAIT_WORDS.cost_up(usd(delta)));
    else if (Math.round(delta) < 0) out.push(WAIT_WORDS.cost_down(usd(delta)));
  }
  return out.join(" ");
}

export interface PolicyDraft {
  readonly draft: AuthorityDraft;
  readonly effect: ComputedPolicyEffect;
  readonly words: string;
}

export type PolicyDraftOutcome =
  | { readonly ok: true; readonly policy: PolicyDraft }
  | {
      readonly ok: false;
      readonly refusal: EffectDraftRefusal;
      readonly tooLarge?: import("./limits.js").TooLargeDetail;
    };

/**
 * The one draft path every Settings row uses: compute the effect, then draft the `policy.change` through the existing
 * draft, with the class the kernel computes and the reason the keeper wrote (it is also the record's note).
 */
export function draftPolicyChange(
  state: FoldState,
  input: PolicyChangeInput & { readonly note: string; readonly actor: string | null },
  now: Date,
  opts: ComputeOpts & {
    readonly nonce?: string;
    readonly memberDeployment?: Json;
    readonly stackDeployment?: Json;
  } = {},
): PolicyDraftOutcome {
  const computed = computePolicyEffect(state, input, now, opts);
  if (!computed.ok) return computed;
  const e = computed.effect;
  const out = draftAuthority(
    state,
    {
      kind: "policy.change",
      cls: e.class,
      fields: canon({
        ...e.fields,
        reason: input.note,
        ...(opts.memberDeployment === undefined ? {} : { member_deployment: opts.memberDeployment }),
        ...(opts.stackDeployment === undefined ? {} : { stack_deployment: opts.stackDeployment }),
      }),
      note: input.note,
      actor: input.actor,
      lock_facts: { long: e.long, away_end: e.away_end },
      before: e.before,
    },
    now,
    opts.nonce,
  );
  if (!out.ok) return out;
  // The words a keeper reads are recomputed from the body the console drafted, never from the form it came from.
  const read = policyWarrantFromBody(state, out.draft.text, now, opts);
  if (!read.ok) return read;
  return { ok: true, policy: { draft: out.draft, effect: e, words: read.words } };
}

/**
 * The warrant words for a drafted `policy.change` body, recomputed from the body itself against the fold: its change
 * is applied again, and the body's signed effect must equal what that computes. A body whose effect or end does not
 * match (one changed after it was drafted) gets no words.
 */
export function policyWarrantFromBody(
  state: FoldState,
  text: string,
  now: Date,
  opts: ComputeOpts = {},
): { readonly ok: true; readonly words: string } | { readonly ok: false; readonly refusal: EffectDraftRefusal } {
  const parsed = parseStrict(text);
  if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null || Array.isArray(parsed.value)) {
    return no("bad_body");
  }
  const body = parsed.value as Readonly<Record<string, Json>>;
  if (body.kind !== "policy.change") return no("bad_body");
  const signed = body.effect as Readonly<Record<string, Json>> | undefined;
  const created = typeof body.created === "string" ? parseUtcSeconds(body.created) : null;
  if (signed === undefined || signed === null || typeof signed !== "object" || created === null) return no("bad_body");
  const basis = signed.basis as Readonly<Record<string, Json>> | undefined;
  const computed = computePolicyEffect(
    state,
    {
      change: body.change as unknown as PolicyChange,
      expires: typeof body.expires === "string" ? body.expires : null,
      ceiling: typeof signed.ceiling === "number" ? signed.ceiling : null,
      basis:
        basis === undefined
          ? null
          : {
              run_id: String(basis.run_id),
              report_hash: String(basis.report_hash),
              quiets: (signed.quiets as readonly string[] | undefined) ?? [],
              quiets_total: typeof signed.quiets_total === "number" ? signed.quiets_total : -1,
            },
    },
    new Date(created),
    opts,
  );
  if (!computed.ok) return computed;
  const e = computed.effect;
  if (canon(e.fields.effect as Json) !== canon(signed as Json)) return no("bad_body");
  if ((e.expires ?? null) !== (typeof body.expires === "string" ? body.expires : null)) return no("bad_body");
  // The wait and post-lock holds are the fold's own, for this body: its row, signer, first-week basis, notice and away.
  if (state.change_waits === undefined) return no("no_keepers");
  const row = changeWaitRowFor(e.class, { long: e.long, away_end: e.away_end }, e.key);
  const waited = judgeDraftWait(state.change_waits, {
    key: e.key,
    row,
    cls: e.class,
    author: typeof body.actor === "string" ? body.actor : "",
    at_ms: created,
    quiet:
      basis === undefined || typeof signed.ceiling !== "number"
        ? null
        : {
            ceiling: signed.ceiling,
            run_id: String(basis.run_id),
            report_hash: String(basis.report_hash),
            quiets: (signed.quiets as readonly string[] | undefined) ?? [],
            quiets_total: typeof signed.quiets_total === "number" ? signed.quiets_total : -1,
          },
  });
  if (!waited.ok) return no(waited.reason);
  return {
    ok: true,
    words: warrantWords(
      e,
      {
        quorum: waited.quorum,
        lock_s: waited.lock_s,
        solo_notice: waited.solo_notice,
        away_hold_until_ms: waited.away_hold_until_ms,
      },
      now,
    ),
  };
}
