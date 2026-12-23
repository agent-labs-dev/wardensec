// The scan keeps raw decoy identifiers here while it matches evidence and builds the signed registration proposal.
// Collection sees only hashed matches and the sweep plan built from the ordinary IAM listing.
import type { KeySweepOutcome } from "../collectors/aws/cloudtrail-events.js";
import type { PageSink } from "../collectors/aws/types.js";
import { emberDisposition, emberPrincipalHash, emberTouchKey } from "../embers/controls.js";
import {
  type EmberKeyCoverage,
  type EmberMatchSet,
  type EmberWatch,
  emberKeyCoverage,
  emberStates,
  emberWatch,
  isWatchedValue,
  unsweptKeyCoverage,
} from "../embers/match.js";
import { parseEmberDocument, readEmberSecret, type SecretEmber } from "../embers/registry.js";
import { type EmberScan, scanEmbers } from "../embers/scan.js";
import { type KeySweepPlan, type ListedKey, listedKeysOf, planKeySweep } from "../embers/sweep.js";
import { EmberRegistry } from "../model/config.js";
import type { CollectorReceipt, EventRecord, EvidenceRecord, LoadedConfig, Region } from "../model/index.js";
import { profileReads } from "../model/profile.js";
import type { RuleCtxData } from "../rules/ctx.js";
import type { SelfSignal } from "../rules/types.js";

type EmberKeyed = NonNullable<Parameters<typeof emberWatch>[2]>;
type EmberControls = Parameters<typeof emberDisposition>[0];
type EmberBaselineMap = Parameters<typeof emberStates>[2];
type EmberCurrentMap = Parameters<typeof emberStates>[3];

export interface EmberStepContext {
  readonly run: {
    readonly run_id: string;
    readonly config: LoadedConfig;
    readonly paths: { readonly embersDir: string };
  };
}

export interface EmberComposition {
  readonly keyed: EmberKeyed;
  readonly signals: SelfSignal[];
  readonly authority: {
    readonly state: {
      readonly degraded: unknown;
      readonly install?: { readonly generation: number; readonly hub_account_id: string } | null | undefined;
      readonly policy_changes: Readonly<
        Record<string, readonly { readonly class: string; readonly change: { readonly value?: unknown } }[]>
      >;
      readonly witness_records?: EmberControls | null | undefined;
    };
  } | null;
  readonly diff: {
    readonly baselineByEid: EmberBaselineMap;
    readonly byEid: EmberCurrentMap;
  } | null;
  readonly eventObservations?:
    | ReadonlyMap<EventRecord["tid"], { readonly actor?: string; readonly issuer?: string } | null>
    | undefined;
}

// Embers: once a run, before any cell, the signed `assets.embers` and Secret wardensec-embers make the run's watch;
// the Secret's text is handed over unread and nothing identifying comes back.

interface EmberRun {
  readonly watch: EmberWatch;
  readonly secret: readonly SecretEmber[] | null;
  readonly seed: string;
  readonly listings: Map<string, ListedKey[]>;
  readonly plans: Map<string, KeySweepPlan>;
  readonly coverage: { account: string; region: Region; keys: readonly EmberKeyCoverage[] }[];
}
const EMBERS = new WeakMap<EmberComposition, EmberRun>();

/** The run's watched embers as salted hashes, or null when the run watches none (the agents' follow-up reads). */
export function emberSetOf(c: EmberComposition): EmberMatchSet | null {
  return EMBERS.get(c)?.watch.set ?? null;
}

/** Whether a follow-up value would identify a watched decoy. */
export function watchesEmber(c: EmberComposition, value: string): boolean {
  const set = emberSetOf(c);
  return set !== null && isWatchedValue(set, value);
}

/** EMBER_SET_MISMATCH (high, V-025) for the run's watch, by counts only; null when the Secret agrees. */
export function emberSetSignal(watch: Pick<EmberWatch, "mismatch">, account: string): SelfSignal | null {
  if (watch.mismatch === null) return null;
  return {
    code: "EMBER_SET_MISMATCH",
    account,
    facts: { extra: watch.mismatch.extra, missing: watch.mismatch.missing },
  };
}

// The preceding registration may still produce findings while its retirement is held at the signed ceiling.
function collectionEmbers(ctx: EmberStepContext, c: EmberComposition): EmberRegistry | null {
  const signed = ctx.run.config.policy.assets.embers;
  if (signed !== null || c.authority?.state.degraded !== null) return signed;
  const changes = c.authority.state.policy_changes["assets.embers"] ?? [];
  const previous = changes.filter((x) => x.class === "loud").at(-1);
  const value = EmberRegistry.safeParse(previous?.change.value);
  return value.success ? value.data : null;
}

export function startEmbers(ctx: EmberStepContext, c: EmberComposition, hubAccount: string): void {
  const signed = ctx.run.config.policy.assets.embers;
  const forCollection = collectionEmbers(ctx, c);
  const read = forCollection !== null || ctx.run.config.config.scan.profile === "full";
  const text = read ? readEmberSecret(ctx.run.paths.embersDir) : null;
  const watch = emberWatch(forCollection, text, c.keyed);
  EMBERS.set(c, {
    watch,
    secret: parseEmberDocument(text),
    // Keyed with the install's own key and the run id: which keys fall over the cap is unpredictable and moves daily.
    seed: c.keyed(`key-sweep\0${ctx.run.run_id}`),
    listings: new Map(),
    plans: new Map(),
    coverage: [],
  });
  if (signed !== null) {
    const signal = emberSetSignal(watch, hubAccount);
    if (signal !== null) c.signals.push(signal);
  }
}

export function emberScanOf(
  ctx: EmberStepContext,
  c: EmberComposition,
  evidence: readonly EvidenceRecord[],
): EmberScan | undefined {
  const run = EMBERS.get(c);
  const authority = c.authority?.state;
  if (!run || !authority?.install || authority.degraded !== null || ctx.run.config.config.scan.profile !== "full")
    return undefined;
  return scanEmbers({
    run: {
      run_id: ctx.run.run_id,
      instance_id: ctx.run.config.config.instance_id,
      generation: authority.install.generation,
    },
    account: authority.install.hub_account_id,
    signed: ctx.run.config.policy.assets.embers,
    secret: run.secret,
    watch: run.watch,
    evidence,
    keyed: c.keyed,
  });
}

export function listingSink(c: EmberComposition, account: string, sink: PageSink): PageSink {
  const run = EMBERS.get(c);
  if (run === undefined || !run.watch.keys) return sink;
  return (page) => {
    if (page.source.api === "iam:ListAccessKeys") {
      run.listings.set(account, [...(run.listings.get(account) ?? []), ...listedKeysOf(page.body)]);
    }
    return sink(page);
  };
}

// The account's IAM cell finished: its listing stands for the account unless the read failed outright. A listing cut
// short leaves keys out, and an ember key left out is `not_listed`, a gap, never observed.
export function settleListing(c: EmberComposition, account: string, receipt: CollectorReceipt): void {
  const run = EMBERS.get(c);
  if (run === undefined || !run.watch.keys) return;
  if (receipt.status === "FAILED") run.listings.delete(account);
  else if (!run.listings.has(account)) run.listings.set(account, []);
}

export function sweepPlanFor(c: EmberComposition, account: string): KeySweepPlan | undefined {
  const run = EMBERS.get(c);
  if (run === undefined || !run.watch.keys) return undefined;
  const have = run.plans.get(account);
  if (have !== undefined) return have;
  const listing = run.listings.get(account);
  if (listing === undefined) return undefined;
  const plan = planKeySweep(listing, run.seed);
  run.plans.set(account, plan);
  return plan;
}

export function noteSweep(
  ctx: EmberStepContext,
  c: EmberComposition,
  account: string,
  region: Region,
  swept: KeySweepOutcome | undefined,
): void {
  const run = EMBERS.get(c);
  if (run === undefined || run.watch.set === null || !run.watch.keys) return;
  const plan = run.plans.get(account);
  const keys =
    plan === undefined
      ? // No listing, no sweep: a `log` run does not dial IAM; a full run's IAM read failed.
        unsweptKeyCoverage(
          run.watch.set,
          profileReads(ctx.run.config.config.scan.profile, "iam") ? "ReadFailed" : "ByProfile",
        )
      : emberKeyCoverage(run.watch.set, plan, swept?.keys ?? []);
  run.coverage.push({ account, region, keys });
}

/**
 * The run's ember view for the rules (RuleCtx.embers), or undefined when the collect step never built a watch (V-045
 * then holds every check UNOBSERVED).
 */
export type EmberCtxView = NonNullable<RuleCtxData["embers"]>;
export function emberViewOf(
  c: EmberComposition,
  evidence: readonly EvidenceRecord[] = [],
  receipts: readonly CollectorReceipt[] = [],
): EmberCtxView | undefined {
  const run = EMBERS.get(c);
  if (run === undefined) return undefined;
  if (!run.watch.registered) return { key_coverage: [], state: [], state_read: true, state_gaps: [] };
  // Which accounts' IAM was read whole this run: an ember is judged missing only in one of those.
  const iam = { complete: new Set<string>(), read: new Set<string>() };
  const partial = new Set<string>();
  for (const r of receipts) {
    if (r.collector !== "iam") continue;
    iam.read.add(r.account);
    if (r.status !== "OK") partial.add(r.account);
  }
  for (const a of iam.read) if (!partial.has(a)) iam.complete.add(a);
  const states = c.diff === null ? null : emberStates(run.watch, evidence, c.diff.baselineByEid, c.diff.byEid, iam);
  return {
    key_coverage: run.coverage.map((cell) => ({
      account: cell.account,
      region: cell.region,
      keys: cell.keys.map((k) =>
        k.state === "observed"
          ? { h: k.h, state: "observed" as const }
          : {
              h: k.h,
              state: "unobserved" as const,
              reason: k.reason,
              ...(k.stop === undefined ? {} : { stop: k.stop }),
            },
      ),
    })),
    state: (states?.state ?? []).map((x) => ({
      ...x,
      ...(x.account === undefined
        ? {}
        : { account: x.account as NonNullable<EmberCtxView["state"][number]["account"]> }),
    })),
    // No diff: the state was not read at all, and every state check is UNOBSERVED.
    state_read: states !== null,
    state_gaps: (states?.gaps ?? []).map((g) => ({
      ...(g.account === undefined
        ? {}
        : { account: g.account as NonNullable<EmberCtxView["state"][number]["account"]> }),
    })),
  };
}

export function emberDecisions(c: EmberComposition, events: readonly EventRecord[], config: LoadedConfig) {
  const state = c.authority?.state;
  const controls = state?.witness_records;
  const signed = config.policy.assets.embers;
  if (
    !state ||
    state.degraded !== null ||
    !controls ||
    !signed ||
    (!controls.drills.length && !controls.exceptions.length)
  )
    return {};
  const registered = new Set(signed.embers.map((e) => e.h));
  return Object.fromEntries(
    events.flatMap((event) => {
      if (event.ember === undefined) return [];
      const observed = c.eventObservations?.get(event.tid);
      const actor = observed?.actor;
      const issuer = observed?.issuer;
      const principals = [
        actor !== undefined && c.keyed(actor) === event.principal.arn_h ? emberPrincipalHash(actor) : undefined,
        issuer !== undefined && c.keyed(issuer) === event.principal.session_issuer_h
          ? emberPrincipalHash(issuer)
          : undefined,
      ];
      const decisions = event.ember.flatMap((touch) => {
        if (!registered.has(touch.h)) return [];
        const label = emberDisposition(controls, touch, {
          time: event.time,
          source: event.event_source,
          name: event.event_name,
          principals,
        });
        return label === undefined ? [] : [[emberTouchKey(touch), label] as const];
      });
      return decisions.length === 0 ? [] : [[event.tid, Object.fromEntries(decisions)] as const];
    }),
  );
}
