import type { DaemonSetHealth } from "../model/daemonset-health.js";
// The assurance panel's facts, built by the run (wiring audit 2 D6). A null is carried as null: the row says "not read"
// and cannot depart. This file never states a live value it was not given.

import { type AssuranceKeeper, floorKey, liveAtFloor } from "../authority/kernel/assurance.js";
import { holdSeconds, lockSeconds } from "../authority/kernel/classes.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { POLICY_DEFAULTS } from "../authority/kernel/policykeys.js";
import { soloLockSeconds } from "../authority/kernel/solo.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { KEY_CLASSES, type KeyClass } from "../authority/kernel/webauthn.js";
import { operatorsView } from "../authority/project.js";
import { LICENCE_PLANS, type PostureFacts, parsePosture } from "./assurance.js";

/** What a run read of the account for the panel; every field null when it was not read. */
export interface LivePosture {
  readonly guard: { readonly live: "none" | "organisation" | null; readonly member_account: boolean } | null;
  readonly containment: "reassertion" | "organisation" | null;
  readonly defend_baseline_absent?: true | undefined;
  /** Identities besides the deploy role that can change Defend's verifier or signer, and the count when it was signed. */
  readonly defend_code: { readonly identities: number; readonly at_signed: number } | null;
  readonly records_locked: boolean | null;
  /** The install's signed audit-log choice and the cluster's setting now; both from one read, or null. */
  readonly audit_log: { readonly signed: "on" | "off"; readonly live: "on" | "off" } | null;
  readonly flow_logs?: "on" | "off" | undefined;
  readonly node_dedicated: boolean | null;
  readonly daemon_sets?: DaemonSetHealth;
  /** The separate Witness account's placement checks; null when not read. */
  readonly witness_checks_ok: boolean | null;
}

/** No run has read the account: every live row says "not read". */
export const NOTHING_LIVE: LivePosture = Object.freeze({
  guard: null,
  containment: null,
  defend_code: null,
  records_locked: null,
  audit_log: null,
  node_dedicated: null,
  witness_checks_ok: null,
});

const AWS_ASSIGNED = /\.(on\.aws|amazonaws\.com(\.cn)?|cloudfront\.net|awsapprunner\.com)$/;
const rank = (c: KeyClass): number => KEY_CLASSES.indexOf(c);
const weakest = (classes: readonly KeyClass[]): KeyClass | null =>
  classes.length === 0 ? null : classes.reduce((a, b) => (rank(b) < rank(a) ? b : a));
const hoursOf = (seconds: number): number => Math.ceil(seconds / 3600);

function policy(state: FoldState, key: string): Json {
  return (Object.hasOwn(state.policy, key) ? state.policy[key] : POLICY_DEFAULTS[key]) as Json;
}

function floorOf(state: FoldState, row: "authority" | "defend" | "defend_critical"): KeyClass {
  const v = policy(state, floorKey(row));
  return KEY_CLASSES.find((c) => c === v) ?? "synced";
}

function day(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

/**
 * The panel's facts from one authority fold and what the run read live, or null when the fold cannot speak: before
 * genesis, degraded, or with facts that do not parse.
 */
export function postureFactsOf(
  state: FoldState,
  o: {
    readonly live?: LivePosture;
    readonly licence?: (typeof LICENCE_PLANS)[number] | null;
    readonly hosting?: "ecs";
  } = {},
): PostureFacts | null {
  if (state.status !== "folded" || state.degraded !== null || state.install === null || state.genesis === null) {
    return null;
  }
  const live = o.live ?? NOTHING_LIVE;
  const operators = operatorsView(state);
  const keepers = operators
    .filter((k) => k.can_sign)
    .map((k) => {
      const liveCreds = k.credentials.filter((c) => c.state === "live");
      return {
        name: k.display,
        key_class: weakest(liveCreds.map((c) => c.key_class)) ?? ("synced" as KeyClass),
        keys: Math.max(1, liveCreds.length),
      };
    });
  const solo = keepers.length <= 1;
  const signedLocks = policy(state, "assurance.solo_locks");
  const lock = (row: Parameters<typeof lockSeconds>[0]): number =>
    solo ? soloLockSeconds(row, signedLocks) : lockSeconds(row, false);
  const critical = policy(state, "assurance.critical_hold");
  const criticalS =
    typeof critical === "number" && Number.isSafeInteger(critical) ? critical : holdSeconds("defend.act.critical");

  const applied = state.decisions.filter((d) => d.status === "applied");
  const newest = applied.reduce<number | null>((m, d) => Math.max(m ?? 0, d.effective_at ?? d.lm), null);

  const floors = {
    authority: floorOf(state, "authority"),
    defend: floorOf(state, "defend"),
    defend_critical: floorOf(state, "defend_critical"),
  };
  const roster: AssuranceKeeper[] = operators.map((k) => ({
    confirmed: k.state === "confirmed",
    live: k.credentials.filter((c) => c.state === "live").map((c) => c.key_class),
    frozen: k.credentials.filter((c) => c.state === "frozen").map((c) => c.key_class),
  }));
  const floorsUnmet = (Object.values(floors) as KeyClass[]).filter((f) => liveAtFloor(roster, f) === 0).length;

  const hub = state.install.hub_account_id;
  const bound = state.witness;
  const placement = bound === null ? "none" : bound.account_id === hub ? "this_account" : "separate_account";
  const org = (state.defend.on?.hold ?? []).some((h) => h.mode === "organisation");
  const channels = state.witness_records.channels;
  const path = policy(state, "assurance.second_path") === "terminal" ? "terminal_hardware" : "email";
  const host = state.genesis.signing_rp_id;

  const flowLogs = state.install_records.params.find((p) => p.stack === "hub" && p.name === "FlowLogsSensor")?.shown;
  const facts = {
    signed_on: newest === null ? null : day(newest),
    keepers,
    keepers_at_signed: keepers.length,
    key_class_at_signed: weakest(keepers.map((k) => k.key_class)),
    locks: {
      quiet_h: hoursOf(lock("quiet")),
      access_h: hoursOf(lock("access")),
      defend_h: hoursOf(lock("defend.settings")),
      orders_h: hoursOf(lock("defend.order")),
      trust_h: hoursOf(lock("root.long")),
      critical_min: Math.ceil(criticalS / 60),
      revert_min: Math.ceil(holdSeconds("defend.act.early_revert") / 60),
    },
    confirmation: { signed: path, live: path },
    floors,
    floors_unmet: floorsUnmet,
    witness: { signed: placement, live: placement, checks_ok: live.witness_checks_ok },
    guard: {
      signed: org ? "organisation" : "none",
      live: live.guard?.live ?? null,
      // A signed organization hold requires a real comparison even in a member account.
      member_account: org && live.guard?.live === null ? null : (live.guard?.member_account ?? null),
    },
    containment: { signed: org ? "organisation" : "reassertion", live: live.containment },
    defend_code: live.defend_code,
    ...(live.defend_code === null && live.defend_baseline_absent && !state.genesis.defend_deployment?.facts
      ? { defend_baseline_absent: true as const }
      : {}),
    records: { locked: live.records_locked },
    channels:
      channels === null
        ? null
        : {
            email: channels.filter((c) => c.kind === "email").length,
            other: channels.filter((c) => c.kind !== "email").length,
            at_signed: channels.length,
          },
    signing: { kind: AWS_ASSIGNED.test(host) ? "aws_assigned" : "own_domain", host },
    audit_log: live.audit_log,
    ...(flowLogs === "on" || flowLogs === "off"
      ? { flow_logs: { signed: flowLogs, live: live.flow_logs ?? null } }
      : {}),
    licence: o.licence ?? null,
    node: { signed_dedicated: null, live_dedicated: live.node_dedicated },
    installer_mfa: "identity_provider",
    // Said only for ECS: an EKS install's facts are the bytes they were before hosting was a fact.
    ...(o.hosting === "ecs" ? { hosting: "ecs" } : {}),
  };
  return parsePosture(facts);
}

/** The licence plan token a fold's licence status names, or null when it names none this panel knows. */
export function licenceOf(status: FoldState["license"]): (typeof LICENCE_PLANS)[number] | null {
  if (status.state === "unlicensed") return "none";
  if (status.state !== "valid" && status.state !== "expiring") return null;
  const plan = status.license?.plan;
  return (LICENCE_PLANS as readonly (string | undefined)[]).includes(plan)
    ? (plan as (typeof LICENCE_PLANS)[number])
    : null;
}
