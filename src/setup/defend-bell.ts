import type { FoldState } from "../authority/kernel/fold.js";
import type { BreakGlass } from "../authority/kernel/genesiscarry.js";
import { CONFIRM_COMMAND } from "../checks/words.js";
import { writerPending } from "../gate/codes.js";
import {
  DEFEND_CREATE_STACKS,
  defendCreateFailureWords,
  defendStackFailureWords,
  FAILED_CREATE,
} from "../gate/defend-create-failure.js";
import { DEFEND_PLAN_PREFIX, defendDeployRemedy } from "../gate/defend-deployment.js";
import { inRegion } from "../install/aws.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { readStack } from "../install/context.js";
import { clusterScopeRefusal } from "../install/defend-network.js";
import { type RemovalScope, removalArn } from "../install/removal-target.js";
import { installHosting } from "../verifier/inputs.js";
import { safeStackFailureReason } from "./gate-client.js";
import type { ReconcileAnswer } from "./refresh.js";
import { firstFailure, newStackEvents } from "./watch.js";

// A17, A17b and A17c after genesis (WIRING AUDIT; builder decisions).

export const DEFEND_BELL_ACTS = ["A17", "A17b", "A17c"] as const;
export type DefendBellAct = (typeof DEFEND_BELL_ACTS)[number];

export function isDefendBellAct(id: string): id is DefendBellAct {
  return (DEFEND_BELL_ACTS as readonly string[]).includes(id);
}

export const DEFEND_STACK = "wardensec-defend";
export const MEMBER_DEFEND_STACK = "wardensec-member-defend";
export const CLUSTER_STACK = "wardensec-cluster";
export const HUB_STACK = "wardensec-hub";
export const DEFEND_CLUSTER_PREFIX = "wardensec-defend-cluster-";

const SETTLED: ReadonlySet<string> = new Set(["CREATE_COMPLETE", "UPDATE_COMPLETE", "IMPORT_COMPLETE"]);
const CLUSTER_ARN =
  /^arn:aws(?:-[a-z]+)*:eks:([a-z]{2}(?:-[a-z]+)+-[0-9]):([0-9]{12}):cluster\/([A-Za-z0-9][A-Za-z0-9_-]{0,99})$/;
const SG = /^sg-[0-9a-f]{8,17}$/;

export interface BellStack {
  readonly status: string;
  readonly parameters: Readonly<Record<string, string>>;
  readonly failure?: string;
}

export async function readBellStack(
  aws: ReadOnlyAws,
  name: string,
  region: string,
  scope?: Omit<RemovalScope, "region">,
): Promise<BellStack | null> {
  const stack = await readStack(aws, name, region, scope === undefined ? undefined : { conclusive: true });
  if (
    stack !== null &&
    scope !== undefined &&
    (!removalArn(stack.id, name, { ...scope, region }) || stack.parameters.InstallId !== scope.install)
  )
    throw new Error("the stack does not belong to this install");
  if (stack === null || !FAILED_CREATE.has(stack.status)) return stack;
  const events = await newStackEvents(inRegion(aws, region), stack.id, new Set(), stack.createdAt).catch(() => []);
  const reason = safeStackFailureReason(firstFailure(events)?.reason ?? "").replace(/[\p{Cf}]/gu, "");
  return { ...stack, ...(reason === "" ? {} : { failure: reason }) };
}

export interface DefendBellPorts {
  /** `{op: "reconcile"}` on `wardensec-gate:live`. */
  ring(): Promise<ReconcileAnswer>;
  /** DescribeStacks with the operator's read session, in `region`; null when the stack does not exist. */
  stack(name: string, region: string): Promise<BellStack | null>;
  /** The wait's clock; real time when absent. */
  readonly clock?: { now(): number; sleep(ms: number): Promise<void> };
  /** Says a line while the walk waits, before the result's own lines. */
  readonly progress?: (line: string) => void;
}

/** How long the walk waits for the install service's own deploy (wardensec-defend took 7 minutes). */
export const BELL_WAIT_MS = 12 * 60_000;
export const BELL_POLL_MS = 5_000;

const REAL_CLOCK = { now: () => Date.now(), sleep: (ms: number) => new Promise<void>((r) => setTimeout(r, ms)) };

/** What the readback compares with, from the operator's own fold of the authority ledger. */
export interface DefendBellFacts {
  readonly hub_account: string;
  readonly home_region: string;
  readonly own_cluster_arn: string | null;
  /** The clusters in the effective Defend scope. */
  readonly clusters: readonly string[];
}

/** Setup can request a pager subscription when the first approver has a verified address. */
export const PAGER_WAITS_ON_A17 = `Run A17 next (Verifier and containment) with \`warden defend on\`. If the first approver receives an AWS pager confirmation mail, paste the unopened link into ${CONFIRM_COMMAND}. Check Health for the subscription status.`;

export const A17_SUBSCRIBES_PAGER =
  "A17 can request a pager subscription for the first approver. Check Health after setup to see whether it was confirmed.";

/** Stack readiness alone proves neither an SNS subscription nor mail delivery. */
export const A17_PAGER_NEXT = `  Pager subscription and mail delivery were not checked by this step. In the console, check Health for a confirmed pager subscription. If AWS sends a subscription-confirmation mail, paste its unopened link into ${CONFIRM_COMMAND}. A confirmed subscription does not prove mail delivery; check that the intended approver receives an alarm from the pager topic.`;

export const DEFEND_NOT_IN_EFFECT =
  "The ledger grants no authority to deploy Defend. A17 makes the first signature's choice effective with its readback; a defend.enable signed in the console takes effect after its wait.";

/**
 * The facts the readback needs, or the sentence saying why there are none. Genesis's hub facts when it carries them;
 * else the install's own (`installed`: this account and Region, and the cluster the gate stack names), since the
 * console's genesis carries none.
 */
export function defendBellFacts(
  state: Pick<FoldState, "defend" | "genesis">,
  installed: Omit<DefendBellFacts, "clusters"> | null = null,
  hosting: "eks" | "ecs" = "eks",
): DefendBellFacts | { why: string } {
  const on = state.defend?.on ?? null;
  if (on === null) return { why: DEFEND_NOT_IN_EFFECT };
  const { hasCluster } = installHosting(hosting);
  const why = clusterScopeRefusal(hasCluster, on.scope.clusters);
  if (why !== null) return { why };
  const signed = state.genesis?.hub ?? null;
  const hub =
    !hasCluster || signed === null
      ? installed
      : { hub_account: signed.account_id, home_region: signed.home_region, own_cluster_arn: signed.cluster_arn };
  if (hub === null)
    return {
      why: "Neither the first signature nor the install service's stack names the hub account, home Region and resident cluster to deploy Defend in.",
    };
  return {
    ...hub,
    clusters: [...new Set(on.scope.clusters)].sort(),
  };
}

export interface DefendBellResult {
  readonly ok: boolean;
  readonly lines: readonly string[];
  /** Each unmet need's reason, as data: the NOT YET lines' text without the display prefix. */
  readonly failing: readonly string[];
  /** A stack it read is mid-operation (*_IN_PROGRESS): CloudFormation is still deploying it. */
  readonly busy?: boolean;
  /** A stack it read does not exist yet. */
  readonly absent?: boolean;
  /** A stack whose first create failed: no ring or wait mends it. */
  readonly failedCreate?: {
    readonly stack: string;
    readonly region: string;
    readonly status: string;
    readonly failure?: string;
  };
}

/** The gate's answer to the ring, in its own closed codes. */
export function ringLines(a: ReconcileAnswer): string[] {
  if (!a.ok && a.late === true) {
    return [
      "The install service took longer to answer the ring than the connection held; it may still be applying. Its readback waits for it.",
    ];
  }
  if (!a.ok) {
    return [
      `The install service refused the ring: ${a.refusals.map((r) => r.code).join(", ") || "no reason given"}. Its readback follows.`,
    ];
  }
  const notices = a.notices.map((n) => n.code);
  return [
    `The install service's reconcile trigger ran${a.seq === null ? "" : ` (run ${a.seq})`}.${notices.length > 0 ? ` It noted ${notices.join(", ")}.` : ""}`,
  ];
}

const settled = (s: BellStack | null): boolean => s !== null && SETTLED.has(s.status);

export { FAILED_CREATE };

function failedCreateWords({
  stack: name,
  region,
  status,
  failure,
}: NonNullable<DefendBellResult["failedCreate"]>): string {
  const reason = failure ?? status;
  const stack = DEFEND_CREATE_STACKS.find((candidate) => candidate === name);
  if (stack !== undefined) return defendCreateFailureWords({ stack, reason });
  if (name.startsWith(DEFEND_CLUSTER_PREFIX)) return defendStackFailureWords(`${name} in ${region}`, reason);
  return `${name} is ${status}. See its AWS stack events.`;
}

const state = (name: string, s: BellStack | null): string =>
  s === null
    ? `${name} does not exist yet`
    : s.status === "UPDATE_ROLLBACK_COMPLETE"
      ? `${name}'s last update failed and was rolled back (${s.status})`
      : `${name} is ${s.status}`;

/** Reads back the act's own stacks. Pure over the port: no write. */
export async function readBack(
  act: DefendBellAct,
  facts: DefendBellFacts,
  stack: DefendBellPorts["stack"],
): Promise<DefendBellResult> {
  const lines: string[] = [];
  const failing: string[] = [];
  let ok = true;
  let busy = false;
  let absent = false;
  let failedCreate: DefendBellResult["failedCreate"];
  const read = async (name: string, region: string): Promise<BellStack | null | "unread"> => {
    try {
      const s = await stack(name, region);
      if (s === null) absent = true;
      else if (s.status.endsWith("_IN_PROGRESS")) busy = true;
      else if (FAILED_CREATE.has(s.status))
        failedCreate ??= {
          stack: name,
          region,
          status: s.status,
          ...(s.failure === undefined ? {} : { failure: s.failure }),
        };
      return s;
    } catch {
      return "unread";
    }
  };
  const need = (cond: boolean, good: string, bad: string) => {
    lines.push(cond ? `  ${good}` : `  NOT YET: ${bad}`);
    if (!cond) {
      ok = false;
      failing.push(bad);
    }
  };
  if (act === "A17") {
    const s = await read(DEFEND_STACK, facts.home_region);
    if (s === "unread") need(false, "", `${DEFEND_STACK} could not be read`);
    else need(settled(s), `${DEFEND_STACK} stands (${s?.status}).`, `${state(DEFEND_STACK, s)}.`);
    const h = await read(HUB_STACK, facts.home_region);
    if (h === "unread") need(false, "", `${HUB_STACK} could not be read`);
    else
      need(
        settled(h) && h?.parameters.DefendEnabled === "yes",
        `${HUB_STACK} admits the verifier to the state bucket (DefendEnabled yes).`,
        h !== null && !settled(h)
          ? `${state(HUB_STACK, h)}; verifier access is not ready until the hub update settles.`
          : `${HUB_STACK} does not admit the verifier to the state bucket yet (DefendEnabled ${h?.parameters.DefendEnabled ?? "(none)"}): until the install service's next ring does, every scheduled check is refused and the Defend alarms page.`,
      );
  } else if (act === "A17b") {
    const s = await read(MEMBER_DEFEND_STACK, facts.home_region);
    if (s === "unread") need(false, "", `${MEMBER_DEFEND_STACK} could not be read`);
    else
      need(
        settled(s) && s?.parameters.DefendEnabled === "yes",
        `${MEMBER_DEFEND_STACK} stands with DefendEnabled yes (${s?.status}).`,
        settled(s)
          ? `${MEMBER_DEFEND_STACK} carries DefendEnabled ${s?.parameters.DefendEnabled ?? "(none)"}.`
          : `${state(MEMBER_DEFEND_STACK, s)}.`,
      );
  } else {
    let resident = false;
    for (const arn of facts.clusters) {
      const m = CLUSTER_ARN.exec(arn);
      if (m === null) continue;
      if (arn === facts.own_cluster_arn) {
        resident = true;
        continue;
      }
      if (m[2] !== facts.hub_account) {
        lines.push(
          `  ${arn} is in another account: its Defend pieces are the organization administrator's to deploy, not this step's.`,
        );
        continue;
      }
      const name = `${DEFEND_CLUSTER_PREFIX}${m[3]}`;
      const s = await read(name, m[1] as string);
      if (s === "unread") need(false, "", `${name} in ${m[1]} could not be read`);
      else need(settled(s), `${name} stands in ${m[1]} (${s?.status}).`, `${state(name, s)} in ${m[1]}.`);
    }
    const c = await read(CLUSTER_STACK, facts.home_region);
    if (c === "unread") need(false, "", `${CLUSTER_STACK} could not be read`);
    else if (resident) {
      const sg = c?.parameters.VerifierSecurityGroupId ?? "";
      need(
        settled(c) && c?.parameters.DefendEnabled === "yes" && SG.test(sg),
        `${CLUSTER_STACK} carries DefendEnabled yes and the verifier's security group, so a later A05 keeps Defend's access entry.`,
        c === null
          ? `${CLUSTER_STACK} does not exist`
          : `${CLUSTER_STACK} carries DefendEnabled ${c.parameters.DefendEnabled ?? "(none)"}${SG.test(sg) ? "" : " and no verifier security group"} (${c.status}).`,
      );
    } else {
      lines.push(`  The resident cluster is not in Defend's scope, so ${CLUSTER_STACK} keeps DefendEnabled no.`);
    }
  }
  if (failedCreate !== undefined) {
    const why = failedCreateWords(failedCreate);
    return { ok: false, lines: [why], failing: [why], failedCreate };
  }
  return { ok, lines, failing, busy, absent };
}

/**
 * why the plan may not call A17b or A17c done. R3 reads only the stacks that exist, so the plan holds each act to
 * the stacks its own readback holds it to; null when they stand as it needs.
 */
export async function bellOwed(
  act: "A17b" | "A17c",
  facts: DefendBellFacts,
  stack: DefendBellPorts["stack"],
): Promise<string | null> {
  const r = await readBack(act, facts, stack);
  return r.ok
    ? null
    : r.failedCreate === undefined
      ? `Defend deployment is incomplete. ${r.failing.join(" ")}`
      : r.failing.join(" ");
}

/** One stack the bell asks the gate to stand up, and what the readback holds it to. */
export interface BellChange {
  readonly stack: string;
  readonly region: string;
  readonly holds: string;
}

/**
 * What ringing the bell for A17b or A17c asks the gate to stand up, from the facts alone: the stacks `readBack` then
 * holds the act to, in its order. Pure: nothing is read and nothing is rung.
 */
export function defendBellPlan(
  act: "A17b" | "A17c",
  facts: DefendBellFacts,
): { readonly changes: readonly BellChange[]; readonly lines: readonly string[] } {
  const changes: BellChange[] = [];
  const lines: string[] = [];
  const add = (c: BellChange): void => {
    changes.push(c);
    lines.push(`  ${c.stack} in ${c.region}, ${c.holds}`);
  };
  if (act === "A17b") {
    add({ stack: MEMBER_DEFEND_STACK, region: facts.home_region, holds: "with DefendEnabled yes" });
  } else {
    let resident = false;
    for (const arn of facts.clusters) {
      const m = CLUSTER_ARN.exec(arn);
      if (m === null) continue;
      if (arn === facts.own_cluster_arn) {
        resident = true;
        continue;
      }
      if (m[2] !== facts.hub_account) {
        lines.push(`  ${arn} is in another account: its Defend pieces are the organization administrator's to deploy.`);
        continue;
      }
      add({ stack: `${DEFEND_CLUSTER_PREFIX}${m[3]}`, region: m[1] as string, holds: "standing" });
    }
    if (resident) {
      add({
        stack: CLUSTER_STACK,
        region: facts.home_region,
        holds: "with DefendEnabled yes and the verifier's security group",
      });
    } else {
      lines.push(`  The resident cluster is not in Defend's scope, so ${CLUSTER_STACK} keeps DefendEnabled no.`);
    }
  }
  return {
    changes,
    lines: [
      `${act} rings the install service's reconcile trigger. The install service derives every value from its own reads and applies; ${act} then reads back:`,
      ...lines,
    ],
  };
}

async function admitsNext(facts: DefendBellFacts, stack: DefendBellPorts["stack"]): Promise<boolean> {
  try {
    const [d, h] = [await stack(DEFEND_STACK, facts.home_region), await stack(HUB_STACK, facts.home_region)];
    return settled(d) && settled(h) && h?.parameters.DefendEnabled !== "yes";
  } catch {
    return false;
  }
}

/**
 * Reads back, and while the act's stacks are mid-operation, or the ring got no answer in time and they are not there
 * yet, waits for them within BELL_WAIT_MS, saying so (the walk read a create in progress as a refusal).
 */
async function waitFor(
  act: DefendBellAct,
  facts: DefendBellFacts,
  ports: DefendBellPorts,
  late: boolean,
): Promise<DefendBellResult> {
  const clock = ports.clock ?? REAL_CLOCK;
  const until = clock.now() + BELL_WAIT_MS;
  let back = await readBack(act, facts, ports.stack);
  let said = false;
  // A late ring waits only for what is not there yet: a settled stack waiting on the next ring is not waited for.
  const waiting = (b: DefendBellResult) => b.busy === true || (late && b.absent === true);
  while (!back.ok && waiting(back) && clock.now() + BELL_POLL_MS <= until) {
    if (!said) {
      ports.progress?.(
        `${act}: the install service is still deploying (${back.lines.map((l) => l.trim()).join(" ")}). Waiting up to ${BELL_WAIT_MS / 60_000} minutes, reading back every ${BELL_POLL_MS / 1000} seconds.`,
      );
      said = true;
    }
    await clock.sleep(BELL_POLL_MS);
    back = await readBack(act, facts, ports.stack);
  }
  return back;
}

/** Rings the bell, then reads back. The ring's answer is printed; only the readback decides. */
export async function runDefendBell(
  act: DefendBellAct,
  facts: DefendBellFacts,
  ports: DefendBellPorts,
): Promise<DefendBellResult> {
  let late = false;
  let refusal: string | null = null;
  const ring = async (): Promise<string[]> => {
    try {
      const a = await ports.ring();
      late = late || (!a.ok && a.late === true);
      refusal = deploymentRefusal(a);
      return [...ringLines(a), ...(refusal === null ? [] : [refusal])];
    } catch {
      return ["The install service could not be reached to ring its reconcile trigger. Its readback follows."];
    }
  };
  const initial = await readBack(act, facts, ports.stack);
  if (initial.failedCreate !== undefined) return initial;
  const rang = await ring();
  let back = await bellReadback(act, facts, ports, late, refusal);
  if (back.failedCreate !== undefined || refusal !== null) return back;
  if (act === "A17" && !back.ok && (await admitsNext(facts, ports.stack))) {
    rang.push(...(await ring()));
    back = await bellReadback(act, facts, ports, late, refusal);
    if (back.failedCreate !== undefined || refusal !== null) return back;
  }
  const retry = act === "A17" ? "warden defend on" : "warden setup";
  return {
    ok: back.ok,
    failing: back.failing,
    lines: [
      "",
      ...rang,
      `${act} reads back:`,
      ...back.lines,
      ...(back.ok && act === "A17" ? [A17_PAGER_NEXT] : []),
      ...(back.ok
        ? []
        : [
            `Run \`${retry}\` again once the install service's journal shows why: the reconcile trigger is safe to ring again, and nothing is undone.`,
          ]),
    ],
  };
}

async function bellReadback(
  act: DefendBellAct,
  facts: DefendBellFacts,
  ports: DefendBellPorts,
  late: boolean,
  refusal: string | null,
): Promise<DefendBellResult> {
  if (refusal === null) return waitFor(act, facts, ports, late);
  const back = await readBack(act, facts, ports.stack);
  return back.failedCreate !== undefined
    ? back
    : { ...back, lines: [refusal, ...back.lines], failing: back.ok ? [] : [refusal, ...back.failing] };
}

function deploymentRefusal(answer: ReconcileAnswer | undefined): string | null {
  if (answer === undefined || (!answer.ok && answer.late === true)) return null;
  for (const issue of answer.ok ? answer.notices : answer.refusals) {
    const deployment = issue.detail?.startsWith(DEFEND_PLAN_PREFIX) === true;
    if (!deployment && (answer.ok || writerPending(issue.code))) continue;
    const detail = safeStackFailureReason(deployment ? issue.detail.slice(DEFEND_PLAN_PREFIX.length) : issue.detail);
    const reason = /^GATE_[A-Z_]+: /.test(detail) ? detail : `${issue.code}: ${detail}`;
    return `${reason}. ${defendDeployRemedy(detail)} Watch can continue.`;
  }
  return null;
}

/** The combined command waits for both stack readbacks after signing. */
export async function deployDefendStacks(
  facts: DefendBellFacts,
  ports: Omit<DefendBellPorts, "ring"> & {
    ring(): Promise<ReconcileAnswer | null>;
  },
): Promise<{ readonly ok: true } | { readonly ok: false; readonly why: string }> {
  const ids = ["A17", "A17b"] as const;
  const clock = ports.clock ?? REAL_CLOCK;
  const started = clock.now();
  let nextRingMs = 0;
  let rings = 0;
  const codes = new Set<string>();
  for (let slept = 0; ; slept += BELL_POLL_MS) {
    const [defend, executor] = await Promise.all(ids.map((id) => readBack(id, facts, ports.stack)));
    if (defend?.ok && executor?.ok) return { ok: true };
    // A failed first create never mends by ringing or waiting: name it at once.
    const failed = defend?.failedCreate ?? executor?.failedCreate;
    if (failed !== undefined) {
      return { ok: false, why: failedCreateWords(failed) };
    }
    const elapsed = Math.max(slept, clock.now() - started);
    const busy = defend?.busy || executor?.busy;
    // Allow an active CloudFormation operation to settle. Ring again only when AWS has stopped making progress.
    if (elapsed < 2 * BELL_WAIT_MS && !busy && elapsed >= nextRingMs && rings < 4) {
      const answer = await ports.ring().catch(() => undefined);
      if (answer === null) return { ok: false, why: "The signed Defend choice changed." };
      const refusal = deploymentRefusal(answer);
      if (refusal !== null) return { ok: false, why: refusal };
      for (const issue of (answer?.ok ? answer.notices : answer?.refusals) ?? []) codes.add(issue.code);
      rings += 1;
      nextRingMs = Math.max(slept, clock.now() - started) + 60_000;
    } else if (elapsed >= 2 * BELL_WAIT_MS || (!busy && rings === 4 && elapsed >= nextRingMs)) {
      const issues = [...codes];
      const detail = issues.length === 0 ? "" : ` Install service reported ${issues.join(", ")}.`;
      return { ok: false, why: `AWS did not finish deploying Defend. Check Install › Health.${detail}` };
    }
    await clock.sleep(BELL_POLL_MS);
  }
}

/** A17's deploy-assumer snapshot, in the form Settings › Defend reads ("arn unique_id" per line, by unique id). */
export function deployAssumerLines(snapshot: readonly BreakGlass[] | { readonly unread: string }): string[] {
  if ("unread" in snapshot) {
    return [
      "",
      `The deploy-assumer snapshot could not be read: ${snapshot.unread}. Defend protects no deploy assumer until an approver signs one in Settings › Defend.`,
    ];
  }
  return [
    "",
    "The deploy role and the roles that may use it, read now:",
    ...snapshot.map((a) => `  ${a.arn} ${a.unique_id}`),
    "Defend protects none of them until an approver signs this list: in the console, Settings › Defend, paste these lines into the deploy-role field and sign. A role that gains the deploy role later is a finding, never a protection.",
  ];
}

/** Instructions for any confirmation mail the approvers receive after A17b. */
export const CONFIRM_PROMPT: readonly string[] = [
  "",
  "Watch for an AWS confirmation mail for the confirm topic, which carries the four words. The first approver may receive a second AWS mail, for the pager topic, which carries Defend's results and Warden's alarms. Do not follow either link.",
  `Paste the links into \`${CONFIRM_COMMAND}\` with your AWS session. The command requests authenticated unsubscribe. Unsubscribe protection is not verified.`,
];
