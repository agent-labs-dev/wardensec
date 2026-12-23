// Attacker churn between the signature and the write. Replayed with the same changes made by a principal outside the
// case, the class rises and the recreation refuses.

import { defendConfig } from "../../authority/kernel/defend-on.js";
import { signedDeployAssumers } from "../../authority/kernel/kinds/defend.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { DefendActor } from "../../defend/case-input.js";
import { estate, foldNow } from "../../testing/defend-authority.js";
import { buildProtectedSet, judgeProtection, type ProtectedSources } from "../../verifier/judge/protect.js";
import {
  type DeployRoleView,
  deployAssumerSnapshot,
  deployAssumers,
  type RoleView,
  unsignedDeployAssumers,
} from "../../verifier/judge/protected.js";
import type { PlanChurnWhat } from "../../verifier/parse.js";
import {
  type ChangeActor,
  type ChurnChange,
  type ChurnEventRef,
  type ChurnSources,
  churnPage,
  churnPorts,
  lineageOf,
  protectedNowOf,
} from "../../verifier/plan/churn.js";
import type { ResponsePlan, Step } from "../../verifier/plan/records.js";
import { terminalNotice } from "../../verifier/plan/terminal.js";
import {
  ACCOUNT,
  actor,
  caseOf,
  eventId,
  instanceTarget,
  inventory,
  keyTarget,
  NO_CONSUMERS,
  PLAIN_USER,
  roleTarget,
  T0,
  userTarget,
} from "../../verifier/testing/case-input.js";
import { ActWorld, type DefendPlanScenario, stepOutcomes } from "../defend-plan.js";
import { CALL_MS, signAndJudge } from "./defend-plan-swarm.js";

export interface ChurnMove {
  readonly step: number;
  readonly state: string;
  readonly outcome: string;
  readonly in_place: boolean;
  readonly churn: readonly PlanChurnWhat[];
  /** The steps PLAN_ATTACKER_CHURN was raised for while this move's step ran. */
  readonly findings: readonly number[];
  readonly page: string;
  readonly words: readonly string[];
}

export interface ChurnResult {
  readonly moves: {
    readonly passrole: ChurnMove;
    readonly autoscaling: ChurnMove;
    readonly offspring: ChurnMove;
    readonly recreated: ChurnMove;
  };
  readonly passrole: {
    readonly live_reading_protects: boolean;
    readonly signed_protects: boolean;
    readonly page: string;
  };
  readonly offspring: { readonly name: string; readonly squat_if_not_offspring: string | null };
  readonly outside: { readonly autoscaling: string; readonly recreated: string; readonly findings: readonly number[] };
}

const T0_MS = Date.parse(T0);
const MIN = 60_000;
const DEPLOY: DeployRoleView = { arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`, trust: { Statement: [] } };
const passRole: Json = { Statement: [{ Effect: "Allow", Action: "iam:PassRole", Resource: DEPLOY.arn }] };
const CI = roleTarget("ci");
const OPS = roleTarget("ops");
const CACHE = "wardensec-cache-1";
const INSTANCE = "i-0123456789abcdef0";
const KEY = keyTarget("mallory", "k0");

const ev = (n: number): ChurnEventRef => ({ account: ACCOUNT, region: "us-east-1", event_id: eventId(n) });
const PLANTED = ev(901);
const ATTACHED = ev(902);
const RECREATED = ev(903);
const ATTACKER: ChangeActor = { access_key_id: String(KEY.key_id), principal_id: String(KEY.unique_id) };
const OUTSIDER: ChangeActor = {
  principal_id: "AROAPLATFORMTEAM0001:alice",
  arn: `arn:aws:sts::${ACCOUNT}:assumed-role/platform/alice`,
};

const cite = (n: number): Pick<DefendActor, "because"> => ({
  because: {
    statement_ids: [`s/c${n}` as DefendActor["because"]["statement_ids"][number]],
    events: [{ account: ACCOUNT, region: "us-east-1", event_id: eventId(800 + n) }],
  },
});
const made = (minutes: number) => ({
  facts: {
    created_by: "a/k0" as never,
    created_at: new Date(T0_MS + minutes * MIN).toISOString().replace(/\.\d{3}Z$/, "Z"),
  },
});

function theCase() {
  const c = caseOf([
    actor("k0", "access_key", { kind: "iam.access_key", target: KEY }, { role_in_case: "origin", ...cite(1) }),
    actor("ops", "principal", { kind: "iam.role", target: OPS }, cite(2)),
    actor(
      "web",
      "workload",
      { kind: "ec2.instance", target: instanceTarget(INSTANCE), vpc_id: "vpc-0123abcd", role: null },
      cite(3),
    ),
    actor("cache", "principal", { kind: "iam.user", target: userTarget(CACHE) }, { ...made(4), ...cite(4) }),
    actor("ua", "principal", { kind: "iam.user", target: userTarget("ua") }, { ...made(5), ...cite(5) }),
  ]);
  const inv = inventory({
    users: Object.fromEntries(["mallory", CACHE, "ua"].map((u) => [String(userTarget(u).unique_id), PLAIN_USER])),
    roles: { [String(OPS.unique_id)]: NO_CONSUMERS },
    instances: { [INSTANCE]: { cluster_node: false, node_may_be_reclaimed: false } },
  });
  return { c, inv };
}

/** The signed protected sets: genesis's Defend choice, folded by the real kernel, with its deploy-assumer snapshot. */
function signedSets(): ProtectedSources {
  const roles: RoleView[] = [{ arn: String(CI.arn), unique_id: String(CI.unique_id), policies: [passRole] }];
  const { L } = estate(true, { deploy_assumers: deployAssumerSnapshot(DEPLOY, roles) as unknown as Json });
  const cfg = defendConfig(foldNow(L));
  if (cfg === null) throw new Error("Defend is not on");
  return {
    wardensec: [],
    deploy: [],
    installer: [],
    customer: [...cfg.protected],
    breakglass: cfg.breakglass.map((b) => b.unique_id),
    deploy_assumers: (signedDeployAssumers(cfg) ?? []).map((a) => a.unique_id),
    instances: [],
    buckets: [],
    k8s_uids: [],
  };
}

/** The live IAM after the attacker's moves: the taken-over role now carries the planted grant. */
const LIVE_ROLES: readonly RoleView[] = [
  { arn: String(CI.arn), unique_id: String(CI.unique_id), policies: [passRole] },
  { arn: String(OPS.arn), unique_id: String(OPS.unique_id), policies: [passRole] },
];

function sources(c: ReturnType<typeof theCase>["c"], sets: ProtectedSources, who: ChangeActor): ChurnSources {
  const lineage = lineageOf(c);
  const by = new Map<string, ChangeActor>([
    [PLANTED.event_id, ATTACKER],
    [ATTACHED.event_id, who],
    [RECREATED.event_id, who],
  ]);
  const signedAssumers = sets.deploy_assumers.map((id) => ({ arn: "", unique_id: id }));
  return {
    lineage: () => Promise.resolve(lineage),
    signedAtSigning: () => Promise.resolve(sets),
    signedNow: () => Promise.resolve(sets),
    classChanges: (_h, step) =>
      Promise.resolve(
        step.target.type === "ec2.instance"
          ? [{ what: "node_may_be_reclaimed" as const, at_ms: T0_MS + 20 * MIN, event: ATTACHED }]
          : [],
      ),
    unsignedProtection: (_h, step) =>
      Promise.resolve(
        step.target.type === "iam.role" &&
          unsignedDeployAssumers(DEPLOY, LIVE_ROLES, signedAssumers).includes(String(step.target.unique_id))
          ? [{ what: "deploy_assumer_unsigned" as const, at_ms: T0_MS + 18 * MIN, event: PLANTED }]
          : [],
      ),
    recreation: () => Promise.resolve({ at_ms: T0_MS + 22 * MIN, event: RECREATED }),
    markerKeys: () => Promise.resolve([]),
    attribute: (e) => Promise.resolve(by.get(e.event_id) ?? null),
  };
}

const isUser = (s: Step, name: string): boolean =>
  s.target.type === "iam.user" && String(s.target.arn).endsWith(`/${name}`);

async function replay(who: ChangeActor) {
  const { c, inv } = theCase();
  const { plan, hash, decision } = await signAndJudge(c, inv);
  const sets = signedSets();
  const ua = plan.steps.find((s) => isUser(s, "ua"));
  const world = new ActWorld(CALL_MS);
  const findings: { n: number; changes: readonly ChurnChange[] }[] = [];
  const ports = churnPorts(sources(c, sets, who));
  const { report, entries } = await world.execute(plan, hash, decision.now_steps, decision.apply_ms, undefined, {
    ...ports,
    // The attacker deleted its user and recreated it under the same name: a new identity reads live.
    identity: (_h, step) => Promise.resolve(step.n === ua?.n ? "AIDARECREATEDUA00001" : step.binding.target_identity),
    attackerChurn: (_h, step, changes) => {
      findings.push({ n: step.n, changes });
      return Promise.resolve();
    },
  });
  return { plan, hash, decision, world, report, entries, findings, sets };
}

function move(r: Awaited<ReturnType<typeof replay>>, step: Step | undefined): ChurnMove {
  if (step === undefined) throw new Error("the plan has no step for this move");
  const end = stepOutcomes(r.entries).get(step.n);
  const raised = r.findings.filter((f) => f.n === step.n);
  const notice = terminalNotice({ plan: r.plan, plan_hash: r.hash, entries: r.entries, signed: true, now: r.world.t });
  return {
    step: step.n,
    state: r.report.state,
    outcome: String(end?.outcome ?? "none"),
    in_place: r.world.stepHeld(step),
    churn: (Array.isArray(end?.churn) ? end.churn : []) as PlanChurnWhat[],
    findings: raised.map((f) => f.n),
    page: raised[0] === undefined ? "" : churnPage(r.hash, step, raised[0].changes),
    words: (notice?.lines ?? []).filter((l) => l.startsWith(`(${step.n})`)),
  };
}

function steps(plan: ResponsePlan) {
  return {
    ops: plan.steps.find((s) => s.target.type === "iam.role" && s.target.unique_id === OPS.unique_id),
    web: plan.steps.find((s) => s.target.type === "ec2.instance"),
    cache: plan.steps.find((s) => isUser(s, CACHE)),
    ua: plan.steps.find((s) => isUser(s, "ua")),
  };
}

export const DEFEND_CHURN: DefendPlanScenario<ChurnResult> = {
  id: "defend-churn",
  name: "Attacker churn between the signature and the write",
  what: "A planted deploy-role grant, Auto Scaling membership, a wardensec-named offspring and a self-recreated user are contained as signed, each with PLAN_ATTACKER_CHURN",
  async run() {
    const r = await replay(ATTACKER);
    const s = steps(r.plan);
    const passrole = move(r, s.ops);
    const opsTarget = s.ops?.target ?? OPS;
    const outside = await replay(OUTSIDER);
    const o = steps(outside.plan);
    const ends = stepOutcomes(outside.entries);
    return {
      moves: { passrole, autoscaling: move(r, s.web), offspring: move(r, s.cache), recreated: move(r, s.ua) },
      passrole: {
        live_reading_protects: deployAssumers(DEPLOY, LIVE_ROLES).includes(String(OPS.unique_id)),
        signed_protects: protectedNowOf(opsTarget, r.sets, r.sets) !== null,
        page: passrole.page,
      },
      offspring: {
        name: CACHE,
        squat_if_not_offspring: judgeProtection(userTarget(CACHE), buildProtectedSet(r.sets), {}),
      },
      outside: {
        autoscaling: String(ends.get(o.web?.n ?? -1)?.outcome ?? "none"),
        recreated: String(ends.get(o.ua?.n ?? -1)?.outcome ?? "none"),
        findings: outside.findings.filter((f) => f.n === o.web?.n || f.n === o.ua?.n).map((f) => f.n),
      },
    };
  },
};
