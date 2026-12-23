// Forged events never drive a follow act.

import { actOnFiring } from "../../verifier/follow/act.js";
import { admitEvents, confirmFirings } from "../../verifier/follow/intake.js";
import { authenticEvent, type IntakeReject } from "../../verifier/intake/authentic.js";
import { indexHolds } from "../../verifier/intake/event-index.js";
import { envelope } from "../../verifier/intake/testing.js";
import {
  actor,
  caseOf,
  eventId,
  inventory,
  keyTarget,
  PLAIN_USER,
  userTarget,
} from "../../verifier/testing/case-input.js";
import { ACCOUNT, citedEvents, type DefendPlanScenario, indexed, JUDGED_MS } from "../defend-plan.js";
import {
  asUser,
  createdUser,
  followPorts,
  followStart,
  offspringEvent,
  signAndJudge,
  swarmCase,
  WAKE_MS,
} from "./defend-plan-swarm.js";

const MIN = 60_000;

export interface ForgedResult {
  readonly forged: number;
  readonly rejected: Readonly<Partial<Record<IntakeReject, number>>>;
  readonly indexed: number;
  readonly authentic: number;
  readonly copy: {
    readonly first: string;
    readonly provisional_items: readonly string[];
    readonly confirm: readonly { outcome: string; why?: string; items?: readonly string[] }[];
    readonly paused: boolean;
    readonly next: readonly string[];
  };
  readonly citation: {
    readonly tranche: string;
    readonly evidence: string;
    readonly caveats: readonly string[];
    readonly now: boolean;
  };
}

export const DEFEND_PLAN_FORGED: DefendPlanScenario<ForgedResult> = {
  id: "defend-plan-forged",
  name: "Forged events never reach a follow act",
  what: "Forged deliveries are refused at the intake; a tampered copy is contradicted by the index; a forged citation is held",
  async run() {
    const t = JUDGED_MS + 5 * MIN;
    const trigger = {
      eventID: eventId(9001),
      eventName: "CreateUser",
      eventTime: new Date(t).toISOString().replace(/\.\d{3}Z$/, "Z"),
      userIdentity: asUser("u01"),
      responseElements: createdUser("evil", 9),
    };
    const good = JSON.stringify(envelope({}, trigger));
    const forged = [
      JSON.stringify(envelope({ source: "custom.iam" }, trigger)),
      JSON.stringify(envelope({ "detail-type": "AWS API Call via CloudTrail " }, trigger)),
      JSON.stringify(envelope({ account: "999988887777" }, { ...trigger, recipientAccountId: "999988887777" })),
      JSON.stringify(envelope({}, { ...trigger, recipientAccountId: "999988887777" })),
      good.replace('"source":"aws.iam"', '"source":"aws.iam","source":"aws.iam"'),
      JSON.stringify(envelope({}, { ...trigger, requestParameters: { pad: "x".repeat(110 * 1024) } })),
    ];
    const intake = await indexed(forged, t + MIN);
    const authentic = forged.filter((b) => authenticEvent(b, { accounts: new Set([ACCOUNT]) }).ok).length;

    // The tampered copy: the real event is delivered and indexed; a copy naming a bystander reaches the follow path.
    const { c, inv } = swarmCase(2, 1);
    const { plan, hash } = await signAndJudge(c, inv);
    const real = offspringEvent(t, "CreateUser", asUser("u01"), createdUser("x9", 90));
    const index = await indexed([real.body], t + MIN);
    const copyBody = real.body.replace('user/x9"', 'user/alice"');
    const copy = authenticEvent(copyBody, { accounts: new Set([ACCOUNT]) });
    if (!copy.ok) throw new Error(copy.reason);
    const ports = followPorts(plan, () => plan.steps.length);
    let state = followStart(plan, hash);
    const a = admitEvents(state, [copy.event]);
    state = a.state;
    const acted = await actOnFiring(state, copy.event, ports, t + WAKE_MS);
    state = acted.state;
    const confirmed = await confirmFirings(
      state,
      { index: (f) => indexHolds(index.store, f, t, t + 2 * MIN), lookup: () => Promise.resolve("unread") },
      t + 2 * MIN,
    );
    const next = admitEvents(confirmed.state, [
      offspringEvent(t + 3 * MIN, "CreateUser", asUser("u02"), createdUser("x10", 91)).event,
    ]);

    // A citation the index never received.
    const forgedId = eventId(9999);
    const k0 = actor(
      "k0",
      "access_key",
      { kind: "iam.access_key", target: keyTarget("mallory", "k0") },
      {
        role_in_case: "origin",
        because: {
          statement_ids: ["s/forged"],
          events: [{ account: ACCOUNT, region: "us-east-1", event_id: forgedId }],
        },
      },
    );
    const cc = caseOf([k0]);
    const signed = await signAndJudge(
      cc,
      inventory({ users: { [String(userTarget("mallory").unique_id)]: PLAIN_USER } }),
      undefined,
      new Set([forgedId]),
    );
    const step = signed.plan.steps[0];
    const standing = await signed.index.standing(citedEvents(cc));
    return {
      forged: forged.length,
      rejected: intake.result.rejected,
      indexed: intake.result.indexed,
      authentic,
      copy: {
        first: a.decisions.map((d) => d.outcome).join(","),
        provisional_items: acted.result.items.map((i) => String(i.target.arn)),
        confirm: confirmed.decisions.map((d) =>
          d.outcome === "follow_contradicted"
            ? { outcome: d.outcome, why: d.why, items: d.items }
            : { outcome: d.outcome },
        ),
        paused: confirmed.state.paused,
        next: next.decisions.map((d) => d.outcome),
      },
      citation: {
        tranche: step?.tranche ?? "",
        evidence: step?.evidence ?? "",
        caveats: step?.caveats ?? [],
        now: standing.has(forgedId) || signed.decision.now_steps.includes(step?.n ?? -1),
      },
    };
  },
};
