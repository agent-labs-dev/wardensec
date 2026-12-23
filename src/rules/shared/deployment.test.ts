import { describe, expect, it } from "vitest";
import type { EventRecord } from "../../model/index.js";
import { roleKey } from "../../normalise/lineage.js";
import {
  admin,
  at,
  cfn,
  DEPLOY_H,
  direct,
  GATE_H,
  gate,
  INSTALLER_H,
  installer,
  keyed,
  OTHER_ROLE_NAME_H,
  renew,
  SELF_DEPLOY,
  stackBuild,
  windowClose,
  windowOpen,
} from "../__fixtures__/deployment.js";
import { ACCOUNT, OTHER_ACCOUNT } from "../__fixtures__/estate.js";
import { deployIdentityOf, deploymentCalls } from "./deployment.js";

// What proves the install's own deployment: CloudFormation's attestation inside a bounded window. Each
// clause both ways. A call made before the install's first signature is history by its time, never deployment.

const RUN = {
  hub_account: ACCOUNT,
  self_deploy: SELF_DEPLOY,
  self_principals_h: [GATE_H],
  self_setup_h: [DEPLOY_H, INSTALLER_H],
};
const END = at(-15);

function proven(events: readonly EventRecord[], run: Parameters<typeof deployIdentityOf>[0] = RUN, end = END) {
  const set = deploymentCalls(events, deployIdentityOf(run), end);
  return events.map((e) => set.has(e.tid));
}
const all = (xs: boolean[]) => xs.every((x) => x);
const none = (xs: boolean[]) => xs.every((x) => !x);

describe("the install's own deployment", () => {
  const v2Arn = keyed(`arn:aws:iam::${ACCOUNT}:role/Wardensec-DeployV2`);
  const v2Name = keyed(roleKey(ACCOUNT, "Wardensec-DeployV2"));
  const v2Run = { ...RUN, self_deploy: { ...SELF_DEPLOY, role_h: v2Arn, name_h: v2Name } };
  const v2Target = (e: EventRecord): EventRecord => ({ ...e, lineage: { role_h: v2Name } });
  const v2Session = (e: EventRecord): EventRecord => ({
    ...e,
    principal: { ...e.principal, session_issuer_h: v2Arn },
  });

  it("proves an authorized v2 window and judges unauthorized v2 attachments and direct session use", () => {
    const open = windowOpen(-120).map(v2Target);
    const close = windowClose(-110).map(v2Target);
    const work = stackBuild(-118).map(v2Session);
    const unauthorized = v2Target(
      admin({
        name: "AttachRolePolicy",
        min: -119,
        request: { policyArn: "res-9101" },
      }),
    );
    expect(all(proven([...open, ...work, ...close], v2Run))).toBe(true);
    expect(none(proven([...open, ...work, unauthorized, ...close], v2Run))).toBe(true);
    const borrowed = v2Session(direct({ name: "CreateUser", min: -118 }));
    expect(none(proven([...open, borrowed, ...close], v2Run))).toBe(true);
  });

  it("does not close or attest a legacy window using v2 events", () => {
    const v2Close = windowClose(-110).map(v2Target);
    const mixed = [...windowOpen(-120), ...v2Close];
    expect(none(proven(mixed))).toBe(true);

    const held = [...windowOpen(-120), renew(-101), ...windowClose(-80)];
    const v2Work = stackBuild(-99).map(v2Session);
    expect(none(proven([...held, ...v2Work]))).toBe(true);
  });

  it("requires a window even for CloudFormation acting as the deploy role", () => {
    expect(none(proven(stackBuild(-200)))).toBe(true);
    expect(none(proven(stackBuild(-200, direct)))).toBe(true);
  });

  it("is the gate's window on the deploy role, closed again and used by nobody but CloudFormation", () => {
    const events = [...windowOpen(-120), ...stackBuild(-118), ...windowClose(-110)];
    expect(all(proven(events))).toBe(true);
    // Neither a short lease nor an eventual close proves the deployment.
    const empty = [...windowOpen(-60), ...windowClose(-59)];
    expect(none(proven(empty))).toBe(true);
    for (const outside of [-61, -58]) {
      const unrelated = cfn({ name: "CreateRole", min: outside });
      expect(none(proven([...empty, unrelated]).slice(0, empty.length))).toBe(true);
    }
    const failed = cfn({ name: "CreateRole", min: -59.2, error: "AccessDenied" });
    expect(none(proven([...empty, failed]).slice(0, empty.length))).toBe(true);
  });

  it("does not include writes outside an approved grant or after an unauthorized role pass", () => {
    const open = windowOpen(-100);
    const close = windowClose(-90);
    const during = stackBuild(-98);
    const outside = [...stackBuild(-110), ...stackBuild(-80)];
    const events = [...outside, ...open, ...during, ...close];
    expect(proven(events)).toEqual(events.map((e) => !outside.includes(e)));
    const pass = admin({
      name: "UpdateStack",
      source: "cloudformation.amazonaws.com",
      min: -99,
      request: { roleARN_h: DEPLOY_H },
    });
    expect(none(proven([...events, pass]))).toBe(true);
    expect(none(proven([...open.slice(1), ...during, ...close]))).toBe(true);
  });

  it("keeps entries on unenrolled clusters out of the deployment evidence used by cases", () => {
    const stack = keyed("us-east-1 wardensec-cluster");
    const cluster = keyed("cluster");
    const tag = windowOpen(-100).map((e) =>
      e.event_name === "TagRole" ? { ...e, request: { ...e.request, "deployWindow.stack_h.0": stack } } : e,
    );
    const entry = cfn({
      source: "eks.amazonaws.com",
      name: "CreateAccessEntry",
      min: -98,
      request: {
        "accessEntry.stack_h": stack,
        "accessEntry.cluster_h": cluster,
        "accessEntry.exactPair": true,
      },
    });
    const events = [...tag, entry, ...windowClose(-90)];
    expect(none(proven(events))).toBe(true);
    expect(all(proven(events, { ...RUN, self_access_clusters: [{ region: entry.region, name_h: cluster }] }))).toBe(
      true,
    );
    expect(
      none(proven(events, { ...RUN, self_access_clusters: [{ region: entry.region, name_h: keyed("other") }] })),
    ).toBe(true);
  });

  it("is not a window in which the deploy role was used directly", () => {
    const events = [...windowOpen(-120), direct({ name: "CreateUser", min: -118 }), ...windowClose(-110)];
    expect(none(proven(events))).toBe(true);
  });

  it("proves an active deployment only through a read ending before the lease expires", () => {
    const open = windowOpen(-30);
    const active = [...open, ...stackBuild(-28)];
    expect(all(proven(active))).toBe(true);
    expect(none(proven(open))).toBe(true);
    expect(none(proven([...open, cfn({ name: "CreateRole", min: -28, error: "AccessDenied" })]))).toBe(true);
    expect(none(proven([...open, { ...cfn({ name: "GetRole", min: -28 }), read_only: true }]))).toBe(true);
    expect(none(proven([...open, ...stackBuild(-14)]))).toBe(true);
    expect(none(proven([...active, direct({ name: "CreateUser", min: -15 })]))).toBe(true);
    expect(none(proven(active, RUN, at(-10)))).toBe(true);
    expect(none(proven(active, RUN, at(-9)))).toBe(true);
    // A renewal advances the deadline, but it cannot attest a gap in work.
    const renewed = [...windowOpen(-60), ...stackBuild(-58), renew(-44), renew(-28)];
    expect(none(proven(renewed))).toBe(true);
    expect(all(proven([...renewed, ...stackBuild(-41), ...stackBuild(-22)]))).toBe(true);
  });

  it("proves a single handoff through the original lease or the sweep's first detach, whichever comes first", () => {
    const open = windowOpen(-60);
    const tag = renew(-52);
    const handoff = { ...tag, request: { ...tag.request, "deployWindow.expires": Date.parse(at(-50.5)) } };
    const active = [...open, ...stackBuild(-58), handoff, ...stackBuild(-48)];
    const sweep = [...windowClose(-45).slice(1), ...windowClose(-44).slice(0, 1)];
    expect(all(proven(active, RUN, at(-46)))).toBe(true);
    expect(none(proven(active, RUN, at(-40)))).toBe(true);
    expect(all(proven([...active, ...sweep]))).toBe(true);
    for (const min of [-44.9, -44.5]) {
      const late = cfn({ name: "CreateRole", min });
      expect(proven([...active, ...sweep, late]).at(-1)).toBe(false);
    }
    const delayed = [...windowClose(-36).slice(1), ...windowClose(-35).slice(0, 1)];
    const late = cfn({ name: "CreateRole", min: -40 });
    expect(proven([...active, ...delayed, late])).toEqual([
      ...active.map(() => true),
      ...delayed.map(() => true),
      false,
    ]);
  });

  it("requires a single bare lease shortening after the first grant and before any removal", () => {
    const open = windowOpen(-60);
    const tag = renew(-52);
    const short = { ...tag.request, "deployWindow.expires": Date.parse(at(-50)) };
    const active = [...open, ...stackBuild(-58)];
    const handoff = { ...tag, request: short };
    expect(all(proven([...active, handoff], RUN, at(-45)))).toBe(true);
    for (const invalid of [
      { ...handoff, time: at(-52 - 1 / 60) },
      { ...handoff, time: at(-50) },
      { ...tag, request: { ...short, "deployWindow.journalPhase": true } },
      { ...tag, request: { ...short, "deployWindow.keys": 2, "deployWindow.key_h.1": keyed("other") } },
      { ...tag, time: at(-59.95), request: { ...short, "deployWindow.expires": Date.parse(at(-58.5)) } },
    ])
      expect(none(proven([...active, invalid], RUN, at(-45)))).toBe(true);
    const detach = windowClose(-54, gate, 1).slice(1);
    expect(none(proven([...active, ...detach, handoff], RUN, at(-45)))).toBe(true);
  });

  it("a late re-tag cannot move the deadline or substitute for a missing detach", () => {
    const open = windowOpen(-30);
    const work = stackBuild(-28);
    const phase = { ...renew(-22), request: { ...open[0]?.request, "deployWindow.journalPhase": true } };
    const active = [...open, ...work, phase];
    expect(all(proven(active))).toBe(true);
    expect(none(proven(active, RUN, at(-10)))).toBe(true);
    expect(none(proven([...active, ...windowClose(-20, gate, 1)]))).toBe(true);
    expect(none(proven([...active, ...windowClose(-20, gate, 1).slice(1)], RUN, at(-9)))).toBe(true);
    const bad = { ...phase, request: { ...phase.request, "deployWindow.expires": Date.parse(at(-2)) } };
    expect(none(proven([...open, ...work, bad]))).toBe(true);
  });

  it("is not a window left open past the lease's life while CloudFormation keeps working; one renewed and closed is", () => {
    const work = Array.from({ length: 6 }, (_, i) =>
      cfn({ name: "PutMetricAlarm", source: "monitoring.amazonaws.com", min: -118 + 18 * i }),
    );
    const open = [...windowOpen(-120), ...work];
    expect(proven(open).slice(0, 7)).toEqual(Array(7).fill(false));
    const renewals = Array.from({ length: 6 }, (_, i) => renew(-117 + 18 * i));
    const closed = [...open, ...renewals, ...windowClose(-17)];
    expect(all(proven(closed))).toBe(true);
  });

  it("is not the gate's write naming another role, a refused window call, or the same window by another principal", () => {
    const other = [gate({ name: "AttachRolePolicy", min: -100, roleName_h: OTHER_ROLE_NAME_H }), ...windowClose(-99)];
    expect(proven(other)[0]).toBe(false);
    const refused = gate({
      name: "AttachRolePolicy",
      min: -100,
      roleName_h: SELF_DEPLOY.name_h,
      error: "AccessDenied",
    });
    expect(proven([refused, ...windowClose(-99)])[0]).toBe(false);
    expect(none(proven([...windowOpen(-120, admin), ...windowClose(-110, admin)]))).toBe(true);
  });

  it("is not an attach or detach of a policy AWS owns, even inside a window that is otherwise the install's own", () => {
    const managed = { policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" };
    const grant = gate({ name: "AttachRolePolicy", min: -119, roleName_h: SELF_DEPLOY.name_h, request: managed });
    const ungrant = gate({ name: "DetachRolePolicy", min: -109, roleName_h: SELF_DEPLOY.name_h, request: managed });
    const events = [...windowOpen(-120), grant, ...stackBuild(-118), ungrant, ...windowClose(-110)];
    const set = deploymentCalls(events, deployIdentityOf(RUN), END);
    expect([set.has(grant.tid), set.has(ungrant.tid)]).toEqual([false, false]);
    expect(set.size === 0).toBe(true);
  });

  it("is no call of the install's own roles for being made before genesis: a genesis on the run proves nothing", () => {
    const write = (min: number) => gate({ name: "AttachRolePolicy", min, roleName_h: OTHER_ROLE_NAME_H });
    const run = { ...RUN, genesis_at: at(-90) };
    expect(proven([write(-100), write(-80)], run)).toEqual([false, false]);
    expect(proven([direct({ name: "CreateRole", min: -100 })], run)).toEqual([false]);
    expect(proven([admin({ name: "CreateRole", min: -100 })], run)).toEqual([false]);
  });

  it("is not a window that detached only some of what it attached", () => {
    const events = [...windowOpen(-120), ...stackBuild(-118), ...windowClose(-110, gate, 1)];
    expect(proven(events).slice(0, 7)).toEqual(Array(7).fill(false));
    expect(all(proven([...windowOpen(-120), ...stackBuild(-118), ...windowClose(-110, gate, 6)]))).toBe(true);
  });

  it("keeps a window in which a service acted for the deploy role's session; a call of the session's own breaks it", () => {
    const forwarded = direct({
      name: "GenerateDataKey",
      source: "kms.amazonaws.com",
      min: -117,
      via: "secretsmanager.amazonaws.com",
    });
    expect(all(proven([...windowOpen(-120), ...stackBuild(-118), ...windowClose(-110)]))).toBe(true);
    const kept = proven([...windowOpen(-120), forwarded, ...stackBuild(-118), ...windowClose(-110)]);
    expect([...kept.slice(0, 7), ...kept.slice(-7)]).toEqual(Array(14).fill(true));
    const own = direct({ name: "GenerateDataKey", source: "kms.amazonaws.com", min: -117 });
    const broken = proven([...windowOpen(-120), own, ...stackBuild(-118), ...windowClose(-110)]);
    expect([...broken.slice(0, 7), ...broken.slice(-7)]).toEqual(Array(14).fill(false));
  });

  it("is not a window held past one lease's life by renewals alone; CloudFormation working through it holds", () => {
    const renewals = Array.from({ length: 11 }, (_, i) => renew(-220 + 20 * i));
    expect(none(proven([...windowOpen(-240), ...renewals]))).toBe(true);
    const work = Array.from({ length: 11 }, (_, i) =>
      cfn({ name: "PutMetricAlarm", source: "monitoring.amazonaws.com", min: -230 + 20 * i }),
    );
    const held = [...windowOpen(-240), ...renewals, ...work, ...windowClose(-18)];
    expect(all(proven(held, RUN, at(-10)))).toBe(true);
  });

  it("is never a window by the installer, whose role is refused every window call, genesis or not", () => {
    const events = [...windowOpen(-120, installer), ...stackBuild(-118), ...windowClose(-110, installer)];
    const run = { ...RUN, genesis_at: at(-100) };
    expect(none(proven(events, run))).toBe(true);
  });

  it("requires the same recovery session to remove every grant and then the exact expired lease markers", () => {
    const markers = {
      "deployWindow.approved": true,
      "deployWindow.keys": 2,
      "deployWindow.key_h.0": keyed("lease"),
      "deployWindow.key_h.1": keyed("record"),
    };
    const open = windowOpen(-120).map((e) =>
      e.event_name === "TagRole"
        ? {
            ...e,
            request: {
              ...markers,
              "deployWindow.lease_h": keyed("lease"),
              "deployWindow.expires": Date.parse(at(-100)),
            },
          }
        : e,
    );
    const work = stackBuild(-110);
    const recovery = (min: number, actor = admin) => [
      ...windowClose(min, actor).slice(1),
      actor({ name: "UntagRole", min: min + 1, roleName_h: SELF_DEPLOY.name_h, request: markers }),
    ];
    const cleanup = recovery(-90);
    const rows = [...open, ...work, ...cleanup];
    expect(proven(rows)).toEqual([...open.map(() => true), ...work.map(() => true), ...cleanup.map(() => false)]);
    const unresolved = (events: EventRecord[]) =>
      expect(none(proven([...open, ...work, ...events]).slice(0, open.length))).toBe(true);
    unresolved(cleanup.slice(0, -1));
    unresolved(cleanup.slice(1));
    unresolved(recovery(-110));
    unresolved(recovery(-90, installer));
    unresolved([...cleanup.slice(-1).map((e) => ({ ...e, time: at(-95) })), ...cleanup.slice(0, -1)]);
    unresolved(cleanup.map((e) => ({ ...e, error_code: "AccessDenied" })));
    unresolved(cleanup.map(v2Target));
    unresolved(cleanup.map((e) => ({ ...e, request: { ...e.request, policyArn_h: keyed("other") } })));
    unresolved(cleanup.map((e) => ({ ...e, request: { ...e.request, "deployWindow.approved": false } })));
    unresolved(cleanup.map((e) => ({ ...e, request: { ...e.request, "deployWindow.key_h.0": keyed("wrong") } })));
    unresolved(
      cleanup.map((e, i) => (i === 0 ? { ...e, principal: { ...e.principal, access_key_h: keyed("other") } } : e)),
    );
    unresolved([...cleanup, direct({ name: "CreateUser", min: -91 })]);
    unresolved([...cleanup, direct({ name: "CreateUser", min: -89.5 })]);
    const duringSkew = [...open, ...work, ...recovery(-98).slice(0, -1)];
    expect(none(proven(duringSkew, RUN, at(-97)).slice(0, open.length))).toBe(true);
  });

  it("requires positive approval even on older policy handles and incomplete tag records", () => {
    const unproven = [...windowOpen(-100), ...windowClose(-92)].map((e) => {
      const { "deployWindow.approved": _approval, ...request } = e.request;
      return { ...e, request };
    });
    expect(none(proven(unproven))).toBe(true);
  });

  it("binds the service attestation to the hub account, exact issuer and invoking service", () => {
    const call = cfn({ name: "CreateRole", min: -50 });
    expect(
      none(
        proven([
          { ...call, account: OTHER_ACCOUNT },
          { ...call, invoked_by: "lambda.amazonaws.com" },
          { ...call, principal: { ...call.principal, session_issuer_h: GATE_H } },
          { ...call, principal: { ...call.principal, account: OTHER_ACCOUNT } },
        ]),
      ),
    ).toBe(true);
  });

  it("is nothing on a run that did not key its deploy role", () => {
    expect(none(proven(stackBuild(-200), { ...RUN, self_deploy: undefined }))).toBe(true);
  });
});
