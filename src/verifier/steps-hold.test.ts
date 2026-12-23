import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { fold } from "../authority/kernel/fold.js";
import type { DefendConfig } from "../authority/kernel/kinds/defend.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { MIN } from "../testing/authority-ledger.js";
import { ADOPTED_KERNEL, actKey, body } from "../testing/defend-authority.js";
import { confirmMac, DENY_ALL_ARN, INSTALL_ID, STATE_BUCKET, TARGET_ACCOUNT } from "../testing/verifier-world.js";
import { defendAuthority } from "./authority.js";
import { actHash, confirmHash } from "./challenge.js";
import { confirmRequestKey, confirmWords } from "./confirm.js";
import type { DefendEntry } from "./ledger.js";
import { verifierWake } from "./main.js";
import { FOLLOW_ITEM_BASE } from "./parse.js";
import { requestHours } from "./steps-acts.js";
import { heldByReassertion, neverFoughtOf } from "./steps-hold.js";
import { VerifierWorld } from "./testing/__fixtures__/world.js";
import { signAct } from "./testing/judge.js";
import { answeredApply, answerOf, fileRequest, signsAnswer } from "./testing/requests.js";
import { UNDO_GRACE_MS } from "./undone-by.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// (verifier side, undoneBy; steps 7 and 8). Through the verifier's own entry and ports, over the fake estate: a
// keeper's quarantine runs, then someone undoes it. An undo by a principal Defend fights is put back with the same
// signed step and reported; one by the root user stands; the verifier's own early revert is never put back; an undo
// whose event never arrives is put back after the grace. And an act whose write CloudTrail never shows is stated
// unconfirmed once its window has passed.

type Obj = Record<string, Json>;
const ROOT = `wardensec/${INSTALL_ID}/`;
const ROLE = "ci-deployer";
const INTRUDER = `arn:aws:iam::${TARGET_ACCOUNT}:role/Intruder`;

function signed(shape: (b: Obj) => Obj, w: VerifierWorld, at: number) {
  const b = answeredApply(w, shape(body(at, { cls: "critical" })));
  const c14n = canon(b);
  const hash = actHash(c14n);
  const view = defendAuthority({
    fold: fold(w.L.input(), w.L.now(2 * MIN)),
    lkg: null,
    anchor: null,
    kernel_sha256: ADOPTED_KERNEL,
    defend_marks: new Map(),
    now: w.L.now(2 * MIN),
  });
  const k = actKey(w.key, view.roster);
  const filed = at + 30_000;
  w.state.clock = () => filed;
  w.state.put(`${ROOT}${requestHours(filed)[0]}${hash}.json`, canon({ body: b, sigs: [signAct(k, c14n)] }));
  w.state.clock = null;
  return { b, hash, k, filed };
}

async function confirmAct(w: VerifierWorld, s: ReturnType<typeof signed>, ms: number) {
  const words = [...(await confirmWords({ generateMac: (m) => Promise.resolve(confirmMac(m)) }, s.hash))];
  const cbody: Obj = {
    v: 1,
    kind: "defend.confirm",
    hub_account: String(s.b.hub_account_id),
    instance: String(s.b.instance_id),
    act_hash: s.hash,
    words,
    not_after: String(s.b.not_after),
  };
  const c14n = canon(cbody);
  w.state.clock = () => ms;
  w.state.put(
    `${ROOT}${confirmRequestKey(s.hash, s.k.cred.credential_id, confirmHash(c14n))}`,
    canon({ body: cbody, sig: signAct(s.k, c14n, { tag: "WDDC" }) }),
  );
  w.state.clock = null;
}

const objectOf = (w: VerifierWorld, key: string): Obj | undefined => {
  const o = w.state.objects.find((x) => x.key === `${ROOT}${key}`);
  return o === undefined ? undefined : (JSON.parse(o.body.toString("utf8")) as Obj);
};
const entries = (w: VerifierWorld): Obj[] =>
  w.state.objects
    .filter((o) => o.key.startsWith(`${ROOT}defend/ledger/`))
    .sort((a, b) => (a.key < b.key ? -1 : 1))
    .map((o) => JSON.parse(o.body.toString("utf8")) as Obj);
const kinds = (w: VerifierWorld): string[] =>
  entries(w).map((e) => (isCall(e.call) ? `${String(e.kind)}:${String(e.call.op)}` : String(e.kind)));
const isCall = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const attached = (w: VerifierWorld) => w.fake.roles.get(ROLE)?.attached ?? [];
const subjects = (w: VerifierWorld) => w.published.map((p) => p.subject.split(" ")[1]);
const lines = (w: VerifierWorld, event: string) =>
  w.lines.filter((l) => l.includes(`"${event}"`)).map((l) => JSON.parse(l) as Obj);

async function sweepAt(w: VerifierWorld, ms: number, memos: ReturnType<VerifierWorld["memos"]>) {
  w.at = ms;
  w.state.clock = () => ms;
  const r = await verifierWake(
    w.wiring({ standing_orders: () => Promise.resolve("ok"), plan_requests: () => Promise.resolve("ok") }, memos),
  );
  w.state.clock = null;
  return r;
}

/** One keeper's quarantine of the role, confirmed, held and executed: DenyAll is on the role. */
async function contained(held: "account" | "organisation" = "account") {
  const w = new VerifierWorld({ held });
  const memos = w.memos();
  const s = signed((b) => b, w, w.L.t + 2 * MIN);
  await confirmAct(w, s, s.filed + MIN);
  await sweepAt(w, s.filed + 2 * MIN, memos);
  const until = Date.parse(String(objectOf(w, `defend/holds/${s.hash}.json`)?.hold_until));
  const ran = until + 2 * MIN;
  await sweepAt(w, ran, memos);
  expect(attached(w)).toEqual([DENY_ALL_ARN]);
  const accepted = entries(w).find((e) => e.kind === "accepted") as Obj;
  return { w, memos, s, until, ran, expires: Date.parse(String(accepted.expires_at)) };
}

it.each(["Wardensec-Deploy", "Wardensec-DeployV2"])("limits the signed %s identity to its own account", (name) => {
  const role = {
    arn: `arn:aws:iam::${TARGET_ACCOUNT}:role/${name}`,
    unique_id: "AROA00000000000000001",
  };
  const config = { settings: { deploy_assumers: [role] }, breakglass: [] } as unknown as DefendConfig;
  const protectedUndo = neverFoughtOf(config, (act) => (act === "own" ? TARGET_ACCOUNT : "000000000007"));

  expect(protectedUndo(role, "own")).toBe(true);
  expect(protectedUndo(role, "other")).toBe(false);
  expect(protectedUndo({ ...role, unique_id: "AROA00000000000000002" }, "own")).toBe(false);
});

it("selects K8s by cluster account and only held plan and follow cursors in a mixed-account plan", () => {
  const other = "000000000007";
  const cfg = {
    hold: [
      { mode: "account", account_id: TARGET_ACCOUNT },
      { mode: "organisation", account_id: other },
    ],
  } as unknown as DefendConfig;
  const pod = (account: string) => ({
    kind: "accepted",
    act_hash: account,
    request: {
      body: {
        plan: {
          items: [
            { target: { cloud: "k8s", kind: "Pod", cluster_arn: `arn:aws:eks:eu-west-1:${account}:cluster/prod` } },
          ],
        },
      },
    },
  });
  const act_hash = "a".repeat(64);
  const cursor = (n: number, account: string) => ({
    kind: "plan_cursor",
    act_hash,
    drill: false,
    cursor: { n, forward: [{ account }], tranche: n > FOLLOW_ITEM_BASE ? "follow" : "held" },
  });
  const call = (item: number) => ({ kind: "applied", act_hash, call: { item } });
  const wanted = [
    pod(TARGET_ACCOUNT),
    cursor(2, TARGET_ACCOUNT),
    call(2),
    cursor(FOLLOW_ITEM_BASE + 1, TARGET_ACCOUNT),
    call(FOLLOW_ITEM_BASE + 1),
  ];
  const rows = [pod(other), cursor(1, other), call(1), ...wanted] as unknown as DefendEntry[];
  expect(heldByReassertion(cfg, rows)).toEqual(wanted);
  expect(heldByReassertion(null, rows)).toEqual([]);
});

it.each(["aws.wafv2.ipset.block", "aws.s3.bucket.block_public", "aws.ec2.snapshot.unshare", "aws.ec2.image.unshare"])(
  "checks %s outside the organization policy for acts and plan items",
  (act) => {
    const cfg = { hold: [{ mode: "organisation", account_id: TARGET_ACCOUNT }] } as unknown as DefendConfig;
    const rows = [
      {
        kind: "accepted",
        act_hash: "a".repeat(64),
        request: { body: { plan: { items: [{ action: act, target: { account: TARGET_ACCOUNT } }] } } },
      },
      { kind: "plan_cursor", act_hash: "b".repeat(64), cursor: { act, n: 1, forward: [{ account: TARGET_ACCOUNT }] } },
    ] as unknown as DefendEntry[];
    expect(heldByReassertion(cfg, rows)).toEqual(rows);
  },
);

describe("the hold check through the verifier's entry", () => {
  it("puts back a quarantine a foreign principal undid, and reports it: reasserted, UNDONE mail, DEFEND_HOLD_UNDONE", async () => {
    const { w, memos, ran } = await contained();
    await w.actor(INTRUDER).detachRolePolicy(ROLE, DENY_ALL_ARN);
    expect(attached(w)).toEqual([]);
    const before = subjects(w).length;
    await sweepAt(w, ran + 3 * MIN, memos);
    expect(attached(w)).toEqual([DENY_ALL_ARN]);
    expect(kinds(w).slice(-3)).toEqual([
      "intent:attach_role_policy",
      "applied:attach_role_policy",
      "reasserted:attach_role_policy",
    ]);
    expect(subjects(w).slice(before)).toEqual(["UNDONE"]);
    expect(lines(w, "defend.hold.undone")).toEqual([
      expect.objectContaining({ code: "DEFEND_HOLD_UNDONE", count: 1, reasserted: 1, contested: 0 }),
    ]);
    // The re-application ran under a fresh act session, and no estate name reached the log line.
    expect(w.lines.join("\n")).not.toContain("Intruder");
    expect(w.fake.calls.filter((c) => c.operation === "AttachRolePolicy")).toHaveLength(2);
  });

  it("leaves an undo by the root user standing, with nothing reported", async () => {
    const { w, memos, ran } = await contained();
    await w.actor(`arn:aws:iam::${TARGET_ACCOUNT}:root`).detachRolePolicy(ROLE, DENY_ALL_ARN);
    await sweepAt(w, ran + 3 * MIN, memos);
    await sweepAt(w, ran + 3 * MIN + UNDO_GRACE_MS + MIN, memos);
    expect(attached(w)).toEqual([]);
    expect(kinds(w)).not.toContain("reasserted:attach_role_policy");
    expect(lines(w, "defend.hold.undone")).toEqual([]);
  });

  it("reasserts a verified hold after convergence closes while its warrant and box are valid", async () => {
    const { w, memos, ran } = await contained();
    await w.actor(INTRUDER).detachRolePolicy(ROLE, DENY_ALL_ARN);
    w.trailWorks = false;
    await sweepAt(w, ran + 3 * MIN, memos);
    expect(attached(w)).toEqual([]);
    await sweepAt(w, ran + 3 * MIN + UNDO_GRACE_MS, memos);
    expect(attached(w)).toEqual([DENY_ALL_ARN]);
    expect(kinds(w)).toContain("reasserted:attach_role_policy");
  });

  it("never re-asserts in an account held in mode organization", async () => {
    const { w, memos, ran } = await contained("organisation");
    await w.actor(INTRUDER).detachRolePolicy(ROLE, DENY_ALL_ARN);
    await sweepAt(w, ran + 3 * MIN, memos);
    expect(attached(w)).toEqual([]);
    expect(kinds(w)).not.toContain("reasserted:attach_role_policy");
  });

  it("never puts back what the verifier's own early revert undid, inside the box and past the grace", async () => {
    const { w, memos, s, until, expires } = await contained();
    // The console files the undo; the verifier answers it (step 11); the keeper signs the answer.
    const id = fileRequest(
      w,
      until + 2 * MIN,
      "revert",
      s.hash,
      (s.b.plan as Obj).items as Json[],
      String(s.b.instance_id),
    );
    w.at = until + 2 * MIN + 20_000;
    w.state.clock = () => w.at;
    await verifierWake(w.wiring({ standing_orders: () => Promise.resolve("ok") }, memos));
    w.state.clock = null;
    const rev = signed(signsAnswer(answerOf(w, id) ?? {}, s.hash), w, until + 3 * MIN);
    await confirmAct(w, rev, rev.filed + MIN);
    await sweepAt(w, rev.filed + 2 * MIN, memos);
    const revUntil = Date.parse(String(objectOf(w, `defend/holds/${rev.hash}.json`)?.hold_until));
    await sweepAt(w, revUntil + 2 * MIN, memos);
    expect(attached(w)).toEqual([]);
    const later = revUntil + 2 * MIN + UNDO_GRACE_MS + MIN;
    expect(later).toBeLessThan(expires);
    await sweepAt(w, later, memos);
    expect(attached(w)).toEqual([]);
    expect(kinds(w)).not.toContain("reasserted:attach_role_policy");
    expect(lines(w, "defend.hold.undone")).toEqual([]);
  });
});

describe("the CloudTrail confirmations through the verifier's entry", () => {
  it("states an act whose write CloudTrail never shows as unconfirmed once its window has passed", async () => {
    const { w, memos, ran } = await contained();
    // CloudTrail never recorded the act key's write: every lookup reads, and finds nothing.
    const real = w.trail.bind(w);
    w.trail = (a) => real(a).filter((e) => e.eventName !== "AttachRolePolicy");
    await sweepAt(w, ran + 40 * MIN, memos);
    expect(kinds(w)).not.toContain("unconfirmed:attach_role_policy");
    await sweepAt(w, ran + 61 * MIN, memos);
    expect(kinds(w).filter((k) => k.startsWith("unconfirmed"))).toEqual(["unconfirmed:attach_role_policy"]);
    expect(lines(w, "defend.confirm.finding")).toEqual([
      expect.objectContaining({ code: "DEFEND_UNCONFIRMED", count: 1 }),
    ]);
    // Stated once: a later sweep inside the retry window records nothing more.
    await sweepAt(w, ran + 62 * MIN, memos);
    expect(kinds(w).filter((k) => k.startsWith("unconfirmed"))).toHaveLength(1);
    expect(STATE_BUCKET).toMatch(/^wardensec-state-/);
  });

  it("on a write off the plan records a deviation, pauses Defend, and reverts the act even when the revert must wait a sweep", async () => {
    const { w, memos, ran } = await contained();
    const applied = entries(w).find((e) => e.kind === "applied") as Obj;
    const key = String(((applied.call as Obj).session as Obj).access_key_id);
    // The act key also deleted a policy version: nothing the signed body named.
    const real = w.trail.bind(w);
    w.trail = (a) => {
      const events = real(a);
      if (a.key !== "AccessKeyId" || a.value !== key) return events;
      const odd = { ...(events[0] as (typeof events)[number]), eventName: "DeletePolicyVersion" };
      return [odd, ...events];
    };
    // In this sweep no revert credential can be had: the deviation and the pause are recorded, the revert waits.
    const aws = w.aws.bind(w);
    let block = true;
    w.aws = () => {
      const a = aws();
      return {
        ...a,
        sts: {
          assumeRole: (i) =>
            block && i.roleSessionName.startsWith("wd-r-") ? Promise.reject(new Error("x")) : a.sts.assumeRole(i),
        },
      };
    };
    await sweepAt(w, ran + 31 * MIN, memos);
    expect(kinds(w)).toEqual(expect.arrayContaining(["deviation:attach_role_policy", "paused"]));
    expect(attached(w)).toEqual([DENY_ALL_ARN]);
    expect(lines(w, "defend.confirm.finding")).toEqual([
      expect.objectContaining({ code: "DEFEND_DEVIATION", count: 1 }),
    ]);
    // The next sweep's reverts step reverts the deviated act, inside its box.
    block = false;
    await sweepAt(w, ran + 32 * MIN, memos);
    expect(attached(w)).toEqual([]);
    expect(kinds(w)).toContain("reverted:detach_role_policy");
  });

  it("confirms the act's write by its own key, through the item's confirm session", async () => {
    const { w, memos, ran } = await contained();
    await sweepAt(w, ran + 31 * MIN, memos);
    expect(kinds(w).filter((k) => k.startsWith("confirmed"))).toEqual(["confirmed:attach_role_policy"]);
    expect(w.assumes.some((a) => a.roleSessionName.startsWith("wd-c-"))).toBe(true);
  });
});
