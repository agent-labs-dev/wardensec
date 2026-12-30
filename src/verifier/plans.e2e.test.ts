import { afterEach, describe, expect, it, vi } from "vitest";
import { bucket as feedBucket } from "../advisories/__fixtures__/bucket.js";
import { advisory } from "../advisories/__fixtures__/feed.js";
import { identityOf, type RecordLine } from "../advisories/format.js";
import { canon } from "../authority/kernel/canon.js";
import { fold } from "../authority/kernel/fold.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { INSTANCE_ID, VPC_ID } from "../collectors/aws/__fixtures__/ec2.js";
import { ALICE, consoleHarness, type Harness } from "../console/__fixtures__/signing.js";
import { SignOutcomes } from "../console/authority/decide.js";
import { parseTimelines } from "../console/words/contain.js";
import { type CaseForDefend, type ExactTarget, parseCaseForDefend } from "../defend/case-input.js";
import { ACT_MAIL_WORDS } from "../defend/words.js";
import { T0 } from "../run/__fixtures__/estate.js";
import { EDGE_INSTANCE_ID } from "../run/__fixtures__/estate-collectors.js";
import { EXPOSURE_CVE } from "../run/__fixtures__/estate-vulns.js";
import { runDays } from "../run/__fixtures__/run-days.js";
import { currentPlansOf } from "../run/live-snapshot.js";
import { s3Error } from "../testing/__fixtures__/awslite-bucket.js";
import { ACCOUNT, Ledger as AuthorityLedger, DAY, type Key, MIN } from "../testing/authority-ledger.js";
import { ADOPTED_KERNEL, actKey, body, foldNow, K1, K2, SIGNED_LIMITS } from "../testing/defend-authority.js";
import { INSTALL_ID, TARGET_ACCOUNT } from "../testing/verifier-world.js";
import { fencePolicyArn } from "./actions/fence.js";
import { BLOCK_SET_V4 } from "./actions/ipset.js";
import { actionOf } from "./actions/table.js";
import { defendAuthority } from "./authority.js";
import { actHash } from "./challenge.js";
import { eventSlotKey } from "./follow/act.js";
import * as inputs from "./inputs.js";
import { authenticEvent } from "./intake/authentic.js";
import { bodiesKeyOf, entryOf, INDEX_ROOT, indexKey, serialiseBodies, serialiseIndex } from "./intake/event-index.js";
import { DEFAULT_LIMITS } from "./judge/limits.js";
import { buildResponsePlan } from "./judge/response-plan.js";
import type { SecureEdge } from "./judge/secure-edges.js";
import { Ledger } from "./ledger.js";
import { plan as planHandler, verifierWake } from "./main.js";
import type { DefendTarget } from "./parse.js";
import { planHash } from "./plan/challenge.js";
import { currentPlanBytes, currentPlanKey, readCurrentPlan } from "./plan/rebuild.js";
import { type Follow, parsePlan, type ResponsePlan } from "./plan/records.js";
import { terminalNotice, terminalNoticeBytes, terminalNoticeKey } from "./plan/terminal.js";
import * as ports from "./ports.js";
import { requestHours } from "./steps-acts.js";
import { PLAN_SIGS_PREFIX, SIGNED_PLANS_PREFIX } from "./steps-plan-acts.js";
import { CASE_PLANS_PREFIX, CASES_PREFIX } from "./steps-plans.js";
import { DefendStore } from "./store.js";
import { pauseAs, pauseLedger, signResume } from "./testing/__fixtures__/pause.js";
import { VerifierWorld } from "./testing/__fixtures__/world.js";
import { actor, caseOf, inventory, NO_CONSUMERS, podTarget } from "./testing/case-input.js";
import { signAct } from "./testing/judge.js";
import { answerOf, confirmAs, fileRequest, refusalOf } from "./testing/requests.js";
import { built, planInput } from "./testing/response-plan.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// (WIRING-AUDIT-2): a keeper-signed response plan, through the verifier's own entry and ports. Step 11 builds it from
// the case the scanner handed Defend, the keeper signs the verifier's bytes, and step 10 judges it (decidePlan), claims
// the keeper's plan budget and runs its now tranche (planExecuteStep) through the hands: IAM over the act role's
// sessions, the fence step through the account's fence writer, EC2 over its own client.

type Obj = Record<string, Json>;
const ROOT = `wardensec/${INSTALL_ID}/`;
const CROCK = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function ulidAt(ms: number, n: number): string {
  let t = "";
  for (let i = 0, v = ms; i < 10; i++, v = Math.floor(v / 32)) t = CROCK[v % 32] + t;
  return `${t}${String(n).padStart(16, "0")}`;
}
const hourOf = (ms: number): string => new Date(ms).toISOString().slice(0, 13).replace(/[-T]/g, "");

function put(w: VerifierWorld, key: string, text: string, ms: number): void {
  w.state.clock = () => ms;
  w.state.put(key, text);
  w.state.clock = null;
}

const objectText = (w: VerifierWorld, key: string): string | null =>
  w.state.objects.find((o) => o.key === `${ROOT}${key}`)?.body.toString("utf8") ?? null;
const entriesOf = (w: VerifierWorld): Obj[] =>
  w.state.objects
    .filter((o) => o.key.startsWith(`${ROOT}defend/ledger/`))
    .sort((a, b) => (a.key < b.key ? -1 : 1))
    .map((o) => JSON.parse(o.body.toString("utf8")) as Obj);
const kinds = (w: VerifierWorld): string[] =>
  entriesOf(w).map((e) => {
    const c = e.call as Obj | undefined;
    return c === undefined ? String(e.kind) : `${String(e.kind)}:${String(c.op)}`;
  });
const writes = (w: VerifierWorld) => w.fake.calls.filter((c) => !/^(Get|List|Describe)/.test(c.operation));

/** The verifier's own event index holding every event the case cites, as the intake writes it. */
function indexAll(w: VerifierWorld, c: CaseForDefend, ms: number): void {
  const minute = Math.floor(ms / 60_000) * 60_000;
  const entries = c.actors.flatMap((a) =>
    a.because.events.map((e) => ({
      account: e.account,
      region: e.region,
      event_id: e.event_id,
      event_name: "CreateAccessKey",
      event_time: new Date(minute).toISOString().replace(/\.\d{3}Z$/, "Z"),
      sha256: "a".repeat(64),
    })),
  );
  expect(indexKey(minute, 0).startsWith(INDEX_ROOT)).toBe(true);
  put(w, `${ROOT}${indexKey(minute, 0)}`, serialiseIndex(minute, entries), ms);
}

function principal(type: "iam.user" | "iam.role", arn: string): ExactTarget {
  return { kind: type, target: { cloud: "aws", account: TARGET_ACCOUNT, region: "global", type, arn } } as never;
}

async function sweep(w: VerifierWorld, ms: number, memos: ReturnType<VerifierWorld["memos"]>) {
  w.at = ms;
  w.state.clock = () => ms;
  const r = await verifierWake(w.wiring({ standing_orders: () => Promise.resolve("ok") }, memos));
  w.state.clock = null;
  return r;
}

/** The keeper's passkey, from the roster the world's fold serves. */
function keeperKey(w: VerifierWorld, key = w.key) {
  const view = defendAuthority({
    fold: fold(w.L.input(), w.L.now(2 * MIN)),
    lkg: null,
    anchor: null,
    kernel_sha256: ADOPTED_KERNEL,
    defend_marks: new Map(),
    now: w.L.now(2 * MIN),
  });
  return actKey(key, view.roster);
}

const DENY_ALL = `arn:aws:iam::${TARGET_ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAll`;
const OUTSIDE = "999999999999";

function caseFor(arn: string, id: string, sha: string): CaseForDefend {
  return caseOf([actor("alice", "principal", principal("iam.user", arn), { role_in_case: "origin" })], {
    case_id: id.repeat(64),
    case_sha256: sha.repeat(64),
  });
}

/** A case whose origin is a role nothing else used (its quarantine), which shared a snapshot outside (its unshare). */
function shareCase(
  role: { readonly arn: string; readonly id: string },
  snap: { readonly id: string; readonly arn: string },
): { c: CaseForDefend; edges: SecureEdge[] } {
  const r = {
    cloud: "aws",
    account: TARGET_ACCOUNT,
    region: "global",
    type: "iam.role",
    arn: role.arn,
    unique_id: role.id,
  };
  const exact = { kind: "iam.role", target: r } as unknown as ExactTarget;
  const c = caseOf(
    [actor("app", "principal", exact, { role_in_case: "origin", facts: { shared_role_test_passed: true } })],
    { case_id: "5".repeat(64), case_sha256: "6".repeat(64) },
  );
  const target = {
    cloud: "aws",
    account: TARGET_ACCOUNT,
    region: "us-east-1",
    type: "ec2.snapshot",
    arn: snap.arn,
    snapshot_id: snap.id,
  } as unknown as DefendTarget;
  const edge: SecureEdge = {
    kind: "share_snapshot",
    by: "a/app" as SecureEdge["by"],
    target,
    attacker_created: false,
    shared_role_test_passed: false,
    because: { statement_ids: ["s/app"] as never, events: c.actors[0]?.because.events ?? [] },
  };
  return { c, edges: [edge] };
}

/** The keeper signs the verifier's own plan bytes; the console files them as it does (console/routes/defend.ts). */
function sign(w: VerifierWorld, plan: ResponsePlan, ms: number): string {
  const c14n = canon(plan as unknown as Json);
  const h = planHash(c14n);
  const k = keeperKey(w);
  const key = `${ROOT}${SIGNED_PLANS_PREFIX}${hourOf(Date.parse(plan.created))}/${h}.json`;
  put(w, key, canon({ plan: plan as unknown as Json, sigs: [signAct(k, c14n, { tag: "WDR1" })] }), ms);
  return h;
}

/** A second keeper signs the same plan hash; the console files it under plan-sigs/ (console/routes/defend.ts). */
function cosign(w: VerifierWorld, plan: ResponsePlan, ms: number): void {
  const c14n = canon(plan as unknown as Json);
  const h = planHash(c14n);
  const k = keeperKey(w, w.key2 ?? w.key);
  put(w, `${ROOT}${PLAN_SIGS_PREFIX}${h}/${k.cred.credential_id}.json`, canon(signAct(k, c14n, { tag: "WDR1" })), ms);
}

/** Step 11 builds alice's plan from the case and the ask; the plan, as the verifier stored it. */
async function builtPlan(
  w: VerifierWorld,
  c: CaseForDefend,
  ms: number,
  memos: ReturnType<VerifierWorld["memos"]>,
  indexed = false,
) {
  put(w, `${ROOT}${CASES_PREFIX}${c.case_sha256}.json`, canon(c as unknown as Json), ms);
  if (!indexed) indexAll(w, c, ms);
  const id = ulidAt(ms, 1);
  const ask = {
    v: 1,
    kind: "defend.case_plan_request",
    instance_id: INSTALL_ID,
    created: new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    actor_sub: "keeper@example.test",
    case_id: c.case_id,
    case_sha256: c.case_sha256,
    linked: [],
    remainder_of: null,
  };
  put(w, `${ROOT}${CASE_PLANS_PREFIX}${hourOf(ms)}/${id}.json`, canon(ask), ms);
  await sweep(w, ms + 1000, memos);
  const p = parsePlan(objectText(w, `defend/plans/${id}.json`) ?? "");
  if (!p.ok) throw new Error("step 11 built no plan");
  return p.value;
}

/**
 * A role nothing else used and the snapshot it shared outside, in a two-keeper estate: step 11's plan for another case
 * gives this install's build, instance and clock; the second plan is the builder's own over the role and the snapshot,
 * observed (reads step 11 does not make yet), kept by the verifier as step 11 keeps its plans, and signed by both.
 */
async function signedShare(
  own: "same" | "none" | "other" = "same",
  both = true,
  o: { readonly settings?: Readonly<Record<string, Json>>; readonly before?: (w: VerifierWorld) => void } = {},
) {
  const w = new VerifierWorld({
    held: "account",
    keepers: 2,
    witness: false,
    classes: ["identity", "contain", "exposure"],
    ...(o.settings === undefined ? {} : { settings: o.settings }),
  });
  if (o.before !== undefined) {
    o.before(w);
    w.at = w.L.t + 60_000;
  }
  const alice = w.fake.addUser("alice");
  const app = w.fake.addRole("app");
  const snap = w.fake.addSnapshot([OUTSIDE]);
  const memos = w.memos();
  const t = w.at;
  const seed = await builtPlan(w, caseFor(alice.arn, "1", "2"), t, memos);
  const { c, edges } = shareCase(app, snap);
  put(w, `${ROOT}${CASES_PREFIX}${c.case_sha256}.json`, canon(c as unknown as Json), t + 1000);
  const input = planInput(c, {
    edges,
    limits: DEFAULT_LIMITS,
    inventory: inventory({ roles: { [app.id]: NO_CONSUMERS } }),
  });
  const observations = new Map(
    [...input.observations].map(([k, o]) => [k, { ...o, dry_run: { ...o.dry_run, at: seed.created } }]),
  );
  const plan = built(
    buildResponsePlan({
      ...input,
      observations,
      plan_id: ulidAt(t + 2000, 7),
      instance_id: seed.instance_id,
      hub_account_id: seed.hub_account_id,
      verifier_build: seed.verifier_build,
      now: seed.created,
    }),
  );
  expect(plan.steps.map((s) => [s.act, s.tranche])).toEqual([
    ["aws.iam.role.quarantine", "now"],
    ["aws.ec2.snapshot.unshare", "held"],
  ]);
  // The verifier keeps its own copy of every plan it built (step 11 writes it); both keepers sign those bytes.
  // Or none at all, or a copy that is another plan under the same id (the case's other route).
  const earlier = new Date(Date.parse(plan.expires_at) - 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const copy = own === "other" ? ({ ...plan, expires_at: earlier } as ResponsePlan) : plan;
  if (own !== "none") put(w, `${ROOT}defend/plans/${plan.plan_id}.json`, canon(copy as unknown as Json), t + 2000);
  const h = sign(w, plan, t + 20_000);
  if (both) cosign(w, plan, t + 30_000);
  return { w, app, snap, memos, t, h, plan };
}

/** Places the authority records `write` puts into the world's authority bucket, at their own times. */
function publish(w: VerifierWorld, write: () => unknown): void {
  const from = w.L.hub.length;
  write();
  for (const v of w.L.hub.slice(from)) {
    w.authority.clock = () => v.lm;
    w.authority.put(v.key, Buffer.from(v.bytes as Uint8Array).toString("utf8"));
  }
  w.authority.clock = null;
}

// A tranche the judge accepted before a pause is resumed by every sweep's recovery (plan/execute.ts recoverPlans). The
// pause is the later signature: a step not yet started, here one held back by the live-item cap, ends not_started
// "paused" and the tranche closes; the step already started stands. The signed removal in force is such a pause, and
// the uninstall's first step (undo what Defend holds) would otherwise free the cap for the held step.
describe("a pause stops a tranche accepted before it", () => {
  // One live item per account: the now tranche's quarantine holds it, so the held tranche's unshare waits on the cap.
  const settings = { limits: { ...SIGNED_LIMITS, live_items_per_account: 1 } };
  const outcomeOf = (w: VerifierWorld, h: string, n: number) =>
    entriesOf(w)
      .filter((e) => e.kind === "plan_step_outcome" && e.act_hash === h && (e.step as Obj).n === n)
      .map((e) => e.step as Obj);

  async function capped(before?: (w: VerifierWorld) => void) {
    const share = await signedShare("same", true, { settings, ...(before === undefined ? {} : { before }) });
    const { w, t, h, plan, memos } = share;
    await sweep(w, t + 60_000, memos);
    const held = plan.steps.find((s) => s.tranche === "held")?.n as number;
    expect(outcomeOf(w, h, held)).toEqual([{ n: held, outcome: "held_cap", why: "live_items_per_account" }]);
    expect(w.fake.roles.get("app")?.attached).toEqual([DENY_ALL]);
    return { ...share, held };
  }
  const settled = (w: VerifierWorld, h: string) =>
    entriesOf(w).filter((e) => e.kind === "plan_done" && e.act_hash === h).length;

  it("a keeper's pause", async () => {
    const { w, t, h, snap, held, memos } = await capped();
    w.L.wait(t + 90_000 - w.L.t);
    publish(w, () => w.L.put("defend.pause", K1, { reason: "Hold." }, { key: w.key, link: "anchor" }));
    await sweep(w, t + 120_000, memos);
    expect(outcomeOf(w, h, held).at(-1)).toEqual({ n: held, outcome: "not_started", why: "paused" });
    expect(settled(w, h)).toBe(2);
    expect([...(w.fake.snapshots.get(snap.id)?.shares ?? [])]).toEqual([OUTSIDE]);
    // The started step stands: the quarantine is still in place, its box still running.
    expect(w.fake.roles.get("app")?.attached).toEqual([DENY_ALL]);
  });

  it("a signed removal that comes in force after the tranche was taken", async () => {
    let lock = 0;
    const { w, t, h, snap, held, memos } = await capped((w) => {
      const release = fold(w.L.input(), w.L.now()).trust?.adopted?.release_sha256 as string;
      const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
      publish(w, () => {
        const d = w.L.put(
          "install.decommission",
          K1,
          { release_sha256: release, reason: "retire", not_before: iso(w.L.t), expires: iso(w.L.t + 10 * DAY) },
          { key: w.key },
        );
        w.L.put("approve", K2, AuthorityLedger.ref(d), { key: w.key2 as Key });
      });
      lock = fold(w.L.input(), w.L.now()).install_records.decommissions[0]?.effective_at_ms as number;
      // Both keepers signed it: it takes effect when its 24-hour lock ends. The plan is taken just before.
      w.L.wait(lock - w.L.t - 3 * MIN);
    });
    expect(t).toBeLessThan(lock);
    // In force on both of the fold's clocks.
    const at = lock + 8 * MIN;
    expect(fold(w.L.input(), { early: at, late: at }).install_records.decommissions.map((d) => d.status)).toEqual([
      "in_force",
    ]);
    await sweep(w, at, memos);
    // The removal pauses Defend in its one reading, and is not alarmed as a pause (authority.ts defendOf).
    expect(w.lines.some((l) => l.includes("DEFEND_PAUSED"))).toBe(false);
    expect(outcomeOf(w, h, held).at(-1)).toEqual({ n: held, outcome: "not_started", why: "paused" });
    expect(settled(w, h)).toBe(2);
    expect([...(w.fake.snapshots.get(snap.id)?.shares ?? [])]).toEqual([OUTSIDE]);
    expect(w.fake.roles.get("app")?.attached).toEqual([DENY_ALL]);
  });
});

describe("signed plans are judged and executed through the verifier's entry", () => {
  afterEach(() => vi.restoreAllMocks());

  it("a session cutoff step reaches the account's session cutoff writer: the held waiting step met by a second approver's signature", async () => {
    const w = new VerifierWorld({ held: "account", keepers: 2, witness: false });
    const alice = w.fake.addUser("alice");
    const c = caseOf([actor("alice", "principal", principal("iam.user", alice.arn), { role_in_case: "origin" })], {
      case_id: "1".repeat(64),
      case_sha256: "2".repeat(64),
    });
    const memos = w.memos();
    const t = w.at;
    const plan = await builtPlan(w, c, t, memos);
    const fence = plan.steps.find((s) => s.act === "aws.iam.user.fence");
    // An API-only principal can have workload consumers, so the step is critical: the held tranche, one critical act.
    expect(fence?.tranche).toBe("held");
    const h = sign(w, plan, t + 20_000);
    // Signed by one keeper only, the held tranche waits: nothing is written in AWS.
    await sweep(w, t + 40_000, memos);
    expect(kinds(w)).toEqual([]);
    expect(writes(w)).toEqual([]);
    // Earlier unrelated files cannot displace the second keeper's signature.
    for (let n = 0; n < 12; n++) put(w, `${ROOT}${PLAN_SIGS_PREFIX}${h}/000000000000000${n}.json`, "{}", t + 45_000);
    cosign(w, plan, t + 50_000);

    // The world's clock is its own, so the monotonic one is held to it.
    vi.spyOn(performance, "now").mockImplementation(() => w.at);
    const r = await sweep(w, t + 70_000, memos);
    expect("outcomes" in r.result && r.result.outcomes.act_requests).toBe("ok");
    expect(kinds(w)).toEqual(
      expect.arrayContaining([
        "plan_accepted",
        "plan_cursor",
        "intent:tag_user",
        "intent:write_user_fence",
        "read_back_ok:write_user_fence",
      ]),
    );
    // The writer ran as its own role, asked by the act role's fence session, and the fence is on alice.
    expect(w.invokes.length).toBeGreaterThan(0);
    const inv = w.invokes[0] as (typeof w.invokes)[number];
    expect(inv).toMatchObject({ fn: "wardensec-fence-writer", qualifier: "live", answer: { outcome: "ok" } });
    // The writer attaches nothing once the step's box has ended.
    const cursor = entriesOf(w).find((e) => e.kind === "plan_cursor" && (e.cursor as Obj).n === fence?.n);
    expect(inv.payload).toMatchObject({
      op: "write",
      principal_arn: alice.arn,
      principal_id: alice.id,
      act12: h.slice(0, 12),
      write_until_ms: Date.parse(String(cursor?.expires_at)),
    });
    expect(alice.attached.includes(fencePolicyArn(alice.arn, INSTALL_ID))).toBe(true);
    const fenceSession = w.assumes.find(
      (a) =>
        a.tags?.some((x) => x.key === "wd-action" && x.value === "aws.iam.user.fence") &&
        a.tags.some((x) => x.key === "wd-mode" && x.value === "act"),
    );
    expect(Object.fromEntries((fenceSession?.tags ?? []).map((x) => [x.key, x.value]))).toMatchObject({
      "wd-act": h.slice(0, 32),
      "wd-instance": INSTALL_ID,
    });
    const outcome = entriesOf(w).find(
      (e) => e.kind === "plan_step_outcome" && e.act_hash === h && (e.step as Obj).n === fence?.n,
    );
    expect(outcome?.step).toMatchObject({ outcome: "applied" });
  });

  it("a wall clock set back after a step starts brings the writer's deadline forward by as much", async () => {
    const w = new VerifierWorld({ held: "account", keepers: 2, witness: false });
    const alice = w.fake.addUser("alice");
    const c = caseOf([actor("alice", "principal", principal("iam.user", alice.arn), { role_in_case: "origin" })], {
      case_id: "1".repeat(64),
      case_sha256: "2".repeat(64),
    });
    const memos = w.memos();
    const t = w.at;
    const plan = await builtPlan(w, c, t, memos);
    const fence = plan.steps.find((s) => s.act === "aws.iam.user.fence");
    sign(w, plan, t + 20_000);
    cosign(w, plan, t + 50_000);
    const cursor = () => entriesOf(w).find((e) => e.kind === "plan_cursor" && (e.cursor as Obj).n === fence?.n);
    // By the monotonic clock, 1.5 seconds more have passed since the step started than the wall clock shows.
    vi.spyOn(performance, "now").mockImplementation(() => w.at + (cursor() === undefined ? 0 : 1_500));
    await sweep(w, t + 70_000, memos);
    expect(w.invokes[0]?.payload).toMatchObject({
      op: "write",
      write_until_ms: Date.parse(String(cursor()?.expires_at)) - 1_500,
    });
  });

  it.each(["forward", "recovery", "inverse"] as const)(
    "C2 keeps a replacement case-plan role untouched on %s",
    async (path) => {
      const { w, app, t, h, memos } = await signedShare();
      const aws = w.aws();
      w.at = t + 60_000;
      let replacement: typeof app | undefined;
      const wired = w.wiring({}, memos);
      if (path === "recovery") {
        await verifierWake({
          ...wired,
          aws: () => ({
            ...aws,
            iamAs: (keys) => ({
              ...aws.iamAs(keys),
              attachRolePolicy: () => Promise.reject(new Error("write response unavailable")),
            }),
          }),
        });
        expect(kinds(w)).toContain("intent:attach_role_policy");
        expect(kinds(w)).not.toContain("applied:attach_role_policy");
        w.at += 60_000;
      } else if (path === "inverse") {
        await verifierWake(wired);
        expect(app.attached).toEqual([DENY_ALL]);
        const cursor = entriesOf(w).find((e) => e.kind === "plan_cursor" && e.act_hash === h);
        w.at = Date.parse(String(cursor?.expires_at)) + 60_000;
      }
      await verifierWake({
        ...w.wiring(),
        aws: () => ({
          ...aws,
          sts: {
            assumeRole: (input) => {
              const mode = path === "inverse" ? "revert" : "act";
              if (
                replacement === undefined &&
                input.tags?.some((tag) => tag.key === "wd-mode" && tag.value === mode) &&
                input.tags.some((tag) => tag.key === "wd-target" && tag.value === "app")
              ) {
                replacement = w.fake.addRole("app", { attached: path === "inverse" ? [DENY_ALL] : [] });
              }
              return aws.sts.assumeRole(input);
            },
          },
        }),
      });
      expect(replacement).toBeDefined();
      expect(replacement?.id).not.toBe(app.id);
      expect(replacement?.attached).toEqual(path === "inverse" ? [DENY_ALL] : []);
      expect(entriesOf(w)).toContainEqual(
        expect.objectContaining({
          kind: "step_failed",
          act_hash: h,
          call: expect.objectContaining({ outcome: "TargetIdentityChanged" }),
        }),
      );
    },
  );

  it.each(["confirms", "cancels"])("a plan with an unread %s directory cannot stall an unrelated plan", async (dir) => {
    const { w, plan, memos, t, h } = await signedShare();
    const other = { ...plan, plan_id: ulidAt(t + 2000, 19) };
    put(w, `${ROOT}defend/plans/${other.plan_id}.json`, canon(other as unknown as Json), t + 2000);
    const first = sign(w, other, t + 10000);
    cosign(w, other, t + 12000);
    const scan = DefendStore.prototype.scan;
    let blocked = false;
    vi.spyOn(DefendStore.prototype, "scan").mockImplementation(function (this: DefendStore, prefixes, signed) {
      if (prefixes.includes(`console/defend/${dir}/${first}/`)) {
        blocked = true;
        return Promise.reject(new Error("filings unread"));
      }
      return scan.call(this, prefixes, signed);
    });
    const { result } = await sweep(w, t + 60000, memos);
    expect(blocked).toBe(true);
    expect(result).toMatchObject({ outcomes: { act_requests: "failed" } });
    expect(entriesOf(w).some((e) => e.act_hash === first && e.kind === "plan_accepted")).toBe(false);
    expect(entriesOf(w).some((e) => e.act_hash === h && e.kind === "plan_accepted")).toBe(true);
  });

  it("reports a changed fixed policy exactly once for a live response plan item", async () => {
    const { w, memos, t } = await signedShare();
    await sweep(w, t + 60_000, memos);
    expect(kinds(w)).toContain("read_back_ok:attach_role_policy");
    w.fake.addPolicy(DENY_ALL, "{}");
    for (const at of [120_000, 180_000]) await sweep(w, t + at, memos);
    expect(kinds(w).filter((k) => k.startsWith("policy_tampered:"))).toEqual(["policy_tampered:attach_role_policy"]);
  });

  it("an IAM step and an EC2 step: judged, executed, confirmed from CloudTrail and reverted at the box's end", async () => {
    const { w, snap, memos, t, h } = await signedShare();
    const r = await sweep(w, t + 60_000, memos);
    expect("outcomes" in r.result && r.result.outcomes.act_requests).toBe("ok");
    expect(kinds(w)).toEqual([
      "plan_accepted",
      "plan_cursor",
      "intent:attach_role_policy",
      "applied:attach_role_policy",
      "read_back_ok:attach_role_policy",
      "plan_step_outcome",
      "plan_done",
      "plan_accepted",
      "plan_cursor",
      "intent:tag_snapshot",
      "applied:tag_snapshot",
      "intent:unshare_snapshot",
      "applied:unshare_snapshot",
      "read_back_ok:unshare_snapshot",
      "plan_step_outcome",
      "plan_done",
    ]);
    expect(w.fake.roles.get("app")?.attached).toEqual([DENY_ALL]);
    expect([...(w.fake.snapshots.get(snap.id)?.shares ?? [])]).toEqual([]);
    // Every write was made under an act session bound to this plan's hash, the EC2 ones over EC2's own client.
    const acted = writes(w).filter(
      (x) => x.operation !== "DescribeSnapshotAttribute" && x.operation !== "DescribeTags",
    );
    expect(acted.map((x) => x.operation)).toEqual(["AttachRolePolicy", "CreateTags", "ModifySnapshotAttribute"]);
    for (const x of acted) {
      const tags = w.fake.callerOfKey(w.fake.keyOf.get(x) ?? "")?.principalTags ?? {};
      expect(tags).toMatchObject({ "wd-mode": "act", "wd-act": h.slice(0, 32) });
    }
    expect(w.fake.calls.find((x) => x.operation === "ModifySnapshotAttribute")?.service).toBe("ec2");
    // The next sweep sees no undecided plan and writes its verdict.
    await sweep(w, t + 120_000, memos);
    expect(objectText(w, `defend/verdicts/${h}.json`)).toContain('"verdict":"accepted"');
    // Past CloudTrail's delivery window, the confirmations step finds each act write under the session that made it.
    await sweep(w, t + 35 * 60_000, memos);
    expect(kinds(w).slice(16)).toEqual([
      "confirmed:attach_role_policy",
      "confirmed:tag_snapshot",
      "confirmed:unshare_snapshot",
    ]);
    // The boxes end: the quarantine is reverted; the unshare's hold tag comes off (the re-share is the keeper's).
    const ends = entriesOf(w)
      .filter((e) => e.kind === "plan_cursor")
      .map((e) => Date.parse(String(e.expires_at)));
    await sweep(w, Math.max(...ends) + 60_000, memos);
    expect(w.fake.roles.get("app")?.attached).toEqual([]);
    expect(kinds(w)).toEqual(expect.arrayContaining(["reverted:detach_role_policy", "reverted:untag_snapshot"]));
    expect(w.fake.snapshots.get(snap.id)?.tags.size).toBe(0);
    // The box's end never re-shares: only a keeper's signed early revert puts an outside share back.
    expect([...(w.fake.snapshots.get(snap.id)?.shares ?? [])]).toEqual([]);
    expect(kinds(w).some((k) => k.startsWith("deviation"))).toBe(false);
  });

  it("a plan the judge refuses writes nothing in AWS: one refused entry and its verdict", async () => {
    const w = new VerifierWorld({ held: "account", keepers: 2, witness: false });
    w.fake.addPolicy(DENY_ALL, "{}");
    const alice = w.fake.addUser("alice");
    const memos = w.memos();
    const t = w.at;
    const plan = await builtPlan(w, caseFor(alice.arn, "1", "2"), t, memos);
    // A plan whose bytes are not the verifier's (its build) carries a valid signature over those bytes: still refused.
    const stale = { ...plan, verifier_build: "f".repeat(64) } as ResponsePlan;
    const h = sign(w, stale, t + 20_000);
    cosign(w, stale, t + 30_000);
    await sweep(w, t + 60_000, memos);
    expect(kinds(w)).toEqual(["refused"]);
    expect(entriesOf(w)[0]).toMatchObject({ act_hash: h, refusal: "plan_stale" });
    expect(objectText(w, `defend/verdicts/${h}.json`)).toContain('"verdict":"refused"');
    expect(writes(w)).toEqual([]);
    expect(w.invokes).toEqual([]);
    // Decided once: a later sweep reads it no more and writes nothing more.
    await sweep(w, t + 120_000, memos);
    expect(kinds(w)).toEqual(["refused"]);
  });

  // A plan both keepers signed acts only when it is the verifier's own copy, the one every later
  // sweep's recovery, renewals and box-end reverts load; otherwise its steps could never be reverted or settled.
  it("a signed plan that is not the verifier's own copy writes nothing in AWS", async () => {
    const none = await signedShare("none");
    await sweep(none.w, none.t + 60_000, none.memos);
    // No copy to compare with: it waits, judged again each sweep, and nothing acts.
    expect(kinds(none.w)).toEqual([]);
    expect(writes(none.w)).toEqual([]);
    expect(none.w.fake.roles.get("app")?.attached).toEqual([]);

    const other = await signedShare("other");
    const kept = JSON.parse(objectText(other.w, `defend/plans/${other.plan.plan_id}.json`) ?? "{}") as ResponsePlan;
    expect(kept.expires_at).not.toBe(other.plan.expires_at);
    await sweep(other.w, other.t + 60_000, other.memos);
    expect(kinds(other.w)).toEqual(["refused"]);
    expect(entriesOf(other.w)[0]).toMatchObject({ act_hash: other.h, refusal: "plan_mismatch" });
    expect(writes(other.w)).toEqual([]);
    expect(other.w.fake.roles.get("app")?.attached).toEqual([]);
    expect([...(other.w.fake.snapshots.get(other.snap.id)?.shares ?? [])]).toEqual([OUTSIDE]);
  });

  it("Renew this plan, then Undo this plan: the console's requests, answered by the verifier, signed and judged through planEnvelope", async () => {
    const { w, memos, t, h, plan } = await signedShare();
    await sweep(w, t + 60_000, memos);
    const instance = String(JSON.parse(objectText(w, `defend/plans/${plan.plan_id}.json`) ?? "{}").instance_id);
    /** The plan page's request: the live step with the longest signed box; the verifier's answer, signed by both. */
    const ask = async (intent: "renew" | "revert", at: number, n: number) => {
      const live = new Set(
        entriesOf(w).flatMap((e) => (e.kind === "plan_cursor" ? [Number((e.cursor as Obj).n)] : [])),
      );
      const step = plan.steps.filter((x) => live.has(x.n)).reduce((a, x) => (x.time_box_s > a.time_box_s ? x : a));
      const item = { action: step.act, target: step.target as unknown as Json, time_box_s: step.time_box_s };
      const id = fileRequest(w, at, intent, h, [item], instance, n);
      await sweep(w, at + 10_000, memos);
      const answer = answerOf(w, id);
      expect(refusalOf(w, id)).toBeNull();
      expect(answer).toMatchObject({ intent, evidence_check: "keeper_statement" });
      return answer as Obj;
    };
    const ends = () =>
      entriesOf(w)
        .filter((e) => e.kind === "plan_cursor" || e.kind === "renewed")
        .map((e) => [String(e.kind), String(e.expires_at)]);
    const before = ends();
    const quarantineEnd = Date.parse(String(before[0]?.[1]));
    // Both keepers sign the renewal at the class of the plan's highest live step (standard here), naming the plan.
    const at = t + 30 * 60_000;
    const cls = plan.steps.some((x) => x.class === "critical") ? "critical" : "standard";
    const renewal = await ask("renew", at - 20_000, 1);
    expect(renewal.class).toBe(cls);
    const b = { ...body(at, { cls, intent: "renew" }), act_ref: h, plan: renewal };
    const c14n = canon(b);
    const view = keeperKey(w);
    const sigs = [signAct(view, c14n), signAct(keeperKey(w, w.key2 ?? w.key), c14n)];
    put(w, `${ROOT}${requestHours(at + 30_000)[0]}${actHash(c14n)}.json`, canon({ body: b, sigs }), at + 30_000);
    await sweep(w, at + 60_000, memos);
    const renewed = entriesOf(w).find((e) => e.kind === "renewed");
    expect(renewed).toMatchObject({ act_hash: h });
    expect(Date.parse(String(renewed?.expires_at))).toBeGreaterThan(quarantineEnd);
    // The quarantine's own box end passes: the renewed plan's role stays contained.
    await sweep(w, quarantineEnd + 60_000, memos);
    expect(w.fake.roles.get("app")?.attached).toEqual([DENY_ALL]);
    expect(kinds(w)).not.toContain("reverted:detach_role_policy");

    // Undo this plan (U-PLANCTL): an action whose act_ref is the plan hash with intent revert, judged as the envelope's
    // critical early undo; once its hold has passed, every live step is reverted and the role is clean.
    const ut = quarantineEnd + 2 * 60_000;
    const undo = await ask("revert", ut - 20_000, 2);
    expect(undo.class).toBe("critical");
    const u = { ...body(ut, { cls: "critical" }), intent: "revert", act_ref: h, plan: undo };
    const u14n = canon(u);
    // An undo is critical: the first approver signs, the second types the mailed words (the second rendering).
    put(
      w,
      `${ROOT}${requestHours(ut + 30_000)[0]}${actHash(u14n)}.json`,
      canon({ body: u, sigs: [signAct(view, u14n)] }),
      ut + 30_000,
    );
    await confirmAs(w, keeperKey(w, w.key2 ?? w.key), u, actHash(u14n), ut + 45_000);
    // Two approvers: no wait (the envelope's 30-minute hold is the one-approver row); every live step is undone now.
    await sweep(w, ut + 60_000, memos);
    expect(kinds(w)).toContain("reverted:detach_role_policy");
    expect(kinds(w)).toContain("reverted:untag_snapshot");
    expect(w.fake.roles.get("app")?.attached).toEqual([]);
    // A signed undo puts back what the unshare removed too: nothing is left to an approver.
    expect(kinds(w)).not.toContain("keeper_task");
  });
});

// (WIRING-AUDIT-2): the follow clause, the contain timeline and the revert's keeper task, through the verifier's own
// entry and ports, over the fake estate.

const iso = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const MINUTE = 60_000;

/** The EventBridge body the hub bus delivers for a CloudTrail record, as the intake receives it. */
function delivered(detail: Obj): string {
  return JSON.stringify({
    version: "0",
    id: "a1b2c3d4-0000-4000-8000-000000000099",
    "detail-type": "AWS API Call via CloudTrail",
    source: `aws.${String(detail.eventSource).split(".")[0]}`,
    account: TARGET_ACCOUNT,
    time: detail.eventTime,
    region: "us-east-1",
    resources: [],
    detail,
  });
}

/** `CreateUser` by a session of `role`, as CloudTrail writes it: the new user only in `responseElements`. */
function createUser(
  role: { arn: string; id: string },
  user: { arn: string; id: string },
  ms: number,
  n: number,
  session = "s1",
): string {
  const name = user.arn.split("/").pop() ?? "";
  return delivered({
    eventVersion: "1.08",
    userIdentity: {
      type: "AssumedRole",
      principalId: `${role.id}:${session}`,
      arn: `arn:aws:sts::${TARGET_ACCOUNT}:assumed-role/${role.arn.split("/").pop()}/${session}`,
      accountId: TARGET_ACCOUNT,
      accessKeyId: "ASIAAAAAAAAAAAAAAAA1",
      sessionContext: {
        sessionIssuer: { type: "Role", principalId: role.id, arn: role.arn, accountId: TARGET_ACCOUNT, userName: "x" },
        attributes: { creationDate: iso(ms - MINUTE), mfaAuthenticated: "false" },
      },
    },
    eventTime: iso(ms),
    eventSource: "iam.amazonaws.com",
    eventName: "CreateUser",
    awsRegion: "us-east-1",
    sourceIPAddress: "198.51.100.7",
    userAgent: "x",
    requestParameters: { userName: name },
    responseElements: { user: { path: "/", userName: name, userId: user.id, arn: user.arn } },
    requestID: "11111111-2222-4333-8444-555555555555",
    eventID: `0f0e0d0c-0b0a-4908-8706-050403020${String(n).padStart(3, "0")}`,
    readOnly: false,
    eventType: "AwsApiCall",
    managementEvent: true,
    recipientAccountId: TARGET_ACCOUNT,
    eventCategory: "Management",
  });
}

/** The intake's index object and kept bodies for `bodies`, under `minute` (sequence 1: step 11's index holds 0). */
function intake(w: VerifierWorld, bodies: readonly string[], minute: number, ms: number, forged = false): void {
  const scope = { accounts: new Set([TARGET_ACCOUNT]) };
  const entries = bodies.flatMap((b) => {
    const a = authenticEvent(b, scope);
    // A forged body: the index holds the event's id under another body's hash.
    return a.ok ? [{ ...entryOf(a.event), ...(forged ? { sha256: "0".repeat(64) } : {}) }] : [];
  });
  expect(entries).toHaveLength(bodies.length);
  const key = indexKey(minute, 1);
  put(w, `${ROOT}${key}`, serialiseIndex(minute, entries), ms);
  put(w, `${ROOT}${bodiesKeyOf(key) ?? ""}`, serialiseBodies(minute, bodies), ms);
}

/**
 * A role nothing else used, quarantined in the now tranche, with a follow clause the keepers sign over its sessions'
 * offspring (sources: the role as an issuer; acts: a user quarantine). Both keepers sign the verifier's own copy.
 */
async function signedFollow(acts: Follow["acts"] = ["aws.iam.user.quarantine"]) {
  const w = new VerifierWorld({ held: "account", keepers: 2, witness: false });
  w.fake.addPolicy(DENY_ALL, "{}");
  const alice = w.fake.addUser("alice");
  const app = w.fake.addRole("app");
  const memos = w.memos();
  const t = w.at;
  const seed = await builtPlan(w, caseFor(alice.arn, "1", "2"), t, memos);
  const r = {
    cloud: "aws",
    account: TARGET_ACCOUNT,
    region: "global",
    type: "iam.role",
    arn: app.arn,
    unique_id: app.id,
  };
  const c = caseOf(
    [
      actor("app", "principal", { kind: "iam.role", target: r } as unknown as ExactTarget, {
        role_in_case: "origin",
        first_seen: iso(t - 10 * MINUTE),
        last_seen: iso(t - 5 * MINUTE),
        facts: { shared_role_test_passed: true },
      }),
    ],
    { case_id: "7".repeat(64), case_sha256: "8".repeat(64) },
  );
  put(w, `${ROOT}${CASES_PREFIX}${c.case_sha256}.json`, canon(c as unknown as Json), t + 1000);
  const input = planInput(c, { limits: DEFAULT_LIMITS, inventory: inventory({ roles: { [app.id]: NO_CONSUMERS } }) });
  const observations = new Map(
    [...input.observations].map(([k, o]) => [k, { ...o, dry_run: { ...o.dry_run, at: seed.created } }]),
  );
  const follow: Follow = {
    until: iso(Date.parse(seed.created) + 30 * MINUTE),
    max_targets: 5,
    sources: { access_key_ids: [], principal_arns: [], issuer_role_arns: [app.arn] },
    acts,
  };
  const plan = built(
    buildResponsePlan({
      ...input,
      observations,
      plan_id: ulidAt(t + 2000, 8),
      instance_id: seed.instance_id,
      hub_account_id: seed.hub_account_id,
      verifier_build: seed.verifier_build,
      now: seed.created,
      follow,
    }),
  );
  expect(plan.steps.map((s) => [s.act, s.tranche])).toEqual([["aws.iam.role.quarantine", "now"]]);
  put(w, `${ROOT}defend/plans/${plan.plan_id}.json`, canon(plan as unknown as Json), t + 2000);
  const h = sign(w, plan, t + 20_000);
  cosign(w, plan, t + 30_000);
  return { w, app, memos, t, h, plan };
}

describe("a signed plan's follow clause, its contain timeline and its approver tasks", () => {
  it("admits a fixture offspring of the contained role and contains it as the plan's own follow item", async () => {
    const { w, app, memos, t, h } = await signedFollow();
    const bob = w.fake.addUser("bob");
    const stranger = w.fake.addRole("stranger");
    const carol = w.fake.addUser("carol");
    const minute = Math.floor((t + 25_000) / MINUTE) * MINUTE;
    // The role's session made bob; a role the clause does not follow made carol: only bob is the swarm's.
    intake(w, [createUser(app, bob, t + 25_000, 1), createUser(stranger, carol, t + 26_000, 2)], minute, t + 40_000);

    await sweep(w, t + 60_000, memos);
    const fired = entriesOf(w).filter((e) => e.kind === "follow_fired");
    expect(fired).toHaveLength(1);
    expect(fired[0]).toMatchObject({ act_hash: h, follow: { outcome: "followed", n: 1, first_k: 1, held: 0 } });
    const items = ((fired[0]?.follow as Obj | undefined)?.items ?? []) as Obj[];
    expect(items.map((i) => [i.action, (i.target as Obj).arn])).toEqual([["aws.iam.user.quarantine", bob.arn]]);
    // The item is the plan's item 101, started write-ahead and run through the hands under the plan's hash.
    const cursor = entriesOf(w).find((e) => e.kind === "plan_cursor" && (e.cursor as Obj).tranche === "follow");
    expect(cursor).toMatchObject({ act_hash: h, cursor: { n: 101, act: "aws.iam.user.quarantine" } });
    expect(w.fake.users.get("bob")?.attached).toEqual([DENY_ALL]);
    expect(w.fake.users.get("carol")?.attached).toEqual([]);
    const session = w.assumes.find(
      (a) =>
        a.tags?.some((x) => x.key === "wd-action" && x.value === "aws.iam.user.quarantine") &&
        a.tags.some((x) => x.key === "wd-mode" && x.value === "act"),
    );
    expect(Object.fromEntries((session?.tags ?? []).map((x) => [x.key, x.value]))).toMatchObject({
      "wd-act": h.slice(0, 32),
      "wd-target": "bob",
    });
    // The act mail says the clause contained what the swarm made next: counts only, no name.
    const mail = w.published.find((m) => m.subject === `Warden ACTED ${h.slice(0, 12)}` && /follow/.test(m.message));
    expect(mail?.message).toContain("Contained: 1. Held for an approver: 0.");
    // The install check words are drawn at random and may hold a name's letters inside a word, so names are words here.
    expect(mail?.message).not.toMatch(/\bbob\b/);
    expect(mail?.message).not.toContain(bob.arn);
    expect(mail?.message).not.toMatch(/\bcarol\b/);

    // The next sweep finds the event in the verifier's own index: the firing is confirmed, never acted on twice.
    await sweep(w, t + 120_000, memos);
    const after = entriesOf(w).filter((e) => e.kind === "follow_fired");
    expect(after.map((e) => (e.follow as Obj).outcome)).toEqual(["followed", "follow_confirmed"]);
    expect(entriesOf(w).filter((e) => e.kind === "plan_cursor" && (e.cursor as Obj).tranche === "follow")).toHaveLength(
      1,
    );
    // The follow item is one of the plan's live items: "Undo this plan" covers it.
    const heads = w.state.objects.filter((o) => o.key === `${ROOT}defend/head.json`);
    const head = JSON.parse(heads[heads.length - 1]?.body.toString("utf8") ?? "{}") as Obj;
    const live = (head.active as Obj[]).filter((a) => a.act12 === h.slice(0, 12)).map((a) => a.item);
    expect(live.sort((a, b) => Number(a) - Number(b))).toEqual([1, 101]);
  });

  it("never admits a kept body the verifier's own index does not hold under the same hash", async () => {
    const { w, app, memos, t } = await signedFollow();
    const dave = w.fake.addUser("dave");
    const minute = Math.floor((t + 25_000) / MINUTE) * MINUTE;
    intake(w, [createUser(app, dave, t + 25_000, 3)], minute, t + 40_000, true);
    await sweep(w, t + 60_000, memos);
    expect(entriesOf(w).filter((e) => e.kind === "follow_fired")).toEqual([]);
    expect(w.fake.users.get("dave")?.attached).toEqual([]);
  });

  it("records and pages a firing whose names carry IAM's comma, through a comma session name (review v1-38b)", async () => {
    const { w, app, memos, t, h } = await signedFollow();
    const svc = w.fake.addUser("svc,backup");
    const minute = Math.floor((t + 25_000) / MINUTE) * MINUTE;
    intake(w, [createUser(app, svc, t + 25_000, 4, "a,b")], minute, t + 40_000);
    await sweep(w, t + 60_000, memos);
    const fired = entriesOf(w).filter((e) => e.kind === "follow_fired");
    expect(fired).toHaveLength(1);
    const f = fired[0]?.follow as Obj;
    expect(f).toMatchObject({ outcome: "followed", n: 1 });
    expect(((f.event as Obj).identity as Obj).arn).toBe(`arn:aws:sts::${TARGET_ACCOUNT}:assumed-role/app/a,b`);
    expect((f.sources as Obj).principal_arns).toEqual([svc.arn]);
    // Whether contained or held for a keeper, the keepers are told: never a silent stranded slot.
    expect(w.published.some((m) => m.subject.endsWith(h.slice(0, 12)) && /follow/.test(m.message))).toBe(true);
  });

  it("records a firing whose new user sits under a long IAM path (review v1-38b)", async () => {
    const { w, app, memos, t, h } = await signedFollow();
    const eve = { arn: `arn:aws:iam::${TARGET_ACCOUNT}:user/${"p".repeat(300)}/q,r/eve`, id: "AIDAEEEEEEEEEEEEEEEEE" };
    const minute = Math.floor((t + 25_000) / MINUTE) * MINUTE;
    intake(w, [createUser(app, eve, t + 25_000, 5)], minute, t + 40_000);
    await sweep(w, t + 60_000, memos);
    const fired = entriesOf(w).filter((e) => e.kind === "follow_fired");
    expect(fired).toHaveLength(1);
    expect(fired[0]?.follow as Obj).toMatchObject({ outcome: "followed", n: 1, held: 1, items: [] });
    expect((((fired[0]?.follow ?? {}) as Obj).sources as Obj).principal_arns).toEqual([eve.arn]);
    expect(w.published.some((m) => m.subject === `Warden HELD ${h.slice(0, 12)}`)).toBe(true);
  });

  it("records a firing held, with a page, when the ledger refuses its derived record: the slot never strands (review v1-38b)", async () => {
    const { w, app, memos, t, h } = await signedFollow();
    const frank = w.fake.addUser("frank");
    const minute = Math.floor((t + 25_000) / MINUTE) * MINUTE;
    intake(w, [createUser(app, frank, t + 25_000, 6)], minute, t + 40_000);
    const real = Ledger.prototype.append;
    const spy = vi.spyOn(Ledger.prototype, "append").mockImplementation(function (this: Ledger, draft) {
      const f = (draft as unknown as Obj).follow as Obj | undefined;
      if (draft.kind === "follow_fired" && Array.isArray(f?.items))
        return Promise.resolve({ ok: false as const, reason: "invalid" as const, path: "entry.follow" });
      return real.call(this, draft);
    });
    try {
      await sweep(w, t + 60_000, memos);
    } finally {
      spy.mockRestore();
    }
    const fired = entriesOf(w).filter((e) => e.kind === "follow_fired");
    expect(fired.map((e) => e.follow as Obj)).toMatchObject([{ outcome: "follow_held", held: 1, page: true }]);
    expect((((fired[0]?.follow ?? {}) as Obj).event as Obj).identity).toEqual({
      access_key_id: null,
      arn: null,
      issuer_arn: null,
    });
    expect(w.fake.users.get("frank")?.attached).toEqual([]);
    expect(w.published.some((m) => m.subject === `Warden HELD ${h.slice(0, 12)}`)).toBe(true);
    // The next sweep sees the event recorded: it is never judged again, never acted on.
    await sweep(w, t + 120_000, memos);
    expect(entriesOf(w).filter((e) => e.kind === "follow_fired")).toHaveLength(1);
  });

  it("contains, on the next sweep, a firing whose record lost its place in the ledger after the event was claimed", async () => {
    const { w, app, memos, t, h } = await signedFollow();
    const gina = w.fake.addUser("gina");
    const minute = Math.floor((t + 25_000) / MINUTE) * MINUTE;
    intake(w, [createUser(app, gina, t + 25_000, 7)], minute, t + 40_000);
    const real = Ledger.prototype.append;
    let lost = 0;
    const spy = vi.spyOn(Ledger.prototype, "append").mockImplementation(function (this: Ledger, draft) {
      if (draft.kind !== "follow_fired") return real.call(this, draft);
      lost++;
      return Promise.resolve({ ok: false as const, reason: "lost_race" as const });
    });
    try {
      await sweep(w, t + 60_000, memos);
    } finally {
      spy.mockRestore();
    }
    expect(lost).toBe(1);
    const claimed = w.state.objects.filter((o) => o.key.includes("/slots/event/"));
    expect(claimed.map((o) => (JSON.parse(o.body.toString("utf8")) as Obj).plan)).toEqual([h]);
    expect(w.fake.users.get("gina")?.attached).toEqual([]);
    await sweep(w, t + 120_000, memos);
    expect(entriesOf(w).filter((e) => e.kind === "follow_fired")).toMatchObject([
      { act_hash: h, follow: { outcome: "followed", n: 1, held: 0 } },
    ]);
    expect(w.fake.users.get("gina")?.attached).toEqual([DENY_ALL]);
    // Contained once: the sweeps after it start nothing more.
    await sweep(w, t + 180_000, memos);
    expect(entriesOf(w).filter((e) => e.kind === "plan_cursor" && (e.cursor as Obj).tranche === "follow")).toHaveLength(
      1,
    );
  });

  /** Runs sweeps in which every firing's record loses its place in the ledger. */
  async function losing<T>(run: () => Promise<T>): Promise<T> {
    const real = Ledger.prototype.append;
    const spy = vi.spyOn(Ledger.prototype, "append").mockImplementation(function (this: Ledger, draft) {
      if (draft.kind !== "follow_fired") return real.call(this, draft);
      return Promise.resolve({ ok: false as const, reason: "lost_race" as const });
    });
    try {
      return await run();
    } finally {
      spy.mockRestore();
    }
  }
  /** A signed follow whose firing claimed the event that made `name`, its record lost. */
  async function claimedUnrecorded(name: string, n: number) {
    const setup = await signedFollow();
    const { w, app, memos, t } = setup;
    const made = w.fake.addUser(name);
    intake(w, [createUser(app, made, t + 25_000, n)], Math.floor((t + 25_000) / MINUTE) * MINUTE, t + 40_000);
    await losing(() => sweep(w, t + 60_000, memos));
    expect(w.state.objects.filter((o) => o.key.includes("/slots/event/"))).toHaveLength(1);
    return setup;
  }

  it("pages a claimed firing with no record once the clause has ended, and contains nothing", async () => {
    const { w, memos, h, plan } = await claimedUnrecorded("jack", 10);
    const until = Date.parse(plan.follow?.until ?? "");
    await sweep(w, until + 60_000, memos);
    await sweep(w, until + 120_000, memos);
    expect(entriesOf(w).filter((e) => e.kind === "follow_fired")).toMatchObject([
      { act_hash: h, follow: { outcome: "follow_held", held: 1, page: true } },
    ]);
    expect(w.fake.users.get("jack")?.attached).toEqual([]);
    expect(w.published.some((m) => m.subject === `Warden HELD ${h.slice(0, 12)}`)).toBe(true);
  });

  it("reaches a claimed firing with no record behind more events than one closing sweep reads", async () => {
    const { w, app, memos, t, h, plan } = await signedFollow();
    const older = Array.from({ length: 210 }, (_, i) => createUser(app, w.fake.addUser(`o${i}`), t + 20_000, 100 + i));
    const made = w.fake.addUser("nina");
    const minute = Math.floor((t + 25_000) / MINUTE) * MINUTE;
    intake(w, [...older, createUser(app, made, t + 25_000, 14)], minute, t + 40_000);
    for (const body of older) {
      const { detail } = JSON.parse(body) as { detail: { eventID: string } };
      put(w, `${ROOT}${eventSlotKey(detail.eventID)}`, canon({ v: 1, kind: "slot" }), t + 45_000);
    }
    await losing(() => sweep(w, t + 60_000, memos));
    const until = Date.parse(plan.follow?.until ?? "");
    await sweep(w, until + 60_000, memos);
    await sweep(w, until + 120_000, memos);
    await sweep(w, until + 180_000, memos);
    expect(entriesOf(w).filter((e) => e.kind === "follow_fired")).toMatchObject([
      { act_hash: h, follow: { outcome: "follow_held", held: 1, page: true } },
    ]);
  });

  const heldOnce = [{ follow: { outcome: "follow_held", held: 1, page: true } }];

  it("pages a claimed firing with no record when the plan is undone first, and contains nothing", async () => {
    const setup = await claimedUnrecorded("liam", 12);
    const { w, memos } = setup;
    const at = (await losing(() => approveShareUndo(setup))) + 60_000;
    await sweep(w, at, memos);
    await sweep(w, at + 60_000, memos);
    expect(entriesOf(w).filter((e) => e.kind === "follow_fired")).toMatchObject(heldOnce);
    expect(w.fake.users.get("liam")?.attached).toEqual([]);
  });

  it.each(["the verifier's own", "a signed"])("pages a claimed firing with no record under %s pause", async (whose) => {
    const { w, t } = await claimedUnrecorded("mona", 13);
    w.L.wait(t + 70_000 - w.L.t);
    if (whose === "a signed")
      publish(w, () => w.L.put("defend.pause", K1, { reason: "Hold." }, { key: w.key, link: "anchor" }));
    else await pauseLedger(w, t + 70_000);
    await sweep(w, t + 120_000, w.memos());
    await sweep(w, t + 180_000, w.memos());
    expect(entriesOf(w).filter((e) => e.kind === "follow_fired")).toMatchObject(heldOnce);
    expect(w.fake.users.get("mona")?.attached).toEqual([]);
  });

  it("reaches a new event behind a sweep's worth that other firings claimed", async () => {
    const { w, app, memos, t } = await signedFollow();
    const minute = Math.floor((t + 25_000) / MINUTE) * MINUTE;
    const older = Array.from({ length: 50 }, (_, i) => createUser(app, w.fake.addUser(`old${i}`), t + 20_000, 20 + i));
    const kate = w.fake.addUser("kate");
    intake(w, [...older, createUser(app, kate, t + 25_000, 11)], minute, t + 40_000);
    for (const body of older) {
      const { detail } = JSON.parse(body) as { detail: { eventID: string } };
      put(w, `${ROOT}${eventSlotKey(detail.eventID)}`, canon({ v: 1, kind: "slot" }), t + 45_000);
    }
    await sweep(w, t + 60_000, memos);
    expect(w.fake.users.get("kate")?.attached).toEqual([DENY_ALL]);
  });

  it("leaves an event another plan claimed to that plan", async () => {
    const { w, app, memos, t } = await signedFollow();
    const hugo = w.fake.addUser("hugo");
    const minute = Math.floor((t + 25_000) / MINUTE) * MINUTE;
    const event = createUser(app, hugo, t + 25_000, 8);
    intake(w, [event], minute, t + 40_000);
    const { detail } = JSON.parse(event) as { detail: { eventID: string } };
    const slot = canon({ v: 1, kind: "slot", plan: "f".repeat(64) });
    put(w, `${ROOT}${eventSlotKey(detail.eventID)}`, slot, t + 45_000);
    await sweep(w, t + 60_000, memos);
    expect(entriesOf(w).filter((e) => e.kind === "follow_fired")).toEqual([]);
    expect(w.fake.users.get("hugo")?.attached).toEqual([]);
  });

  it("contains nothing new under the verifier's own pause, and takes the waiting event once Defend is resumed", async () => {
    const { w, app, memos, t } = await signedFollow();
    await sweep(w, t + 60_000, memos);
    await pauseLedger(w, t + 70_000);
    const iris = w.fake.addUser("iris");
    const minute = Math.floor((t + 75_000) / MINUTE) * MINUTE;
    intake(w, [createUser(app, iris, t + 75_000, 9)], minute, t + 80_000);
    await sweep(w, t + 120_000, w.memos());
    expect(entriesOf(w).filter((e) => e.kind === "follow_fired")).toEqual([]);
    expect(w.fake.users.get("iris")?.attached).toEqual([]);
    signResume(w, t + 130_000);
    await sweep(w, t + 240_000, w.memos());
    expect(kinds(w)).toContain("resumed");
    expect(entriesOf(w).filter((e) => e.kind === "follow_fired")).toHaveLength(1);
    expect(w.fake.users.get("iris")?.attached).toEqual([DENY_ALL]);
  });

  it("keeps a signed plan waiting while the verifier's own pause stands, and runs it once Defend is resumed", async () => {
    const { w, memos, t, h } = await signedFollow();
    await pauseLedger(w, t + 40_000);
    await sweep(w, t + 60_000, memos);
    expect(kinds(w)).toEqual(["paused"]);
    expect(w.fake.roles.get("app")?.attached).toEqual([]);
    signResume(w, t + 70_000);
    await sweep(w, t + 180_000, memos);
    expect(entriesOf(w).filter((e) => e.kind === "plan_accepted" && e.act_hash === h)).toHaveLength(1);
    expect(w.fake.roles.get("app")?.attached).toEqual([DENY_ALL]);
  });

  it.each(["the verifier's own", "a signed"] as const)(
    "under %s pause, a step started before it that made no call makes none and ends not started",
    async (whose) => {
      const { w, memos, t, h } = await signedFollow();
      const aws = w.aws.bind(w);
      w.aws = (...a) => {
        const real = aws(...a);
        const assumeRole: typeof real.sts.assumeRole = (i) =>
          i.roleSessionName.startsWith("wd-a-") ? Promise.reject(new Error("throttled")) : real.sts.assumeRole(i);
        return { ...real, sts: { ...real.sts, assumeRole } };
      };
      await sweep(w, t + 60_000, memos);
      w.aws = aws;
      expect(kinds(w)).toContain("plan_cursor");
      expect(kinds(w)).not.toContain("intent");
      await pauseAs(w, whose, t + 70_000);
      for (const min of [2, 5, 12, 13]) await sweep(w, t + min * MINUTE, w.memos());
      expect(kinds(w)).not.toContain("intent");
      expect(w.fake.roles.get("app")?.attached).toEqual([]);
      expect(
        entriesOf(w)
          .filter((e) => e.kind === "plan_step_outcome" && e.act_hash === h)
          .map((e) => e.step),
      ).toEqual([{ n: 1, outcome: "not_started", why: "paused" }]);
    },
  );

  it("between a release's adoption and its stack step a signed plan waits, and an accepted one starts no step", async () => {
    const { w, memos, t, h } = await signedFollow();
    const gap = async (ms: number) => {
      w.at = ms;
      w.state.clock = () => ms;
      const wiring = w.wiring({ standing_orders: () => Promise.resolve("ok") }, memos);
      await verifierWake({ ...wiring, env: () => ({ ...w.env, WD_RELEASE: "v9.9.9" }) });
      w.state.clock = null;
    };
    await gap(t + 60_000);
    expect(kinds(w)).toEqual([]);
    // The adopted verifier takes the plan, and dies before its first step starts.
    const real = Ledger.prototype.append;
    const spy = vi.spyOn(Ledger.prototype, "append").mockImplementation(function (this: Ledger, draft) {
      if (draft.kind !== "plan_cursor") return real.call(this, draft);
      return Promise.resolve({ ok: false as const, reason: "lost_race" as const });
    });
    try {
      await sweep(w, t + 120_000, memos);
    } finally {
      spy.mockRestore();
    }
    expect(entriesOf(w).filter((e) => e.kind === "plan_accepted" && e.act_hash === h)).toHaveLength(1);
    await gap(t + 180_000);
    expect(kinds(w)).not.toContain("plan_cursor");
    expect(w.fake.roles.get("app")?.attached).toEqual([]);
    await sweep(w, t + 240_000, memos);
    expect(w.fake.roles.get("app")?.attached).toEqual([DENY_ALL]);
  });

  it("writes a terminal plan's contain timeline once, which the console's strip reads, beside its terminal notice", async () => {
    const { w, memos, t, h, plan } = await signedShare();
    await sweep(w, t + 60_000, memos);
    const text = objectText(w, `defend/timeline/${h.slice(0, 12)}.json`);
    expect(text).not.toBeNull();
    const read = parseTimelines({ now_ms: t + 60_000, records: [text ?? ""] });
    expect(read?.refused).toBe(0);
    const tl = read?.records[0];
    expect(tl).toMatchObject({ plan_hash: h, plan_id: plan.plan_id, detected_by: "sweep", drill: false });
    expect(tl?.contained).toMatchObject({ state: "contained", steps_contained: 2, steps: 2 });
    // AWS's own times: the verifier's plan copy (T4), the signature (T6), the first effect (T7) and contained (T8).
    expect(tl?.marks.t4).toBe(t + 2000);
    expect(tl?.marks.t6).toBe(t + 20_000);
    expect(tl?.marks.t7).not.toBeNull();
    expect(tl?.marks.t8).not.toBeNull();
    expect(tl?.marks.t1).toBeNull();
    // Its one terminal notice, published at once and recorded beside it.
    expect(objectText(w, `defend/notices/plan-terminal/${h}.json`)).toContain('"state":"complete"');
    const notices = () => w.published.filter((m) => m.subject.startsWith(`Warden: Plan ${h.slice(0, 12)}`));
    expect(notices()).toHaveLength(1);
    // Written once: a later sweep writes neither again.
    const versions = () => w.state.objects.filter((o) => o.key === `${ROOT}defend/timeline/${h.slice(0, 12)}.json`);
    await sweep(w, t + 120_000, memos);
    expect(versions()).toHaveLength(1);
    expect(notices()).toHaveLength(1);
  });

  it("leaves an unshare's re-share to the approver at the box's end: a keeper_task entry and its act mail", async () => {
    const { w, memos, t, h } = await signedShare();
    await sweep(w, t + 60_000, memos);
    const ends = entriesOf(w)
      .filter((e) => e.kind === "plan_cursor")
      .map((e) => Date.parse(String(e.expires_at)));
    await sweep(w, Math.max(...ends) + 60_000, memos);
    const tasks = entriesOf(w).filter((e) => e.kind === "keeper_task");
    expect(tasks).toHaveLength(1);
    expect(tasks[0]).toMatchObject({
      act_hash: h,
      task: { code: "reshare_yourself", op: "reshare_snapshot", item: 2 },
    });
    // Written before the item ended, so a crash between the two never loses it.
    expect(kinds(w).indexOf("keeper_task")).toBeGreaterThan(-1);
    expect(kinds(w).indexOf("keeper_task")).toBeLessThan(kinds(w).indexOf("reverted:untag_snapshot"));
    const mail = w.published.find(
      (m) => m.subject === `Warden ALERT ${h.slice(0, 12)}` && m.message.includes(ACT_MAIL_WORDS.keeper_task),
    );
    expect(mail?.message).toContain(ACT_MAIL_WORDS.keeper_task);
    expect(mail?.message).toContain("Left to you: Give the outside accounts the volume permission");
    // Once: a later sweep records it no more.
    await sweep(w, Math.max(...ends) + 120_000, memos);
    expect(entriesOf(w).filter((e) => e.kind === "keeper_task")).toHaveLength(1);
  });
});
async function approveShareUndo(
  setup: Pick<Awaited<ReturnType<typeof signedShare>>, "w" | "memos" | "t" | "h" | "plan">,
) {
  const { w, memos, t, h, plan } = setup;
  const instance = String(JSON.parse(objectText(w, `defend/plans/${plan.plan_id}.json`) ?? "{}").instance_id);
  /** The plan page's request: the live step with the longest signed box; the verifier's answer, signed by both. */
  const ask = async (intent: "renew" | "revert", at: number, n: number) => {
    const live = new Set(entriesOf(w).flatMap((e) => (e.kind === "plan_cursor" ? [Number((e.cursor as Obj).n)] : [])));
    const step = plan.steps.filter((x) => live.has(x.n)).reduce((a, x) => (x.time_box_s > a.time_box_s ? x : a));
    const item = { action: step.act, target: step.target as unknown as Json, time_box_s: step.time_box_s };
    const id = fileRequest(w, at, intent, h, [item], instance, n);
    await sweep(w, at + 10_000, memos);
    const answer = answerOf(w, id);
    expect(refusalOf(w, id)).toBeNull();
    expect(answer).toMatchObject({ intent, evidence_check: "keeper_statement" });
    return answer as Obj;
  };
  const ut = t + 120000;
  const undo = await ask("revert", ut - 20000, 2);
  const u = { ...body(ut, { cls: "critical" }), intent: "revert", act_ref: h, plan: undo };
  const u14n = canon(u);
  // An undo is critical: the first approver signs, the second types the mailed words (the second rendering).
  put(
    w,
    `${ROOT}${requestHours(ut + 30_000)[0]}${actHash(u14n)}.json`,
    canon({ body: u, sigs: [signAct(keeperKey(w), u14n)] }),
    ut + 30_000,
  );
  await confirmAs(w, keeperKey(w, w.key2 ?? w.key), u, actHash(u14n), ut + 45_000);
  return ut;
}
it("undo remains confined to items live when accepted", async () => {
  const setup = await signedShare("same", false);
  const { w, memos, t, plan } = setup;
  await sweep(w, t + 60_000, memos);
  const ut = await approveShareUndo(setup);
  // Two approvers: no wait (the envelope's 30-minute hold is the one-approver row); every live step is undone now.
  await sweep(w, ut + 60_000, memos);
  expect(kinds(w)).toContain("reverted:detach_role_policy");

  expect(entriesOf(w).filter((e) => e.kind === "revert_accepted")).toHaveLength(1);
  cosign(w, plan, ut + 70000);
  await sweep(w, ut + 80000, w.memos());
  expect(entriesOf(w).filter((e) => e.kind === "plan_cursor")).toHaveLength(1);
  await sweep(w, ut + 90000, w.memos());
  const undone = entriesOf(w)
    .filter((e) => e.kind === "reverted")
    .map((e) => (e.call as Obj).item);
  expect(entriesOf(w).some((e) => e.kind === "applied" && (e.call as Obj).op === "reshare_snapshot")).toBe(false);
  expect(undone).toHaveLength(1);
});

it("an undone plan never starts a follow item", async () => {
  const setup = await signedFollow(),
    { w, app, memos, t } = setup;
  await sweep(w, t + 60000, memos);
  const at = (await approveShareUndo(setup)) + 60000;
  await sweep(w, at, memos);
  expect(kinds(w)).toContain("reverted:detach_role_policy");
  const bob = w.fake.addUser("bob");
  intake(w, [createUser(app, bob, at + 1000, 2)], Math.floor(at / MINUTE) * MINUTE, at + 20000);
  await sweep(w, at + 60000, w.memos());
  expect(entriesOf(w).filter((e) => e.kind === "follow_fired")).toHaveLength(0);
  expect(w.fake.users.get("bob")?.attached).toEqual([]);
});
it("resumed signed inverse creates no manual task", async () => {
  const setup = await signedShare();
  const { w, memos, t } = setup;
  await sweep(w, t + 60_000, memos);
  const ut = await approveShareUndo(setup);
  // Two approvers: no wait (the envelope's 30-minute hold is the one-approver row); every live step is undone now.
  w.state.override = (req) => {
    if (req.method !== "PUT" || !req.path.includes("/defend/ledger/")) return null;
    const e = JSON.parse(Buffer.from(req.body).toString());
    return e.kind === "applied" && (e.call as Obj).op === "reshare_snapshot" ? s3Error(403, "AccessDenied") : null;
  };
  await sweep(w, ut + 60_000, memos);
  w.state.override = null;
  expect(entriesOf(w).some((e) => e.kind === "revert_intent" && (e.call as Obj).op === "reshare_snapshot")).toBe(true);
  await sweep(w, ut + 15 * 60000, w.memos());
  expect(entriesOf(w).some((e) => e.kind === "applied" && (e.call as Obj).op === "reshare_snapshot")).toBe(true);
  expect(entriesOf(w).filter((e) => e.kind === "keeper_task")).toHaveLength(0);
});

it("holds the snapshot until a cold wake reads the restored share", async () => {
  const setup = await signedShare();
  const { w, t, memos, snap } = setup;
  await sweep(w, t + MINUTE, memos);
  const ut = await approveShareUndo(setup);
  const aws = w.aws();
  let adds = 0;
  w.aws = () => ({
    ...aws,
    ec2As: (...args) => {
      const ec2 = aws.ec2As(...args);
      return {
        ...ec2,
        modifySnapshotSharing: (id, change, items, options) => {
          if (change !== "add") return ec2.modifySnapshotSharing(id, change, items, options);
          adds++;
          return Promise.resolve({ dryRun: "no" as const, requestId: "accepted" });
        },
      };
    },
  });
  await sweep(w, ut + MINUTE, memos);
  expect(kinds(w)).not.toContain("reverted:untag_snapshot");
  expect(w.fake.snapshots.get(snap.id)?.tags.size).toBe(1);
  await sweep(w, ut + 3 * MINUTE, w.memos());
  expect(adds).toBe(1);
  w.fake.snapshots.get(snap.id)?.shares.add(OUTSIDE);
  await sweep(w, ut + 5 * MINUTE, w.memos());
  expect(kinds(w)).toContain("reverted:untag_snapshot");
  expect(adds).toBe(1);
});

it("pages a derived item as pending while its writer is unavailable", async () => {
  const { w, app, t, memos } = await signedFollow();
  const bob = w.fake.addUser("bob");
  intake(w, [createUser(app, bob, t + 25000, 1)], Math.floor((t + 25000) / MINUTE) * MINUTE, t + 40000);
  const aws = w.aws();
  w.aws = () => ({
    ...aws,
    sts: {
      ...aws.sts,
      assumeRole: (r) =>
        r.roleSessionName.startsWith("wd-a-") && r.tags?.some((x) => x.value === "bob")
          ? Promise.reject(new Error("writer unavailable"))
          : aws.sts.assumeRole(r),
    },
  });
  await sweep(w, t + MINUTE, memos);
  expect(kinds(w)).toContain("follow_fired");
  const page = w.published.find((m) => m.message.includes("Pending: 1."));
  expect(page?.message).toContain("Contained: 0.");
  expect(page?.subject).not.toContain("ACTED");
  expect(w.fake.users.get("bob")?.attached).toEqual([]);
});

it("names the derived items marked for undo when a follow is contradicted", async () => {
  const { w, app, t, memos } = await signedFollow();
  const bob = w.fake.addUser("bob");
  const at = t + 25000,
    minute = Math.floor(at / MINUTE) * MINUTE;
  intake(w, [createUser(app, bob, at, 1)], minute, t + 40000);
  await sweep(w, t + MINUTE, memos);
  expect(kinds(w)).toContain("follow_fired");
  const other = w.fake.addUser("other");
  const different = authenticEvent(createUser(app, other, at, 1), { accounts: new Set([TARGET_ACCOUNT]) });
  if (!different.ok) throw new Error("expected an authentic event");
  // The confirming index read sees the same event id bound to different event bytes.
  const earlier = minute - MINUTE;
  put(w, ROOT + indexKey(earlier, 1), serialiseIndex(earlier, [entryOf(different.event)]), t + 70000);
  await sweep(w, t + 2 * MINUTE, w.memos());
  expect(entriesOf(w).some((e) => (e.follow as Obj | undefined)?.outcome === "follow_contradicted")).toBe(true);
  const mail = w.published.find((m) => m.message.includes("Items marked for undo: 1."));
  expect(mail?.subject).toContain("ALERT");
  expect(mail?.message).not.toContain("were undone");
});

describe("one action for a resource created in the case", () => {
  const names = ["CreateRole", "CreateUser"] as const;

  async function proposed(
    name: (typeof names)[number],
    fault?:
      | "no case evidence"
      | "foreign caller"
      | "bad index"
      | "bad body"
      | "different body"
      | "recreated"
      | "too long"
      | "too short"
      | "protected"
      | "stale",
  ) {
    const w = new VerifierWorld({ held: "account", keepers: 2, witness: false });
    w.fake.addPolicy(DENY_ALL, "{}");
    const maker = w.fake.addRole("maker");
    const targetName = fault === "protected" ? "Wardensec-Deploy" : "created";
    const resource = name === "CreateRole" ? w.fake.addRole(targetName) : w.fake.addUser(targetName);
    const kind = name === "CreateRole" ? "role" : "user";
    const made = fault === "stale" ? w.at - 6 * 60 * MINUTE - MINUTE : w.at - MINUTE;
    const raw = JSON.parse(createUser(maker, resource, made, 22)).detail as Obj;
    const identity = raw.userIdentity as Obj;
    const trace = delivered({
      ...raw,
      eventName: name,
      userIdentity: { ...identity, ...(fault === "foreign caller" ? { accountId: OUTSIDE } : {}) },
      requestParameters: { [`${kind}Name`]: targetName },
      responseElements: {
        [kind]: {
          [`${kind}Name`]: targetName,
          [`${kind}Id`]: fault === "recreated" ? `${kind === "role" ? "AROA" : "AIDA"}OTHERRESOURCE001` : resource.id,
          arn: resource.arn,
          path: "/",
        },
      },
    });
    const ref = { account: TARGET_ACCOUNT, region: "us-east-1", event_id: String(raw.eventID) };
    const c = caseOf([
      actor("creator", "principal", principal("iam.role", maker.arn), {
        role_in_case: "origin",
        because: { statement_ids: ["s/creation"], events: fault === "no case evidence" ? [] : [ref] },
      }),
    ]);
    const at = w.at;
    const minute = Math.floor(made / MINUTE) * MINUTE;
    intake(w, [trace], minute, at, fault === "different body");
    if (fault === "bad index") put(w, `${ROOT}${indexKey(minute, 1)}`, "unreadable", at);
    if (fault === "bad body") put(w, `${ROOT}${bodiesKeyOf(indexKey(minute, 1))}`, "unreadable", at);
    put(w, `${ROOT}${CASES_PREFIX}${c.case_sha256}.json`, canon(c as unknown as Json), at);
    const action = actionOf(`aws.iam.${kind}.quarantine`);
    if (action === null) throw new Error("missing creation action");
    const time_box_s = fault === "too long" ? action.boxes.max_s + 1 : fault === "too short" ? 59 : 180;
    const id = ulidAt(at, 1);
    const request = canon({
      v: 1,
      kind: "defend.case_resource_request",
      instance_id: INSTALL_ID,
      created: iso(at),
      actor_sub: "keeper@example.test",
      case_id: c.case_id,
      case_sha256: c.case_sha256,
      linked: [],
      remainder_of: null,
      resource: { event_id: ref.event_id, time_box_s },
    });
    put(w, `${ROOT}${CASE_PLANS_PREFIX}${hourOf(at)}/${id}.json`, request, at);
    const memos = w.memos();
    await sweep(w, at + 1000, memos);
    return { w, at, id, memos, kind, resource, made, ref, time_box_s, act: action.id };
  }

  it.each(names)(
    "%s drafts the cited target, requires signatures, reads back the effect and undoes it",
    async (name) => {
      const { w, at, id, memos, kind, resource, made, ref, time_box_s, act } = await proposed(name);
      const parsed = parsePlan(objectText(w, `defend/plans/${id}.json`) ?? "");
      expect(parsed.ok).toBe(true);
      if (!parsed.ok) throw new Error("the verifier built no plan");
      const plan = parsed.value;
      expect(plan.follow).toBeNull();
      expect(plan.steps).toHaveLength(1);
      expect(plan.steps[0]).toMatchObject({
        act,
        tranche: "held",
        time_box_s,
        target: { arn: resource.arn, unique_id: resource.id },
        facts: { created: { by: "a/creator", at: iso(made) } },
        because: { events: [ref] },
        evidence: "indexed",
      });
      expect(writes(w)).toEqual([]);
      const hash = sign(w, plan, at + 10_000);
      await sweep(w, at + 15_000, memos);
      expect(writes(w)).toEqual([]);
      cosign(w, plan, at + 20_000);
      await sweep(w, at + 30_000, memos);
      expect(writes(w).map((call) => call.operation)).toEqual([
        name === "CreateRole" ? "AttachRolePolicy" : "AttachUserPolicy",
      ]);
      expect(resource.attached).toEqual([DENY_ALL]);
      expect(kinds(w)).toContain(`read_back_ok:attach_${kind}_policy`);
      expect(entriesOf(w).find((e) => e.kind === "read_back_ok")?.act_hash).toBe(hash);
      const end = entriesOf(w).find((e) => e.kind === "plan_cursor")?.expires_at;
      await sweep(w, Date.parse(String(end)) + 60_000, memos);
      expect(resource.attached).toEqual([]);
      expect(kinds(w)).toContain(`reverted:detach_${kind}_policy`);
    },
  );

  it.each([
    ["no case evidence", "creation_missing"],
    ["foreign caller", "creation_foreign"],
    ["bad index", "creation_unread"],
    ["bad body", "creation_unread"],
    ["different body", "creation_missing"],
    ["recreated", "creation_changed"],
    ["too long", "not_allowed"],
    ["too short", "not_allowed"],
    ["protected", "protected_target"],
    ["stale", "creation_missing"],
  ] as const)("refuses %s before writing a plan or changing the resource", async (fault, why) => {
    const { w, id } = await proposed("CreateRole", fault);
    expect(objectText(w, `defend/plans/${id}.json`)).toBeNull();
    const refusal = JSON.parse(objectText(w, `defend/plans/refused/${id}.json`) ?? "null");
    expect(refusal).toMatchObject({ why });
    if (why === "not_allowed") expect(refusal).toMatchObject({ field: "time_box_s" });
    if (why === "protected_target") {
      expect(Object.keys(refusal).sort()).toEqual(["case_id", "plan_id", "protection", "target", "v", "why"]);
      expect(refusal.field).toBeUndefined();
    }
    expect(writes(w)).toEqual([]);
  });
});

describe("installed EC2 host-isolation round trip", () => {
  const ec2HostCase = (w: VerifierWorld, hostId: string, vpc: string): CaseForDefend => {
    const member = actor(
      "host",
      "workload",
      {
        kind: "ec2.instance",
        target: {
          cloud: "aws",
          account: w.fake.account,
          region: w.fake.region,
          type: "ec2.instance",
          arn: `arn:aws:ec2:${w.fake.region}:${w.fake.account}:instance/${hostId}`,
          instance_id: hostId,
        },
        vpc_id: vpc,
        role: null,
      },
      { because: { statement_ids: ["s/host"], events: [] } },
    );
    return caseOf([member], {
      case_id: "c".repeat(64),
      case_sha256: "d".repeat(64),
      status: "suspected",
      request: {
        built_at: iso(w.at),
        urgency: "suspected",
        items: [{ act: "aws.ec2.instance.isolate", actor_id: member.actor_id, statement_ids: ["s/host"] }],
      },
    });
  };

  it("observes, signs with two keepers, isolates every ENI and metadata under scoped sessions, reads back, and undoes cleanly", async () => {
    const w = new VerifierWorld({ held: "account", keepers: 2, witness: false });
    const vpc = "vpc-0123abcd";
    const web = w.fake.addSecurityGroup(vpc, "web");
    const worker = w.fake.addSecurityGroup(vpc, "worker");
    const host = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id], [worker.id]] });
    const control = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id]] });
    const asg = w.fake.addAsg("web-asg", { min: 1, max: 4, instances: [host.id, control.id] });
    const targetArn = `arn:aws:ec2:${w.fake.region}:${w.fake.account}:instance/${host.id}`;
    const member = actor(
      "host",
      "workload",
      {
        kind: "ec2.instance",
        target: {
          cloud: "aws",
          account: w.fake.account,
          region: w.fake.region,
          type: "ec2.instance",
          arn: targetArn,
          instance_id: host.id,
        },
        vpc_id: vpc,
        role: null,
      },
      { because: { statement_ids: ["s/host"], events: [] } },
    );
    const c = caseOf([member], {
      case_id: "c".repeat(64),
      case_sha256: "d".repeat(64),
      status: "suspected",
      request: {
        built_at: iso(w.at),
        urgency: "suspected",
        items: [{ act: "aws.ec2.instance.isolate", actor_id: member.actor_id, statement_ids: ["s/host"] }],
      },
    });
    const memos = w.memos();
    const t = w.at;
    const plan = await builtPlan(w, c, t, memos);
    expect(plan.steps).toHaveLength(1);
    expect(plan.steps[0]).toMatchObject({ act: "aws.ec2.instance.isolate", tranche: "held", class: "critical" });

    // One signature leaves the held tranche pending quorum and writes nothing in AWS.
    const h = sign(w, plan, t + 20_000);
    await sweep(w, t + 30_000, memos);
    expect(writes(w)).toEqual([]);

    // Second keeper cosigns -> verifier runs prepare, tag, per-ENI isolate, disable metadata, enter standby, and readBack.
    cosign(w, plan, t + 35_000);
    await sweep(w, t + 60_000, memos);
    expect(w.refused).toEqual([]);
    expect(kinds(w)).toContain("read_back_ok:enter_standby");
    expect(kinds(w)).not.toContain("read_back_failed:enter_standby");

    // Verify exact per-step session tags were minted (wd-vpc, per-ENI wd-target, wd-asg).
    const tagMaps = w.assumes.map((a) => Object.fromEntries((a.tags ?? []).map((x) => [x.key, x.value])));
    expect(tagMaps).toContainEqual(expect.objectContaining({ "wd-mode": "prepare", "wd-vpc": vpc }));
    for (const eni of host.enis) {
      expect(tagMaps).toContainEqual(expect.objectContaining({ "wd-mode": "act", "wd-target": eni }));
    }
    expect(tagMaps).toContainEqual(expect.objectContaining({ "wd-mode": "act", "wd-asg": asg.name }));

    // Independent readback of live state: rule-free isolation SG on every ENI, metadata disabled, ASG Standby, control untouched.
    const isoGroups = [...w.fake.groups.values()].filter((g) => g.tags.get("wardensec:isolation") === vpc);
    expect(isoGroups).toHaveLength(1);
    const isoGroup = isoGroups[0];
    if (isoGroup === undefined) throw new Error("isolation group missing");
    expect(isoGroup.rules).toEqual([]);
    for (const eniId of host.enis) {
      const eni = w.fake.enis.get(eniId);
      expect(eni?.groups).toEqual([isoGroup.id]);
      expect(eni?.tags.get("wardensec:isolated")).toBe(h.slice(0, 12));
    }
    expect(host.tags.get("wardensec:isolated")).toBe(h.slice(0, 12));
    expect(host.metadata.httpEndpoint).toBe("disabled");
    expect(asg.instances.get(host.id)).toBe("Standby");
    expect(w.fake.enis.get(control.enis[0] as string)?.groups).toEqual([web.id]);
    expect(control.metadata.httpEndpoint).toBe("enabled");
    expect(control.tags.has("wardensec:isolated")).toBe(false);
    expect(asg.instances.get(control.id)).toBe("InService");

    // Signed early undo through planEnvelope restores original SGs on every ENI, metadata enabled, ASG InService, and removes hold tags.
    const ut = t + 120_000;
    const step = plan.steps[0];
    if (step === undefined) throw new Error("plan step missing");
    const item = { action: step.act, target: step.target as unknown as Json, time_box_s: step.time_box_s };
    const reqId = fileRequest(w, ut - 20_000, "revert", h, [item], INSTALL_ID, 2);
    await sweep(w, ut - 10_000, memos);
    const undoAnswer = answerOf(w, reqId);
    expect(refusalOf(w, reqId)).toBeNull();
    const u = { ...body(ut, { cls: "critical" }), intent: "revert", act_ref: h, plan: undoAnswer as Obj };
    const u14n = canon(u);
    put(
      w,
      `${ROOT}${requestHours(ut + 10_000)[0]}${actHash(u14n)}.json`,
      canon({ body: u, sigs: [signAct(keeperKey(w), u14n)] }),
      ut + 10_000,
    );
    await confirmAs(w, keeperKey(w, w.key2 ?? w.key), u, actHash(u14n), ut + 20_000);
    await sweep(w, ut + 30_000, memos);

    expect(w.refused).toEqual([]);
    expect(kinds(w)).toContain("reverted:untag_instance");
    expect(w.fake.enis.get(host.enis[0] as string)?.groups).toEqual([web.id]);
    expect(w.fake.enis.get(host.enis[1] as string)?.groups).toEqual([worker.id]);
    for (const eniId of host.enis) expect(w.fake.enis.get(eniId)?.tags.has("wardensec:isolated")).toBe(false);
    expect(host.tags.has("wardensec:isolated")).toBe(false);
    expect(host.metadata.httpEndpoint).toBe("enabled");
    expect(asg.instances.get(host.id)).toBe("InService");
    expect(w.fake.enis.get(control.enis[0] as string)?.groups).toEqual([web.id]);
    expect(control.metadata.httpEndpoint).toBe("enabled");

    // Verify revert sessions carried exact recorded wd-sg-1 tags and wd-asg tag.
    const revertTags = w.assumes
      .map((a) => Object.fromEntries((a.tags ?? []).map((x) => [x.key, x.value])))
      .filter((m) => m["wd-mode"] === "revert");
    expect(revertTags).toContainEqual(expect.objectContaining({ "wd-target": host.enis[0], "wd-sg-1": web.id }));
    expect(revertTags).toContainEqual(expect.objectContaining({ "wd-target": host.enis[1], "wd-sg-1": worker.id }));
    expect(revertTags).toContainEqual(expect.objectContaining({ "wd-asg": asg.name }));
  });

  it("consumes Watch's correlated EC2 CaseForDefend directly through the installed verifier (non-ASG) and undoes cleanly", async () => {
    const flaw: RecordLine = {
      identity: identityOf({ purl: "pkg:npm/left-pad" }),
      advisory: advisory({
        id: EXPOSURE_CVE,
        impact: "takeover",
        cvss: { v3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
        exploitation: { kev: { added: "2026-10-01", ransomware: false }, refs: [] },
      }),
    };
    const feed = () => feedBucket({ shards: { "osv-npm": [flaw] }, issued: iso(T0 - 600_000) });
    const { bucket, instance } = await runDays(feed, undefined, 2, {
      scenario: (day) => ({
        vulnExposure: {},
        ...(day === 1 ? { guardDutyInstanceActivity: { at: iso(T0 + 3_600_000), instanceId: EDGE_INSTANCE_ID } } : {}),
      }),
    });
    const caseKeys = [...bucket.objects.keys()].filter((k) => k.startsWith(`wardensec/${instance}/proposals/cases/`));
    const defendCase = caseKeys
      .map((k) => parseCaseForDefend(Buffer.from(bucket.objects.get(k) ?? []).toString("utf8")))
      .filter((r) => r.ok)
      .map((r) => r.value)
      .find((c) => c.request?.items.some((i) => i.act === "aws.ec2.instance.isolate"));
    expect(defendCase).toBeDefined();
    if (defendCase === undefined) return;
    const hostActor = defendCase.actors.find((a) => a.exact?.kind === "ec2.instance");
    if (hostActor?.exact?.kind !== "ec2.instance") throw new Error("expected ec2.instance actor");
    const targetAccount = String(hostActor.exact.target.account);

    const w = new VerifierWorld({ held: "account", keepers: 2, witness: false, targetAccount });
    const web = w.fake.addSecurityGroup(VPC_ID, "edge-web");
    const admin = w.fake.addSecurityGroup(VPC_ID, "edge-admin");
    const host = w.fake.addInstance({
      id: EDGE_INSTANCE_ID,
      vpcId: VPC_ID,
      subnetId: "subnet-0123abcd",
      interfaces: [[web.id], [admin.id]],
    });
    const control = w.fake.addInstance({
      id: INSTANCE_ID,
      vpcId: VPC_ID,
      subnetId: "subnet-0123abcd",
      interfaces: [[web.id]],
    });
    const memos = w.memos();
    const t = w.at;
    const plan = await builtPlan(w, defendCase, t, memos);
    expect(plan.steps).toHaveLength(1);
    expect(plan.steps[0]).toMatchObject({ act: "aws.ec2.instance.isolate", tranche: "held", class: "standard" });

    const h = sign(w, plan, t + 20_000);
    cosign(w, plan, t + 30_000);
    await sweep(w, t + 60_000, memos);
    expect(w.refused).toEqual([]);
    expect(kinds(w)).toContain("read_back_ok:disable_metadata");
    const isoGroups = [...w.fake.groups.values()].filter((g) => g.tags.get("wardensec:isolation") === VPC_ID);
    expect(isoGroups).toHaveLength(1);
    const isoGroup = isoGroups[0];
    if (isoGroup === undefined) throw new Error("isolation group missing");
    expect(isoGroup.rules).toEqual([]);
    for (const eniId of host.enis) expect(w.fake.enis.get(eniId)?.groups).toEqual([isoGroup.id]);
    expect(host.metadata.httpEndpoint).toBe("disabled");
    expect(w.fake.enis.get(control.enis[0] as string)?.groups).toEqual([web.id]);
    expect(control.metadata.httpEndpoint).toBe("enabled");

    const ut = t + 120_000;
    const step = plan.steps[0];
    if (step === undefined) throw new Error("plan step missing");
    const reqId = fileRequest(
      w,
      ut - 20_000,
      "revert",
      h,
      [{ action: step.act, target: step.target as unknown as Json, time_box_s: step.time_box_s }],
      INSTALL_ID,
      2,
    );
    await sweep(w, ut - 10_000, memos);
    const undoAnswer = answerOf(w, reqId);
    expect(refusalOf(w, reqId)).toBeNull();
    const u = { ...body(ut, { cls: "critical" }), intent: "revert", act_ref: h, plan: undoAnswer as Obj };
    const u14n = canon(u);
    put(
      w,
      `${ROOT}${requestHours(ut + 10_000)[0]}${actHash(u14n)}.json`,
      canon({ body: u, sigs: [signAct(keeperKey(w), u14n)] }),
      ut + 10_000,
    );
    await confirmAs(w, keeperKey(w, w.key2 ?? w.key), u, actHash(u14n), ut + 20_000);
    await sweep(w, ut + 30_000, memos);
    expect(w.refused).toEqual([]);
    expect(w.fake.enis.get(host.enis[0] as string)?.groups).toEqual([web.id]);
    expect(w.fake.enis.get(host.enis[1] as string)?.groups).toEqual([admin.id]);
    expect(host.metadata.httpEndpoint).toBe("enabled");
  }, 240_000);

  it("refuses to mark signed early EC2 undo reverted while IMDS restore is pending", async () => {
    const w = new VerifierWorld({ held: "account", keepers: 2, witness: false });
    const vpc = "vpc-0123abcd";
    const web = w.fake.addSecurityGroup(vpc, "web");
    const host = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id]] });
    const c = ec2HostCase(w, host.id, vpc);
    const memos = w.memos();
    const t = w.at;
    const plan = await builtPlan(w, c, t, memos);
    const h = sign(w, plan, t + 20_000);
    cosign(w, plan, t + 30_000);
    await sweep(w, t + 60_000, memos);
    expect(w.refused).toEqual([]);

    // Intercept ModifyInstanceMetadataOptions on restore so IMDS remains pending.
    const origIntercept = w.fake.intercept;
    w.fake.intercept = (call, go) => {
      const out = origIntercept ? origIntercept(call, go) : go();
      if (call.operation === "ModifyInstanceMetadataOptions" && host.metadata.httpEndpoint === "enabled") {
        host.metadata.state = "pending";
      }
      return out;
    };
    const ut = t + 120_000;
    const step = plan.steps[0];
    if (step === undefined) throw new Error("plan step missing");
    const reqId = fileRequest(
      w,
      ut - 20_000,
      "revert",
      h,
      [{ action: step.act, target: step.target as unknown as Json, time_box_s: step.time_box_s }],
      INSTALL_ID,
      2,
    );
    await sweep(w, ut - 10_000, memos);
    const undoAnswer = answerOf(w, reqId);
    const u = { ...body(ut, { cls: "critical" }), intent: "revert", act_ref: h, plan: undoAnswer as Obj };
    const u14n = canon(u);
    put(
      w,
      `${ROOT}${requestHours(ut + 10_000)[0]}${actHash(u14n)}.json`,
      canon({ body: u, sigs: [signAct(keeperKey(w), u14n)] }),
      ut + 10_000,
    );
    await confirmAs(w, keeperKey(w, w.key2 ?? w.key), u, actHash(u14n), ut + 20_000);
    await sweep(w, ut + 30_000, memos);
    expect(kinds(w)).toContain("revert_intent:restore_metadata");
    expect(kinds(w)).not.toContain("applied:restore_metadata");
    expect(kinds(w)).not.toContain("reverted:untag_instance");
    // Once IMDS reaches applied, a cold wake verifies readback and completes the remaining inverses to reverted.
    host.metadata.state = "applied";
    await sweep(w, ut + 150_000, w.memos());
    expect(kinds(w)).toContain("applied:restore_metadata");
    expect(kinds(w)).toContain("reverted:untag_instance");
    expect(w.fake.enis.get(host.enis[0] as string)?.groups).toEqual([web.id]);
  }, 120_000);

  it.each([
    ["IMDS restore", "ModifyInstanceMetadataOptions"],
    ["ENI restore", "ModifyNetworkInterfaceAttribute"],
  ] as const)(
    "completes signed early EC2 undo after a lost %s answer before the write lands",
    async (_label, op) => {
      const w = new VerifierWorld({ held: "account", keepers: 2, witness: false });
      const vpc = "vpc-0123abcd";
      const web = w.fake.addSecurityGroup(vpc, "web");
      const host = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id]] });
      const c = ec2HostCase(w, host.id, vpc);
      const memos = w.memos();
      const t = w.at;
      const plan = await builtPlan(w, c, t, memos);
      const h = sign(w, plan, t + 20_000);
      cosign(w, plan, t + 30_000);
      await sweep(w, t + 60_000, memos);
      expect(w.refused).toEqual([]);

      // Lose one restore write's answer before it lands; a subsequent sweep must re-issue and finish the undo.
      let lost = false;
      w.fake.intercept = (call, go) => {
        if (!lost && call.operation === op) {
          lost = true;
          throw new Error("deadline");
        }
        return go();
      };
      const ut = t + 120_000;
      const step = plan.steps[0];
      if (step === undefined) throw new Error("plan step missing");
      const reqId = fileRequest(
        w,
        ut - 20_000,
        "revert",
        h,
        [{ action: step.act, target: step.target as unknown as Json, time_box_s: step.time_box_s }],
        INSTALL_ID,
        2,
      );
      await sweep(w, ut - 10_000, memos);
      const undoAnswer = answerOf(w, reqId);
      const u = { ...body(ut, { cls: "critical" }), intent: "revert", act_ref: h, plan: undoAnswer as Obj };
      const u14n = canon(u);
      put(
        w,
        `${ROOT}${requestHours(ut + 10_000)[0]}${actHash(u14n)}.json`,
        canon({ body: u, sigs: [signAct(keeperKey(w), u14n)] }),
        ut + 10_000,
      );
      await confirmAs(w, keeperKey(w, w.key2 ?? w.key), u, actHash(u14n), ut + 20_000);
      await sweep(w, ut + 30_000, memos);
      expect(lost).toBe(true);
      for (let k = 1; k <= 6; k++) await sweep(w, ut + 30_000 + k * 600_000, w.memos());
      expect(kinds(w)).toContain("reverted:untag_instance");
      expect(host.tags.has("wardensec:isolated")).toBe(false);
      expect(host.metadata.httpEndpoint).toBe("enabled");
      expect(w.fake.enis.get(host.enis[0] as string)?.groups).toEqual([web.id]);
    },
    120_000,
  );

  it("checks every restore session before preparing isolation, including the last interface", async () => {
    const w = new VerifierWorld({ held: "account", keepers: 2, witness: false });
    const vpc = "vpc-0123abcd";
    const groups = Array.from({ length: 16 }, (_, i) => w.fake.addSecurityGroup(vpc, `group-${i}`).id);
    const host = w.fake.addInstance({
      vpcId: vpc,
      subnetId: "subnet-0123abcd",
      interfaces: [groups.slice(0, 1), groups],
    });
    const memos = w.memos();
    const t = w.at;
    const plan = await builtPlan(w, ec2HostCase(w, host.id, vpc), t, memos);
    sign(w, plan, t + 20_000);
    cosign(w, plan, t + 30_000);
    await sweep(w, t + 60_000, memos);
    const modes = w.assumes.map((a) => a.tags?.find((x) => x.key === "wd-mode")?.value);
    expect(modes).toContain("revert");
    expect(modes).not.toContain("prepare");
    expect(modes).not.toContain("act");
    expect(writes(w)).toEqual([]);
    expect(host.tags.has("wardensec:isolated")).toBe(false);
  });

  it("finishes compensation and removes hold tags when forward isolate_enis is refused on PriorChanged", async () => {
    const w = new VerifierWorld({ held: "account", keepers: 2, witness: false });
    const vpc = "vpc-0123abcd";
    const web = w.fake.addSecurityGroup(vpc, "web");
    const other = w.fake.addSecurityGroup(vpc, "other");
    const host = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id]] });
    const c = ec2HostCase(w, host.id, vpc);
    const memos = w.memos();
    const t = w.at;
    const plan = await builtPlan(w, c, t, memos);
    let tagsSeen = 0;
    w.fake.intercept = (call, go) => {
      const out = go();
      if (call.operation === "CreateTags" && ++tagsSeen === 2) {
        const e = w.fake.enis.get(host.enis[0] as string);
        if (e !== undefined) e.groups = [other.id];
      }
      return out;
    };
    sign(w, plan, t + 20_000);
    cosign(w, plan, t + 30_000);
    await sweep(w, t + 60_000, memos);
    for (let k = 1; k <= 4; k++) await sweep(w, t + 60_000 + k * 600_000, w.memos());
    const e = w.fake.enis.get(host.enis[0] as string);
    expect(kinds(w)).toContain("applied:untag_instance");
    expect(kinds(w)).toContain("compensated:isolate_enis");
    expect(host.tags.has("wardensec:isolated")).toBe(false);
    expect(e?.tags.has("wardensec:isolated")).toBe(false);
    // Compensation must leave the operator's new group untouched.
    expect(e?.groups).toEqual([other.id]);
  }, 120_000);

  it.each([
    ["before landing", false, 0],
    ["after landing", true, 0],
    ["before landing after forward window", false, 6 * 3_600_000],
    ["after landing after forward window", true, 6 * 3_600_000],
  ] as const)(
    "compensates isolate_enis after a lost tag answer (%s) without stranding the hold",
    async (_label, land, gap) => {
      const w = new VerifierWorld({ held: "account", keepers: 2, witness: false });
      const vpc = "vpc-0123abcd";
      const web = w.fake.addSecurityGroup(vpc, "web");
      const other = w.fake.addSecurityGroup(vpc, "other");
      const host = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id]] });
      const c = ec2HostCase(w, host.id, vpc);
      const memos = w.memos();
      const t = w.at;
      const plan = await builtPlan(w, c, t, memos);
      let tagsSeen = 0;
      w.fake.intercept = (call, go) => {
        if (call.operation === "CreateTags" && ++tagsSeen === 2) {
          const e = w.fake.enis.get(host.enis[0] as string);
          if (e !== undefined) e.groups = [other.id];
          if (land) go();
          throw new Error("deadline");
        }
        return go();
      };
      sign(w, plan, t + 20_000);
      cosign(w, plan, t + 30_000);
      await sweep(w, t + 60_000, memos);
      for (let k = 1; k <= 8; k++) await sweep(w, t + 60_000 + gap + k * 120_000, w.memos());
      for (let k = 1; k <= 6; k++) await sweep(w, t + 60_000 + gap + 960_000 + k * 600_000, w.memos());
      const e = w.fake.enis.get(host.enis[0] as string);
      expect(kinds(w)).toContain("applied:untag_instance");
      expect(host.tags.has("wardensec:isolated")).toBe(false);
      expect(e?.tags.has("wardensec:isolated")).toBe(false);
      expect(e?.groups).toEqual([other.id]);
    },
    120_000,
  );

  it("keeps EC2 isolation in place when a responder detaches the host from its bound Auto Scaling group", async () => {
    const w = new VerifierWorld({ held: "account", keepers: 2, witness: false });
    const vpc = "vpc-0123abcd";
    const web = w.fake.addSecurityGroup(vpc, "web");
    const worker = w.fake.addSecurityGroup(vpc, "worker");
    const host = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id], [worker.id]] });
    const control = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id]] });
    const asg = w.fake.addAsg("web-asg", { min: 1, max: 4, instances: [host.id, control.id] });
    const c = ec2HostCase(w, host.id, vpc);
    const memos = w.memos();
    const t = w.at;
    const plan = await builtPlan(w, c, t, memos);
    expect(plan.steps).toHaveLength(1);
    expect(plan.steps[0]).toMatchObject({ act: "aws.ec2.instance.isolate", tranche: "held", class: "critical" });

    sign(w, plan, t + 20_000);
    await sweep(w, t + 30_000, memos);
    expect(writes(w)).toEqual([]);
    // Responder detaches the host while waiting for the second keeper signature.
    asg.instances.delete(host.id);
    cosign(w, plan, t + 40_000);
    await sweep(w, t + 60_000, memos);
    expect(kinds(w)).toContain("read_back_ok:enter_standby");
    expect(kinds(w)).not.toContain("compensated:enter_standby");
    // Isolation remains in place across follow-up sweeps inside the box.
    for (let k = 1; k <= 4; k++) await sweep(w, t + 60_000 + k * 600_000, w.memos());
    const groups = host.enis.map((id) => w.fake.enis.get(id)?.groups);
    expect(groups).not.toEqual([[web.id], [worker.id]]);
    expect(kinds(w)).toContain("confirmed:isolate_enis");
    expect(kinds(w)).not.toContain("deviation:isolate_enis");
    expect(host.metadata.httpEndpoint).toBe("disabled");
    expect(host.tags.has("wardensec:isolated")).toBe(true);
    expect(kinds(w)).not.toContain("compensated:enter_standby");
  }, 120_000);
});

describe("the separate scheduled plan handler", () => {
  const index = (w: VerifierWorld, cases: CaseForDefend[]) => {
    const id = ulidAt(w.at, 5);
    const rows = cases.map((c) => ({
      case_id: c.case_id,
      case_sha256: c.case_sha256,
      status: c.status,
      severity: "high",
      phase: "live",
      opened_at: c.updated_at,
      updated_at: c.updated_at,
      merged_from: [],
      seed_fingerprints: [c.case_id],
    }));
    put(
      w,
      `${ROOT}runs/${id}.cases.json`,
      JSON.stringify({ v: 1, run_id: id, at: new Date(w.at).toISOString(), cases: rows }),
      w.at,
    );
  };

  function view(w: VerifierWorld, c: CaseForDefend, remainder_of: string | null = null, at = w.at) {
    const id = ulidAt(at, 4);
    put(
      w,
      `${ROOT}${CASE_PLANS_PREFIX}${hourOf(at)}/${id}.json`,
      canon({
        v: 1,
        kind: "defend.case_plan_request",
        instance_id: INSTALL_ID,
        case_id: c.case_id,
        case_sha256: c.case_sha256,
        linked: [],
        remainder_of,
        actor_sub: "keeper@example.test",
        created: new Date(at).toISOString().replace(/\.\d{3}Z$/, "Z"),
      }),
      at,
    );
    return id;
  }

  function changed(w: VerifierWorld, c: CaseForDefend) {
    const next = { ...c, case_sha256: "9".repeat(64) };
    put(w, `${ROOT}${CASES_PREFIX}${next.case_sha256}.json`, canon(next as unknown as Json), w.at);
    index(w, [next]);
    return next;
  }

  async function setup(extra = false, seeded?: { w: VerifierWorld; c: CaseForDefend; first: ResponsePlan }) {
    const w = seeded?.w ?? new VerifierWorld({ held: "account" });
    const alice = caseFor(w.fake.addUser("alice").arn, "1", "2");
    const bob = actor("bob", "principal", principal("iam.user", `arn:aws:iam::${TARGET_ACCOUNT}:user/bob`));
    const c = seeded?.c ?? (extra ? { ...alice, actors: [...alice.actors, bob] } : alice);
    const first = seeded?.first ?? (await builtPlan(w, c, w.at, w.memos()));
    w.at = Date.parse(first.expires_at);
    w.state.clock = () => w.at;
    w.assumes.length = 0;
    const plans = () =>
      w.state.objects.flatMap((o) => {
        if (!/^defend\/plans\/[0-9A-Z]{26}\.json$/.test(o.key.slice(ROOT.length))) return [];
        const parsed = parsePlan(o.body.toString("utf8"));
        if (!parsed.ok) throw new Error("invalid replacement");
        return [parsed.value];
      });
    const wake = async () => {
      const start = w.state.requests.length;
      const mockEnv = vi.spyOn(inputs, "processEnv").mockReturnValue(w.env);
      const mockAws = vi.spyOn(ports, "verifierAws").mockReturnValue(w.aws());
      const clock = vi.spyOn(Date, "now").mockImplementation(() => w.at);
      try {
        await planHandler({ case_id: "untrusted" });
      } finally {
        clock.mockRestore();
        mockEnv.mockRestore();
        mockAws.mockRestore();
      }
      for (const r of w.state.requests.slice(start)) {
        const key = new URLSearchParams(r.queryString).get("prefix") ?? decodeURIComponent(r.path.slice(1));
        expect(key.startsWith(ROOT)).toBe(true);
        expect(key.slice(ROOT.length)).not.toBe("defend/plans/");
        expect(key.slice(ROOT.length)).toMatch(
          r.method === "PUT" ? /^defend\/plans\// : /^(runs|defend|console\/defend|proposals\/cases)\//,
        );
        if (r.method === "PUT") expect(r.headers["if-none-match"]).toBe("*");
      }
      for (const a of w.assumes) expect(a.tags?.find((t) => t.key === "wd-mode")?.value).toBe("observe");
    };
    return { w, c, first, wake, plans };
  }

  // The signed list may name a cluster access entry's role by its unique id alone, which only a read of the role shows.
  it.each([
    [false, ["aws.eks.access_entry.suspend", "aws.s3.bucket.block_public", "k8s.pod.isolate"]],
    [true, ["aws.s3.bucket.block_public", "k8s.pod.isolate"]],
  ])(
    "rebuilds scoped steps through the scheduled observation ports; the entry's role protected: %s",
    async (listed, acts) => {
      const account = TARGET_ACCOUNT,
        region = "us-east-1",
        cluster = "prod";
      const arn = `arn:aws:eks:${region}:${account}:cluster/${cluster}`;
      const w = new VerifierWorld({
        held: "account",
        clusters: [arn],
        classes: ["identity", "contain", "exposure"],
        settings: listed ? { protected_add: ["AROAPROTECTED0000000"] } : {},
      });
      w.fake.addRole("app", { id: "AROAPROTECTED0000000" });
      const pod: DefendTarget = { ...podTarget("api"), cluster_arn: arn };
      const a = actor("work", "workload", { kind: "k8s.pod", target: pod, node: null, role: null });
      const c = caseOf([a]);
      const entry: DefendTarget = {
        cloud: "aws",
        type: "eks.access_entry",
        account,
        region,
        cluster,
        principal_arn: `arn:aws:iam::${account}:role/app`,
        arn: `arn:aws:eks:${region}:${account}:access-entry/prod/role/${account}/app/1`,
      };
      const bucket: DefendTarget = {
        cloud: "aws",
        type: "s3.bucket",
        region: "global",
        account,
        arn: "arn:aws:s3:::shop-assets",
        bucket: "shop-assets",
      };
      const edge = { by: a.actor_id, attacker_created: false, shared_role_test_passed: false, because: a.because };
      const edges: SecureEdge[] = [
        { ...edge, kind: "open_bucket", target: bucket },
        { ...edge, kind: "grant_access_entry", target: entry },
      ];
      const now = new Date(w.at).toISOString().replace(".000Z", "Z");
      const input = planInput(c, { edges });
      const first = built(
        buildResponsePlan({
          ...input,
          now,
          plan_id: ulidAt(w.at, 1),
          instance_id: INSTALL_ID,
          hub_account_id: ACCOUNT,
          observations: new Map(
            [...input.observations].map(([k, o]) => [k, { ...o, dry_run: { ...o.dry_run, at: now } }]),
          ),
        }),
      );
      expect(first.steps).toHaveLength(3);
      put(w, `${ROOT}${CASES_PREFIX}${c.case_sha256}.json`, canon(c), w.at);
      put(w, `${ROOT}defend/plans/${first.plan_id}.json`, canon(first), w.at);
      put(w, ROOT + currentPlanKey(c.case_id), currentPlanBytes(c.case_id, first.plan_id).toString("utf8"), w.at);
      indexAll(w, c, w.at);
      const { wake, plans } = await setup(false, { w, c, first });
      index(w, [c]);
      view(w, c);
      const metadata = { name: pod.name, uid: pod.uid, namespace: pod.namespace, resourceVersion: "7" } as Obj;
      const getObject = vi.fn((path: string) =>
        Promise.resolve<Obj>(
          path.endsWith("/networkpolicies")
            ? { kind: "NetworkPolicyList", metadata: {}, items: [] }
            : { kind: "Pod", apiVersion: "v1", metadata, spec: {} },
        ),
      );
      const describeEntry = vi.fn().mockResolvedValue({
        accessEntryArn: entry.arn,
        principalArn: entry.principal_arn,
        username: "app",
        type: "STANDARD",
        kubernetesGroups: [],
        tags: {},
      });
      const listPolicies = vi.fn().mockResolvedValue({ items: [], next: null });
      const getBlock = vi.fn().mockResolvedValue({ region, block: null });
      const write = vi.fn();
      const aws = w.aws.bind(w);
      vi.spyOn(w, "aws").mockImplementation((...args) => ({
        ...aws(...args),
        kubeAs: () => ({ getObject, write }),
        entryAs: () => ({ describeEntry, listPolicies, tagEntry: write, updateEntry: write, changePolicy: write }),
        bucketAs: () => ({ getBlock, setBlock: write }),
      }));
      await wake();
      expect(
        plans()
          .find((plan) => plan.plan_id !== first.plan_id)
          ?.steps.map((s) => s.act)
          .sort(),
      ).toEqual(acts);
      // The pod, then the namespace's other network policies.
      expect(getObject).toHaveBeenCalledTimes(2);
      expect(getBlock).toHaveBeenCalledOnce();
      // A protected role's entry is dropped before the cluster is asked about it.
      for (const read of [describeEntry, listPolicies]) expect(read).toHaveBeenCalledTimes(listed ? 0 : 1);
      expect(write).not.toHaveBeenCalled();
    },
  );

  it("re-observes an expired unsigned plan once and publishes a readable current plan without overwriting", async () => {
    const { w, c, first, wake, plans } = await setup();
    const nextCase = changed(w, c);
    w.at -= 1000;
    await wake();
    expect(plans()).toEqual([first]);
    w.at += 1000;
    await wake();
    expect(plans()).toHaveLength(2);
    const next = plans().find((p) => p.plan_id !== first.plan_id);
    expect(next?.nonce).not.toBe(first.nonce);
    expect(next?.steps[0]?.target).toEqual(first.steps[0]?.target);
    expect(Date.parse(next?.created ?? "")).toBe(w.at);
    expect(w.assumes.length).toBeGreaterThan(0);
    const pointers = w.state.objects.filter((o) => o.key.startsWith(ROOT + currentPlanKey(c.case_id).slice(0, -5)));
    expect(pointers).toHaveLength(2);
    expect(new Set(pointers.map((o) => readCurrentPlan(c.case_id, o.body)))).toEqual(
      new Set([first.plan_id, next?.plan_id]),
    );
    await wake();
    expect(plans()).toHaveLength(2);
    const store = {
      prefix: ROOT.slice(0, -1),
      listKeys: async (prefix: string) => ({
        keys: w.state.objects.map((o) => o.key).filter((k) => k.startsWith(prefix)),
        complete: prefix !== `${ROOT}defend/plans/current/`,
      }),
      getBytes: async (key: string) => w.state.latest(key)?.body ?? null,
    };
    const snapshot = await currentPlansOf(
      { withProfile: () => store } as never,
      { cases: [{ case: nextCase, case_sha256: nextCase.case_sha256 }], notices: [] } as never,
      { instance_id: INSTALL_ID, hub: first.hub_account_id, now_ms: w.at },
    );
    expect(snapshot.get(c.case_id)?.plan_id).toBe(next?.plan_id);
  });

  it.each(["denied", "truncated"])(
    "surfaces a %s case pointer listing to the scanner without reading an older pointer",
    async (fault) => {
      const { c, first, w } = await setup();
      const denied = new Error("AccessDenied");
      const store = {
        prefix: ROOT.slice(0, -1),
        listKeys: vi.fn((dir: string, options?: { keepPartial?: true }) => {
          if (fault === "denied" && !options?.keepPartial) return Promise.reject(denied);
          return Promise.resolve({ keys: [`${dir}20261005120000-${first.plan_id}.json`], complete: false });
        }),
        getBytes: vi.fn(),
      };
      const read = currentPlansOf(
        { withProfile: () => store } as never,
        { cases: [{ case: c, case_sha256: c.case_sha256 }], notices: [] } as never,
        { instance_id: INSTALL_ID, hub: first.hub_account_id, now_ms: w.at },
      );
      if (fault === "denied") await expect(read).rejects.toBe(denied);
      else await expect(read).rejects.toThrow(/incomplete/i);
      expect(store.listKeys.mock.calls[0]?.[0]).toBe(`${ROOT}defend/plans/current/${c.case_id}/`);
      expect(store.getBytes).not.toHaveBeenCalled();
    },
  );

  it("rebuilds a viewed case outside the top three but leaves other low-ranked cases alone", async () => {
    const { w, c, wake, plans } = await setup();
    const high = ["0", "1", "2"].map((d) => ({ ...c, case_id: "0".repeat(63) + d }));
    index(w, [...high, c]);
    await wake();
    expect(plans()).toHaveLength(1);
    const id = view(w, c);
    await wake();
    await sweep(w, w.at + 1000, w.memos());
    expect(plans()).toHaveLength(2);
    expect(plans().some((p) => p.plan_id === id)).toBe(true);
  });

  it("does not treat a pre-expiry view or an answered request as a new view", async () => {
    const { w, c, first, wake, plans } = await setup();
    index(w, [c]);
    view(w, c, null, w.at - 1000);
    await wake();
    expect(plans()).toEqual([first]);
    const id = view(w, c);
    put(
      w,
      `${ROOT}defend/plans/refused/${id}.json`,
      canon({ v: 1, plan_id: id, case_id: c.case_id, why: "unread" }),
      w.at,
    );
    await wake();
    expect(plans()).toEqual([first]);
  });

  it("leaves a view that step 11 answered alone", async () => {
    const { w, c, wake, plans } = await setup();
    index(w, [c]);
    const id = view(w, c);
    await sweep(w, w.at + 1000, w.memos());
    await wake();
    expect(plans()).toHaveLength(2);
    expect(plans().some((p) => p.plan_id === id)).toBe(true);
  });

  it("preserves an unserved actor from the same case version in a console remainder", async () => {
    const { w, c, first, wake, plans } = await setup(true);
    expect(first.steps.flatMap((s) => s.actor_ids)).toEqual(["a/alice"]);
    w.fake.addUser("bob");
    const id = view(w, c, first.plan_id);
    await sweep(w, w.at + 1000, w.memos());
    const rest = plans().find((p) => p.plan_id === id);
    if (!rest) throw new Error("missing console remainder");
    expect(rest.steps.flatMap((s) => s.actor_ids)).toEqual(["a/bob"]);
    w.at = Date.parse(rest.expires_at);
    changed(w, c);
    await wake();
    expect(
      plans()
        .filter((p) => p.plan_id !== first.plan_id)
        .map((p) => p.steps.flatMap((s) => s.actor_ids)),
    ).toEqual([["a/bob"], ["a/bob"]]);
  });

  it("keeps three stale cases bounded for 24 hours and a new active case signable", async () => {
    const { w, c, wake, plans } = await setup();
    const others = ["3", "4"].map((d) => ({
      ...c,
      case_id: d.repeat(64),
      case_sha256: d.repeat(64),
      status: "suspected" as const,
    }));
    for (const other of others) await builtPlan(w, other, w.at + MIN, w.memos());
    w.at += 15 * MIN;
    index(w, [c, ...others]);
    const start = w.at;
    for (let tick = 0; tick < 96; tick++) {
      w.at = start + tick * 15 * MIN;
      await wake();
    }
    expect(plans()).toHaveLength(3);
    expect(w.state.objects.filter((o) => o.key.startsWith(`${ROOT}defend/plans/current/`))).toHaveLength(3);
    const fresh = await builtPlan(
      w,
      { ...c, case_id: "5".repeat(64), case_sha256: "6".repeat(64) },
      start + DAY,
      w.memos(),
    );
    const h = await consoleHarness([], { instance: INSTALL_ID, empty: true });
    h.clock.now = new Date(w.at);
    h.deps.authority = {
      fold: async () => foldNow(w.L),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
      invoke: () => Promise.reject(new Error("unexpected write")),
    } as Harness["deps"]["authority"];
    for (const o of w.state.objects.filter((o) => o.key.startsWith(`${ROOT}defend/plans/`)))
      await h.state.putBytesConditional(o.key, o.body, "application/json", { ifNoneMatch: true });
    const page = await h.get(ALICE, `/defend/plans/${fresh.plan_id}/sign`);
    expect(page.body).toContain('id="signer-handoff"');
  });

  it("waits for the signed plan's terminal notice, then plans only newly arrived actors, once", async () => {
    const { w, c, first, wake, plans } = await setup();
    const hash = sign(w, first, Date.parse(first.created) + 1000);
    const bob = w.fake.addUser("bob");
    const grown = caseOf([...c.actors, actor("bob", "principal", principal("iam.user", bob.arn))], {
      case_id: c.case_id,
      case_sha256: "4".repeat(64),
      updated_at: new Date(w.at).toISOString().replace(/\.\d{3}Z$/, "Z"),
    });
    put(w, `${ROOT}${CASES_PREFIX}${grown.case_sha256}.json`, canon(grown as unknown as Json), w.at);
    index(w, [grown]);
    await wake();
    expect(plans()).toHaveLength(1);
    const notice = terminalNotice({ plan: first, plan_hash: hash, entries: [], signed: true, now: w.at });
    if (!notice) throw new Error("expected terminal plan");
    put(w, ROOT + terminalNoticeKey(hash), terminalNoticeBytes(notice).toString("utf8"), w.at);
    await wake();
    const rest = plans().find((p) => p.plan_id !== first.plan_id);
    expect(rest?.case_sha256).toBe(grown.case_sha256);
    expect(rest?.steps.flatMap((s) => s.actor_ids)).toEqual(["a/bob"]);
    await wake();
    expect(plans()).toHaveLength(2);
    w.at += 16 * MIN;
    view(w, grown);
    await wake();
    expect(
      plans()
        .filter((p) => p.plan_id !== first.plan_id)
        .map((p) => p.steps.flatMap((s) => s.actor_ids)),
    ).toEqual([["a/bob"], ["a/bob"]]);
  });

  it("finishes a lost pointer write on retry without issuing a second plan", async () => {
    const { w, c, wake, plans } = await setup();
    changed(w, c);
    const prefix = `${ROOT}${currentPlanKey(c.case_id).slice(0, -5)}/`;
    w.state.override = (req) =>
      req.method === "PUT" && decodeURIComponent(req.path.slice(1)).startsWith(prefix)
        ? s3Error(403, "AccessDenied")
        : null;
    await wake();
    expect(plans()).toHaveLength(2);
    expect(w.state.objects.some((o) => o.key.startsWith(prefix))).toBe(false);
    w.state.override = null;
    await wake();
    expect(w.state.objects.filter((o) => o.key.startsWith(prefix))).toHaveLength(1);
    expect(plans()).toHaveLength(2);
  });

  it("rechecks for a signature arriving while a refresh observes live state", async () => {
    const { w, c, wake, first, plans } = await setup();
    changed(w, c);
    let arrived = false;
    w.state.override = (req) => {
      if (
        !arrived &&
        w.assumes.length > 0 &&
        new URLSearchParams(req.queryString).get("prefix") === `${ROOT}defend/plans/current/${c.case_id}`
      ) {
        arrived = true;
        sign(w, first, w.at);
      }
      return null;
    };
    await wake();
    expect(arrived).toBe(true);
    expect(plans()).toEqual([first]);
  });

  it.each(["index", "case", "plan", "pointer"])("fails closed on malformed %s bytes", async (fault) => {
    const { w, c, first, wake, plans } = await setup();
    changed(w, c);
    const prefix = {
      index: "runs/",
      case: CASES_PREFIX + "9".repeat(64),
      plan: `defend/plans/${first.plan_id}.json`,
      pointer: currentPlanKey(c.case_id),
    }[fault];
    const row = w.state.objects.find((o) => o.key.startsWith(ROOT + prefix));
    if (!row) throw new Error("missing stored fixture");
    row.body.fill(0);
    const before = w.state.objects.length;
    await wake();
    expect(w.state.objects).toHaveLength(before);
    if (fault !== "plan") expect(plans()).toEqual([first]);
  });

  it.each(["closed", "index", "case", "pointer", "plan", "signature", "evidence", "tamper", "authority", "write"])(
    "keeps the original state on a closed case or failed %s check",
    async (fault) => {
      const { w, c, first, wake, plans } = await setup();
      changed(w, fault === "closed" ? { ...c, status: "closed" } : c);
      const keys: Record<string, string> = {
        index: "runs/",
        case: CASES_PREFIX,
        pointer: currentPlanKey(c.case_id),
        plan: `defend/plans/${first.plan_id}.json`,
        signature: SIGNED_PLANS_PREFIX,
        evidence: INDEX_ROOT,
      };
      if (fault === "tamper") w.state.put(ROOT + currentPlanKey(c.case_id), "{}");
      if (fault === "authority") w.authority.override = () => s3Error(403, "AccessDenied");
      let hit = false;
      w.state.override = (r) => {
        const key = new URLSearchParams(r.queryString).get("prefix") ?? decodeURIComponent(r.path.slice(1));
        if (fault === "write" ? r.method === "PUT" : keys[fault] && key.startsWith(ROOT + keys[fault])) {
          hit = true;
          return s3Error(403, "AccessDenied");
        }
        return null;
      };
      const n = w.state.objects.length;
      await wake();
      if (keys[fault] || fault === "write") expect(hit).toBe(true);
      expect(plans()).toEqual([first]);
      expect(w.state.objects).toHaveLength(n);
    },
  );
});

/** Enter through the queue and Lambda adapters. The planner has no test-only access to the raw events. */
async function deliverThroughIntake(w: VerifierWorld, bodies: string[]) {
  const queue = String(w.env.WD_INTAKE_QUEUE);
  for (const b of bodies) w.send(queue, b);
  await w.intake();
  expect(w.onQueue(queue)).toBe(0);
}

describe("live changes through the installed plan readers", () => {
  it.each([
    ["snapshot", "undo"],
    ["image", "undo"],
    ["snapshot", "expiry"],
    ["image", "expiry"],
  ] as const)("plans a proven %s share and preserves signed-only rollback at %s", async (kind, end) => {
    const w = new VerifierWorld({
      held: "account",
      keepers: 2,
      witness: false,
      classes: ["identity", "contain", "exposure"],
    });
    w.fake.addPolicy(DENY_ALL, "{}");
    const app = w.fake.addRole("app");
    const memos = w.memos(),
      t = w.at;
    const asset =
      kind === "snapshot" ? w.fake.addSnapshot([TARGET_ACCOUNT, OUTSIDE]) : w.fake.addImage([TARGET_ACCOUNT, OUTSIDE]);
    const shared = (kind === "snapshot" ? w.fake.snapshots : w.fake.images).get(asset.id)?.shares;
    const who = w.fake.addUser("other");
    const event = JSON.parse(createUser(app, who, t, 1)).detail;
    const change = delivered({
      ...event,
      eventSource: "ec2.amazonaws.com",
      eventName: kind === "snapshot" ? "ModifySnapshotAttribute" : "ModifyImageAttribute",
      requestParameters: {
        [`${kind}Id`]: asset.id,
        [kind === "snapshot" ? "createVolumePermission" : "launchPermission"]: {
          add: { items: [{ userId: OUTSIDE }] },
        },
      },
      responseElements: { _return: true },
    });
    const ref = { account: TARGET_ACCOUNT, region: "us-east-1", event_id: event.eventID };
    const c = caseOf([
      actor("app", "principal", principal("iam.role", app.arn), {
        facts: { shared_role_test_passed: true },
        because: { statement_ids: ["s/app"], events: [ref] },
      }),
    ]);
    await deliverThroughIntake(w, [change]);
    const plan = await builtPlan(w, c, t, memos, true);
    expect(plan.steps.find((step) => step.stage === "secure")).toMatchObject({
      act: `aws.ec2.${kind}.unshare`,
      tranche: "held",
      target: { arn: asset.arn },
      undo: { inverse_rule: "reshare_signed_only" },
    });
    expect(shared).toEqual(new Set([TARGET_ACCOUNT, OUTSIDE]));
    const h = sign(w, plan, t + 20000);
    cosign(w, plan, t + 30000);
    await sweep(w, t + MINUTE, memos);
    expect(shared).toEqual(new Set([TARGET_ACCOUNT]));
    if (end === "expiry") {
      await sweep(w, t + 25 * 3600000, memos);
      expect(shared).toEqual(new Set([TARGET_ACCOUNT]));
      expect(kinds(w)).not.toContain(`applied:reshare_${kind}`);
      expect(entriesOf(w).find((e) => e.kind === "keeper_task")?.task).toMatchObject({
        code: "reshare_yourself",
        op: `reshare_${kind}`,
      });
      return;
    }
    const ut = await approveShareUndo({ w, t, h, plan, memos });
    await sweep(w, ut + MINUTE, memos);
    expect(shared).toEqual(new Set([TARGET_ACCOUNT, OUTSIDE]));
    expect(kinds(w)).toContain(`applied:reshare_${kind}`);
  });

  it.each(["valid", "forged", "foreign", "deleted", "bucket_unread", "acl_unread"] as const)(
    "requires attributable retained events before a bucket or access-entry repair (%s)",
    async (mode) => {
      const region = "us-east-1",
        cluster = "work",
        prefix = `arn:aws:eks:${region}:${TARGET_ACCOUNT}`;
      const w = new VerifierWorld({
        held: "account",
        classes: ["identity", "contain", "exposure"],
        settings: { block_sets: mode === "acl_unread" },
        clusters: [`${prefix}:cluster/${cluster}`],
      });
      const t = w.at,
        app = w.fake.addRole("app"),
        grantee = w.fake.addRole("grantee");
      const accessEntryArn = `${prefix}:access-entry/work/role/${TARGET_ACCOUNT}/grantee/0a1b2c3d`;
      const principalArn = grantee.arn;
      const grant = {
        accessEntryArn,
        principalArn,
        clusterName: cluster,
        username: "grantee",
        kubernetesGroups: ["operators"],
        tags: {},
        type: "STANDARD",
      };
      const aws = w.aws.bind(w),
        write = vi.fn();
      vi.spyOn(w, "aws").mockImplementation((...args) => ({
        ...aws(...args),
        bucketAs: () => ({
          getBlock: () =>
            mode === "bucket_unread" ? Promise.reject(new Error("gone")) : Promise.resolve({ region, block: null }),
          setBlock: write,
        }),
        wafAs: (k, r) => ({ ...aws(...args).wafAs(k, r), listWebACLs: () => Promise.reject(new Error("ACL unread")) }),
        entryAs: () => ({
          describeEntry: () => (mode === "deleted" ? Promise.reject(new Error("deleted")) : Promise.resolve(grant)),
          listPolicies: async () => ({ items: [], next: null }),
          tagEntry: write,
          updateEntry: write,
          changePolicy: write,
        }),
      }));
      const f = (n: number) =>
        JSON.parse(createUser(mode === "foreign" ? grantee : app, w.fake.addUser(`user${n}`), t, n)).detail;
      const changes = [
        {
          ...f(1),
          eventName: "DeleteBucketPublicAccessBlock",
          eventSource: "s3.amazonaws.com",
          requestParameters: { bucketName: "team-assets" },
          responseElements: null,
        },
        {
          ...f(2),
          eventName: "CreateAccessEntry",
          eventSource: "eks.amazonaws.com",
          requestParameters: { clusterName: cluster, principalArn },
          responseElements: { accessEntry: grant },
        },
      ];
      const c = caseOf([
        actor("app", "principal", principal("iam.role", app.arn), {
          because: {
            statement_ids: ["s/app"],
            events: changes.map((e) => ({ account: TARGET_ACCOUNT, region, event_id: e.eventID })),
          },
        }),
      ]);
      const bodies = changes.map((e) => delivered({ ...e, sourceIPAddress: "198.50.113.9" }));
      if (mode === "forged") intake(w, bodies, Math.floor(t / MINUTE) * MINUTE, t, true);
      else await deliverThroughIntake(w, bodies);
      const plan = await builtPlan(w, c, t, w.memos(), true);
      expect(plan.steps.some((s) => s.stage === "contain" && s.target.arn === app.arn)).toBe(true);
      expect(
        plan.steps
          .filter((s) => s.stage === "secure")
          .map((s) => s.act)
          .sort(),
      ).toEqual(
        mode === "forged" || mode === "foreign"
          ? []
          : [
              ...(mode === "deleted" ? [] : ["aws.eks.access_entry.suspend"]),
              ...(mode === "bucket_unread" ? [] : ["aws.s3.bucket.block_public"]),
            ],
      );
      expect(write).not.toHaveBeenCalled();
    },
  );

  it.each([
    "available",
    "managed",
    "foreign",
    "deferred_asg",
    "deferred_node",
    "deferred_groups",
    "deferred_unchanged",
    "deferred_foreign",
  ] as const)("follows a newly launched instance only with live ownership and group pins (%s)", async (mode) => {
    const { w, app, memos, t, h } = await signedFollow(["aws.ec2.instance.isolate"]);
    const vpcId = "vpc-0123abcd",
      group = w.fake.addSecurityGroup(vpcId, "work");
    const host = w.fake.addInstance({ vpcId, subnetId: "subnet-0123abcd", interfaces: [[group.id]] });
    if (mode === "managed") w.fake.addAsg("pool", { min: 1, max: 2, instances: [host.id] });
    let foreign = mode === "foreign";
    if (mode === "foreign" || mode === "deferred_foreign") {
      const aws = w.aws.bind(w);
      vi.spyOn(w, "aws").mockImplementation((...args) => {
        const io = aws(...args);
        return {
          ...io,
          ec2As: (keys, region) => {
            const ec2 = io.ec2As(keys, region);
            return {
              ...ec2,
              describeSecurityGroups: async (q, token) => {
                const page = await ec2.describeSecurityGroups(q, token);
                return foreign ? { ...page, items: page.items.map((g) => ({ ...g, ownerId: OUTSIDE })) } : page;
              },
            };
          },
        };
      });
    }
    const event = JSON.parse(createUser(app, w.fake.addUser("unused"), t + 25000, 1)).detail;
    const call = delivered({
      ...event,
      eventSource: "ec2.amazonaws.com",
      eventName: "RunInstances",
      requestParameters: {},
      responseElements: { instancesSet: { items: [{ instanceId: host.id }] } },
    });
    intake(w, [call], Math.floor((t + 25000) / MINUTE) * MINUTE, t + 40000);
    const deferred = mode.startsWith("deferred_");
    if (deferred)
      w.state.override = (req) => {
        if (
          req.method === "PUT" &&
          req.path.includes("/defend/ledger/") &&
          JSON.parse(Buffer.from(req.body).toString()).kind === "follow_fired"
        )
          w.at += 2 * MINUTE;
        return null;
      };
    await sweep(w, t + MINUTE, memos);
    w.state.override = null;
    const fired = entriesOf(w).find((e) => e.kind === "follow_fired" && e.act_hash === h);
    expect(fired?.follow).toMatchObject({ held: deferred || mode === "available" ? 0 : 1 });
    const started = () =>
      entriesOf(w).some((e) => e.kind === "plan_cursor" && e.act_hash === h && (e.cursor as Obj).n === 101);
    if (deferred) {
      expect(started()).toBe(false);
      if (mode === "deferred_asg") w.fake.addAsg("pool", { min: 1, max: 3, instances: [host.id] });
      if (mode === "deferred_node") host.tags.set("eks:cluster-name", "work");
      if (mode === "deferred_groups") {
        const eni = w.fake.enis.get(host.enis[0] as string);
        if (!eni) throw new Error("missing interface");
        eni.groups = [w.fake.addSecurityGroup(vpcId, "other").id];
      }
      if (mode === "deferred_foreign") foreign = true;
      await sweep(w, t + 4 * MINUTE, w.memos());
      if (mode !== "deferred_unchanged") {
        expect(started()).toBe(false);
        expect(entriesOf(w).some((e) => e.kind === "follow_fired" && (e.follow as Obj).held_k === 1)).toBe(true);
        expect(host.metadata.httpEndpoint).toBe("enabled");
        host.tags.clear();
        await sweep(w, t + 5 * MINUTE, w.memos());
        expect(started()).toBe(false);
        return;
      }
      expect(started()).toBe(true);
    }
    const groups = w.fake.enis.get(host.enis[0] as string)?.groups;
    if (mode === "available" || mode === "deferred_unchanged") {
      expect(groups).not.toEqual([group.id]);
      expect(host.metadata.httpEndpoint).toBe("disabled");
    } else expect(groups).toEqual([group.id]);
  });
});

it.each([
  "crown",
  "unread",
  "consumer",
  "actor",
  "outside",
  "unrelated_trust",
  "wrong_profile",
  "capped",
  "unread_change",
  "ambiguous",
] as const)("rechecks a signed standard step before writing when the class input is %s", async (mode) => {
  const { w, memos, t, h, app } = await signedShare(
    "same",
    false,
    mode === "crown" ? { settings: { crown_jewel_accounts: [TARGET_ACCOUNT] } } : {},
  );
  const minute = Math.floor(t / MINUTE) * MINUTE;
  let bodyReads = 0;
  w.state.override = (req) => {
    if (req.method === "GET" && req.path.includes("/defend/intake/bodies/")) bodyReads++;
    return null;
  };
  if (mode === "unread" || mode === "capped") {
    const unrelated = bodiesKeyOf(indexKey(minute, 1));
    put(w, ROOT + unrelated, mode === "unread" ? "{" : serialiseBodies(minute, ["x".repeat(8 * 1024 * 1024 + 1)]), t);
  }
  if (!["unread", "capped", "crown", "consumer"].includes(mode)) {
    const caller = mode === "outside" ? w.fake.addRole("operator") : app;
    const e = JSON.parse(createUser(caller, w.fake.addUser("unused"), t + 30000, 2)).detail;
    const change = delivered({
      ...e,
      eventName: mode === "unrelated_trust" ? "UpdateAssumeRolePolicy" : "AddRoleToInstanceProfile",
      requestParameters:
        mode === "unrelated_trust"
          ? { roleName: "app", policyDocument: "{}" }
          : { roleName: "app", instanceProfileName: mode === "wrong_profile" ? "other" : "pool" },
      responseElements: null,
    });
    if (mode === "unread_change") {
      const parsed = authenticEvent(change, { accounts: new Set([TARGET_ACCOUNT]) });
      if (!parsed.ok) throw Error("invalid event");
      const key = indexKey(minute, 1);
      put(w, ROOT + key, serialiseIndex(minute, [entryOf(parsed.event)]), t + 35000);
      put(w, ROOT + bodiesKeyOf(key), "{", t + 35000);
    } else {
      w.at = t + 35000;
      await deliverThroughIntake(
        w,
        mode === "ambiguous"
          ? [change, delivered({ ...JSON.parse(change).detail, eventID: "ffffffff-abcd-4e12-8387-abcdef123456" })]
          : [change],
      );
    }
  }
  if (!["unread", "capped", "crown"].includes(mode)) {
    const aws = w.aws.bind(w);
    vi.spyOn(w, "aws").mockImplementation((...args) => {
      const io = aws(...args);
      return {
        ...io,
        lastUseAs: (keys) => ({
          ...io.lastUseAs(keys),
          listInstanceProfilesForRole: async () => ({
            items: [{ instanceProfileName: "pool", instanceProfileId: "profile", arn: "profile", path: "/" }],
            next: null,
          }),
        }),
      };
    });
  }
  await sweep(w, t + MINUTE, memos);
  expect(app.attached).toEqual(["unread", "capped", "actor"].includes(mode) ? [DENY_ALL] : []);
  const outcome = entriesOf(w).find(
    (e) => e.kind === "plan_step_outcome" && e.act_hash === h && (e.step as Obj).n === 1,
  );
  if (mode === "actor") expect(outcome?.step).toMatchObject({ outcome: "applied", churn: ["workload_consumer"] });
  else if (mode === "unread" || mode === "capped") {
    expect(outcome?.step).toMatchObject({ outcome: "applied" });
    expect(bodyReads).toBe(0);
  } else
    expect(outcome?.step).toMatchObject({
      outcome: "class_rose",
      why: mode === "crown" ? "crown_jewel_account" : "workload_consumer",
    });
});

it("resolves the opted-in, referenced block set, blocks only the observed host, and undoes its addition", async () => {
  const w = new VerifierWorld({
    held: "account",
    keepers: 2,
    witness: false,
    settings: { block_sets: true },
    classes: ["identity", "contain", "exposure"],
  });
  const region = "us-east-1",
    t = w.at,
    memos = w.memos();
  const app = w.fake.addRole("app");
  w.fake.addPolicy(DENY_ALL, "{}");
  const source = "198.50.113.9";
  const id = "deadbeef-0000-4000-8000-000000000001",
    name = BLOCK_SET_V4;
  const prefix = `arn:aws:wafv2:${region}:${TARGET_ACCOUNT}:regional/`;
  const arn = `${prefix}ipset/${name}/${id}`;
  const addresses = ["192.0.2.47/32"];
  const acl = { id, name: "front", arn: `${prefix}webacl/front/${id}` };
  const aws = w.aws.bind(w);
  vi.spyOn(w, "aws").mockImplementation((...args) => ({
    ...aws(...args),
    wafAs: () => ({
      listWebACLs: async () => ({ items: [acl], next: null }),
      webAclIpSetArns: async () => [arn],
      getIPSet(scope, n, i) {
        expect([scope, n, i]).toEqual(["REGIONAL", name, id]);
        return Promise.resolve({
          id,
          arn,
          name,
          ipVersion: "IPV4" as const,
          description: null,
          lockToken: id,
          addresses: [...addresses],
        });
      },
      updateIPSet(scope, n, i, hosts, description, token) {
        expect([scope, n, i, description, token]).toEqual(["REGIONAL", name, id, null, id]);
        addresses.splice(0, addresses.length, ...hosts);
        return Promise.resolve({ nextLockToken: id });
      },
    }),
  }));
  const event = JSON.parse(createUser(app, w.fake.addUser("unused"), t, 1)).detail;
  const c = caseOf([
    actor(
      "ip",
      "source_ip",
      { kind: "ip", address: `${source}/32` },
      {
        because: {
          statement_ids: ["s/source"],
          events: [{ account: TARGET_ACCOUNT, region, event_id: event.eventID }],
        },
      },
    ),
  ]);
  intake(w, [delivered({ ...event, sourceIPAddress: source })], Math.floor(t / MINUTE) * MINUTE, t);
  const plan = await builtPlan(w, c, t, memos, true);
  expect(plan.steps[0]).toMatchObject({
    act: "aws.wafv2.ipset.block",
    target: { arn, ipset_id: id, address: `${source}/32` },
  });
  expect(addresses).toEqual(["192.0.2.47/32"]);
  const h = sign(w, plan, t + 20000);
  cosign(w, plan, t + 30000);
  await sweep(w, t + MINUTE, memos);
  expect(addresses).toEqual(["192.0.2.47/32", `${source}/32`]);
  const ut = await approveShareUndo({ w, t, memos, h, plan });
  await sweep(w, ut + MINUTE, memos);
  expect(addresses).toEqual(["192.0.2.47/32"]);
  expect(kinds(w)).toContain("reverted:unblock_address");
});
