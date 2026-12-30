import { describe, expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { type FoldState, fold } from "../../authority/kernel/fold.js";
import { A17_READBACK_TAG, type DefendClass } from "../../authority/kernel/genesiscarry.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { CaseForDefend, DefendActor, ExactTarget } from "../../defend/case-input.js";
import { readCasePlanAsk } from "../../defend/contain.js";
import { RUN_ID } from "../../model/__fixtures__/samples.js";
import { fillPostForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import { type Key, MIN } from "../../testing/authority-ledger.js";
import { ADOPTED_KERNEL, actKey, K1 } from "../../testing/defend-authority.js";
import { INSTALL_ID, TARGET_ACCOUNT } from "../../testing/verifier-world.js";
import { defendAuthority } from "../../verifier/authority.js";
import { indexKey, serialiseIndex } from "../../verifier/intake/event-index.js";
import { verifierWake } from "../../verifier/main.js";
import { planHash } from "../../verifier/plan/challenge.js";
import { parsePlan, type ResponsePlan } from "../../verifier/plan/records.js";
import { PLAN_SIGS_PREFIX, SIGNED_PLANS_PREFIX } from "../../verifier/steps-plan-acts.js";
import { CASES_PREFIX } from "../../verifier/steps-plans.js";
import { VerifierWorld } from "../../verifier/testing/__fixtures__/world.js";
import { actor, caseOf } from "../../verifier/testing/case-input.js";
import { signAct } from "../../verifier/testing/judge.js";
import { indexEntryOf, seedCaseIndex } from "../__fixtures__/case-index.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, type Harness } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import type { Case } from "../model/cases.js";
import type { RawResponse } from "../server.js";
import { hourOf, planAskFormId, planKeys } from "./defend.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// What a click on a plan's page brings back. The page's own form is posted, and the verifier's own planner answers the
// ask it files, so each case below names the steps a person gets and not only the button they press.

const ROOT = `wardensec/${INSTALL_ID}/`;
const CASE = "1".repeat(64);
const AGAIN = "Plan this case again";
const REMAINDER = "Check for remaining steps";
const MAYBE = "This case has changed since this plan. Warden can check whether any steps remain. There may be none.";
const REQUEST = "/defend/plan-request";
const instant = (ms: number) => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

class Response {
  readonly w: VerifierWorld;
  readonly memos: ReturnType<VerifierWorld["memos"]>;
  h!: Harness;
  current!: CaseForDefend;

  constructor(classes: readonly DefendClass[]) {
    this.w = new VerifierWorld({ held: "account", keepers: 2, witness: false, classes });
    this.memos = this.w.memos();
  }

  /** A leaked key in use. Every step on it waits for a second approver. */
  key(name: string): DefendActor {
    return this.leak(name).key;
  }

  /** The same with the key's owner, which the case caught acting too. */
  leak(name: string, status: "Active" | "Inactive" = "Active"): { key: DefendActor; owner: DefendActor } {
    const key_id = `AKIA${name.toUpperCase().padEnd(16, "0")}`;
    const { arn, id } = this.w.fake.addUser(`${name}-owner`, { keys: { [key_id]: status } });
    const target = {
      cloud: "aws",
      account: TARGET_ACCOUNT,
      region: "global",
      type: "iam.access_key",
      arn,
      unique_id: id,
      key_id,
    };
    const user = { cloud: "aws", account: TARGET_ACCOUNT, region: "global", type: "iam.user", arn, unique_id: id };
    const exactly = (kind: string, target: object) => ({ kind, target }) as unknown as ExactTarget;
    return {
      key: actor(name, "access_key", exactly("iam.access_key", target), { role_in_case: "origin" }),
      owner: actor(`${name}-owner`, "principal", exactly("iam.user", user)),
    };
  }

  /** The authority ledger as the verifier and the console both fold it, setup's own confirmation included. */
  state(): FoldState {
    const input = this.w.L.input();
    const a17_readback = this.w.tags[A17_READBACK_TAG];
    return fold({ ...input, commitments: { ...input.commitments, a17_readback } }, this.w.L.now(2 * MIN));
  }

  put(rel: string, text: string): void {
    this.w.state.clock = () => this.w.at;
    this.w.state.put(ROOT + rel, text);
    this.w.state.clock = null;
  }

  text(rel: string): string | null {
    return this.w.state.objects.find((o) => o.key === ROOT + rel)?.body.toString("utf8") ?? null;
  }

  async sweep(wait: number): Promise<void> {
    this.w.at += wait;
    this.w.state.clock = () => this.w.at;
    await verifierWake(this.w.wiring({ standing_orders: () => Promise.resolve("ok") }, this.memos));
    this.w.state.clock = null;
  }

  /** The scanner hands one version of the case over, and the console's live page and case index show the same one. */
  async handOver(actors: readonly DefendActor[], sha: string): Promise<void> {
    const c = caseOf(actors, { case_id: CASE, case_sha256: sha.repeat(64), updated_at: instant(this.w.at) });
    this.current = c;
    this.put(`${CASES_PREFIX}${c.case_sha256}.json`, canon(c as unknown as Json));
    const minute = Math.floor(this.w.at / MIN) * MIN;
    const events = actors.flatMap((a) =>
      a.because.events.map((e) => ({
        ...e,
        event_name: "CreateAccessKey",
        event_time: instant(minute),
        sha256: "a".repeat(64),
      })),
    );
    this.put(indexKey(minute, 0), serialiseIndex(minute, events));
    this.h = await consoleHarness([], { instance: INSTALL_ID, empty: true });
    const scenario = new DemoScenario("attack", { wall: () => Date.parse("2026-10-19T14:05:00Z") });
    const s = await scenario.snapshot();
    const shown: Case = {
      ...(s.cases[0] as Case),
      case_id: CASE,
      status: "active_attack",
      updated_at: c.updated_at,
      evidence_review: { digest: "a".repeat(43), count: s.cases[0]?.evidence.length ?? 0 },
    };
    const live = { ...s, version: `${RUN_ID}.code`, plans: [], cases: [shown] };
    this.h.deps.live = { version: async () => live.version, snapshot: async () => live };
    this.h.deps.authority = {
      fold: async () => this.state(),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
      invoke: () => Promise.reject(new Error("unexpected write")),
    } as Harness["deps"]["authority"];
    await seedCaseIndex(this.h.state, [indexEntryOf(shown, c.case_sha256)], RUN_ID, instant(this.w.at));
  }

  /** The page of a plan, over everything the verifier has written so far. */
  async page(plan: Pick<ResponsePlan, "plan_id">): Promise<RawResponse> {
    this.h.clock.now = new Date(this.w.at);
    for (const o of this.w.state.objects) {
      if (o.key.startsWith(ROOT)) await this.h.state.putBytes(o.key, o.body, "application/json");
    }
    const page = await this.h.get(ALICE, `/defend/plans/${plan.plan_id}`);
    expect(page.status, page.body).toBe(200);
    return page;
  }

  /** Carries the ask that a posted form filed to the verifier, and lets the verifier answer it. */
  async answered(res: RawResponse): Promise<{ id: string; ask: string }> {
    expect(res.status, res.body).toBe(303);
    const id = String(res.headers.location).split("/").at(-1) ?? "";
    const ask = Buffer.from((await this.h.state.getBytes(ROOT + planKeys.ask(id))) ?? []).toString("utf8");
    this.put(planKeys.ask(id), ask);
    await this.sweep(1000);
    return { id, ask };
  }

  /** The plan that the verifier builds for a posted form. */
  async asked(res: RawResponse): Promise<{ plan: ResponsePlan; remainder_of: Json | undefined }> {
    const { id, ask } = await this.answered(res);
    const built = parsePlan(this.text(`defend/plans/${id}.json`) ?? "");
    if (!built.ok) throw new Error(`no plan: ${this.text(`defend/plans/refused/${id}.json`)}`);
    const read = readCasePlanAsk(JSON.parse(ask));
    if (read === null) throw new Error("not an ask");
    return { plan: built.value, remainder_of: read.remainder_of };
  }

  async first(): Promise<ResponsePlan> {
    this.h.clock.now = new Date(this.w.at);
    const fields = { case_id: CASE, case_sha256: this.current.case_sha256 };
    return (await this.asked(await this.h.post(ALICE, REQUEST, fields, planAskFormId(CASE)))).plan;
  }

  post(page: RawResponse): Promise<RawResponse> {
    return this.h.post(ALICE, REQUEST, fillPostForm(page.body, REQUEST, {}));
  }

  async click(page: RawResponse) {
    return this.asked(await this.post(page));
  }

  /** Alice signs the plan, and with `both` the second approver too; the verifier runs what that lets run. */
  async sign(plan: ResponsePlan, both: boolean): Promise<void> {
    const text = canon(plan as unknown as Json);
    const { roster } = defendAuthority({
      fold: this.state(),
      lkg: null,
      anchor: null,
      kernel_sha256: ADOPTED_KERNEL,
      defend_marks: new Map(),
      now: this.w.L.now(2 * MIN),
    });
    const signed = (key: Key) => signAct(actKey(key, roster), text, { tag: "WDR1" });
    const hash = planHash(text);
    this.put(
      `${SIGNED_PLANS_PREFIX}${hourOf(Date.parse(plan.created))}/${hash}.json`,
      canon({ plan: plan as unknown as Json, sigs: [signed(this.w.key)] }),
    );
    const second = this.w.key2;
    // The first pass mails that the plan is signed; the second reads the other approver's signature and runs it.
    await this.sweep(MIN);
    if (both && second !== null) {
      const sig = signed(second);
      this.put(`${PLAN_SIGS_PREFIX}${hash}/${String(sig.credential_id)}.json`, canon(sig));
    }
    await this.sweep(MIN);
  }
}

const steps = (plan: ResponsePlan) => plan.steps.map((s) => [...s.actor_ids, s.act, s.tranche].join(" "));
const OFF = "aws.iam.access_key.deactivate";
const CUT = "aws.iam.user.fence";
const WAITED = [`a/leaked ${OFF} held`, `a/leaked ${CUT} held`];

describe("a plan that ended while steps waited", () => {
  async function ended() {
    const r = new Response(["identity", "contain", "exposure"]);
    const leaked = r.key("leaked");
    await r.handOver([leaked], "2");
    const plan = await r.first();
    expect(steps(plan)).toEqual(WAITED);
    await r.sign(plan, false);
    await r.sweep(20 * MIN);
    return { r, plan, leaked };
  }

  it("brings back the steps that waited when the case is unchanged", async () => {
    const { r, plan } = await ended();
    const page = await r.page(plan);
    expect(page.body).toContain(`>${AGAIN}</button>`);
    expect(page.body).toContain(
      "Warden checks the whole case again. The new plan can repeat steps already in place, and can leave out steps that waited.",
    );
    expect(page.body).not.toContain(REMAINDER);
    const next = await r.click(page);
    expect(next.remainder_of).toBeNull();
    expect(steps(next.plan)).toEqual(WAITED);
  });

  it("leaves out a step that is done by the time it is asked again", async () => {
    const r = new Response(["identity", "contain", "exposure"]);
    const { key, owner } = r.leak("leaked");
    await r.handOver([key, owner], "2");
    const plan = await r.first();
    expect(steps(plan)).toEqual([`a/leaked ${OFF} held`, `a/leaked a/leaked-owner ${CUT} held`]);
    await r.sign(plan, false);
    await r.sweep(20 * MIN);
    const keys = r.w.fake.users.get("leaked-owner")?.keys;
    for (const id of keys?.keys() ?? []) keys?.set(id, "Inactive");
    expect(steps((await r.click(await r.page(plan))).plan)).toEqual([`a/leaked-owner ${CUT} held`]);
  });

  it("brings back the steps that waited and the new ones when the case has grown", async () => {
    const { r, plan, leaked } = await ended();
    await r.handOver([leaked, r.key("second")], "3");
    const next = await r.click(await r.page(plan));
    expect(next.remainder_of).toBeNull();
    expect(next.plan.case_sha256).toBe("3".repeat(64));
    expect(steps(next.plan)).toEqual([...WAITED, `a/second ${OFF} held`, `a/second ${CUT} held`]);
  });
});

describe("a signed plan that did every step", () => {
  async function complete() {
    const r = new Response(["exposure"]);
    const leaked = r.key("leaked");
    await r.handOver([leaked], "2");
    const plan = await r.first();
    expect(steps(plan)).toEqual([`a/leaked ${OFF} held`]);
    await r.sign(plan, true);
    expect([...(r.w.fake.users.get("leaked-owner")?.keys.values() ?? [])]).toEqual(["Inactive"]);
    return { r, plan, leaked };
  }

  it("offers no further plan while the case holds nothing new, before and after its end", async () => {
    const { r, plan } = await complete();
    for (const wait of [MIN, 20 * MIN]) {
      await r.sweep(wait);
      const page = await r.page(plan);
      expect(page.body).not.toContain(REMAINDER);
      expect(page.body).not.toContain(AGAIN);
      expect(page.body).not.toContain(`action="${REQUEST}"`);
    }
  });

  it("offers no remainder when a newer version of the case holds the same targets", async () => {
    const { r, plan, leaked } = await complete();
    await r.handOver([leaked], "3");
    expect((await r.page(plan)).body).not.toContain(`action="${REQUEST}"`);
  });

  it("offers the remainder once the case has grown, and brings back only the new step", async () => {
    const { r, plan, leaked } = await complete();
    await r.handOver([leaked, r.key("second")], "3");
    const page = await r.page(plan);
    expect(page.body).toContain(`>${REMAINDER}</button>`);
    expect(page.body).toContain(MAYBE);
    expect(page.body).not.toContain(AGAIN);
    const next = await r.click(page);
    expect(next.remainder_of).toBe(plan.plan_id);
    expect(steps(next.plan)).toEqual([`a/second ${OFF} held`]);
  });

  /** The offer promises no step, and the verifier's empty answer reads as an ordinary one with a way back. */
  async function findsNoStep(r: Response, plan: ResponsePlan) {
    const page = await r.page(plan);
    expect(page.body).toContain(`>${REMAINDER}</button>`);
    expect(page.body).toContain(MAYBE);
    expect(page.body).not.toMatch(/new work|Plan the remainder/);
    const res = await r.post(page);
    const asked = await r.h.get(ALICE, String(res.headers.location));
    expect(asked.body).toContain("<h1>Checking for remaining steps</h1>");
    expect(asked.body).not.toMatch(/Preparing the response|building the plan/);
    const { id } = await r.answered(res);
    expect(r.text(`defend/plans/${id}.json`)).toBeNull();
    expect(JSON.parse(r.text(`defend/plans/refused/${id}.json`) ?? "{}")).toMatchObject({ why: "no_steps" });
    const none = await r.page({ plan_id: id });
    expect(none.body).toContain("<h1>No steps to add</h1>");
    expect(none.body).toContain(
      "Warden checked the case and found no steps to add to the earlier plan. Nothing was changed.",
    );
    expect(none.body).toContain(`href="/defend/plans/${plan.plan_id}">Open the earlier plan</a>`);
    expect(none.body).not.toMatch(/<div class="card error-card"|built no plan|could not be checked/);
  }

  it("promises no step when the case only gained the owner that the plan already fenced", async () => {
    const r = new Response(["identity", "contain", "exposure"]);
    const { key, owner } = r.leak("leaked");
    await r.handOver([key], "2");
    const plan = await r.first();
    expect(steps(plan)).toEqual(WAITED);
    await r.sign(plan, true);
    expect([...(r.w.fake.users.get("leaked-owner")?.keys.values() ?? [])]).toEqual(["Inactive"]);
    await r.handOver([key, owner], "3");
    await findsNoStep(r, plan);
  });

  it("promises no step when the case only gained a key that is already off", async () => {
    const { r, plan, leaked } = await complete();
    await r.handOver([leaked, r.leak("second", "Inactive").key], "3");
    await findsNoStep(r, plan);
  });

  it("reads the request once for the page of a check, so no later failed read changes what it says", async () => {
    const { r, plan, leaked } = await complete();
    await r.handOver([leaked, r.leak("second", "Inactive").key], "3");
    const res = await r.post(await r.page(plan));
    const url = String(res.headers.location);
    const ask = ROOT + planKeys.ask(url.split("/").at(-1) ?? "");
    const back = `href="/defend/plans/${plan.plan_id}">Open the earlier plan</a>`;

    /** Opens the check's page while every read of the request after the first one fails. */
    async function opened() {
      const getBytes = r.h.state.getBytes.bind(r.h.state);
      let reads = 0;
      const spy = vi
        .spyOn(r.h.state, "getBytes")
        .mockImplementation((key, max) =>
          key === ask && ++reads > 1 ? Promise.reject(new Error("interrupted read")) : getBytes(key, max),
        );
      try {
        const { status, body } = await r.h.get(ALICE, url);
        return { status, body, reads };
      } finally {
        spy.mockRestore();
      }
    }

    const pending = await opened();
    expect(pending.status).toBe(200);
    expect(pending.body).toContain("<h1>Checking for remaining steps</h1>");
    expect(pending.body).toContain(back);
    expect(pending.body).not.toContain("Preparing the response");
    expect(pending.reads).toBe(1);

    const { id } = await r.answered(res);
    await r.page({ plan_id: id });
    const none = await opened();
    expect(none.status).toBe(200);
    expect(none.body).toContain("<h1>No steps to add</h1>");
    expect(none.body).toContain(back);
    expect(none.body).not.toMatch(/<div class="card error-card"|built no plan/);
    expect(none.reads).toBe(1);
  });
});
