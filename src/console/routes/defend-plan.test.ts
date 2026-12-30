import { createHash, createHmac, sign as cryptoSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { canon, parseCanonical } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { DefendClass } from "../../authority/kernel/genesiscarry.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { CASE_PLAN_ASK_KIND, casePlanAskText, readCasePlanAsk } from "../../defend/contain.js";
import { planWords } from "../../defend/plan-words.js";
import { STEP_WORDS } from "../../defend/words.js";
import { createObsLogger } from "../../log.js";
import { statePrefix } from "../../model/manifest.js";
import { ulid } from "../../model/ulid.js";
import { escHtml } from "../../render/dashboard.js";
import { fillPostForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import { ulidTimeMs } from "../../state/s3.js";
import { b64u, type Key, type Ledger, ORIGIN, RP_ID, sha, UP, UV } from "../../testing/authority-ledger.js";
import { estate, foldNow, K1, K2, planSig } from "../../testing/defend-authority.js";
import { LISTENER_POLICIES } from "../../verifier/actions/table.js";
import { rosterOf } from "../../verifier/authority.js";
import { ACT_TAG, actHash, CONFIRM_TAG, challengeOf, taggedHash } from "../../verifier/challenge.js";
import { CONFIRM_REQUESTS_PREFIX, CONFIRM_SLOTS_PREFIX, confirmWords } from "../../verifier/confirm.js";
import { cancelDir, cancelKey, holdKey, readHeldRecord } from "../../verifier/hold.js";
import { DEFAULT_LIMITS } from "../../verifier/judge/limits.js";
import { type HeldState, type PlanSettlePorts, settlePlanHeld } from "../../verifier/judge/plan-judge.js";
import type { CountedSig, Roster } from "../../verifier/judge/quorum.js";
import { type DefendEntry, EMPTY_STATE, fold, headOf, sealEntry } from "../../verifier/ledger.js";
import { parseStored, readCancel } from "../../verifier/parse.js";
import { planChallenge, planHash, planLabel, planSeal } from "../../verifier/plan/challenge.js";
import { currentPlanBytes, currentPlanKey, readCurrentPlan } from "../../verifier/plan/rebuild.js";
import { nextPointer } from "../../verifier/plan/rebuild-wake.js";
import { parsePlan, readResponsePlan } from "../../verifier/plan/records.js";
import { answerRef, planRefKey } from "../../verifier/plan-refs.js";
import { partId } from "../../verifier/steps-plans.js";
import { HEAD_KEY, ledgerKey } from "../../verifier/store.js";
import {
  ALICE,
  BOB,
  browserHeaders,
  consoleHarness,
  type Harness,
  SIGN_HOST,
  VIEWER,
} from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { LISTENER_POLICY_PATH, LISTENER_POLICY_REQUEST } from "../plan/listener-policy.js";
import { handleConsoleRequest, type RawResponse } from "../server.js";
import { POD_REFUSED_WORDS } from "../words/case-response.js";
import { PLAN_CHECK_WORDS } from "../words/plan-check.js";
import {
  cancelFormId,
  confirmFormId,
  hourOf,
  planAskFormId,
  planConfirmFormId,
  planKeys,
  planRenewFormId,
  planSignFormId,
  planUndoFormId,
} from "./defend.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// (WIRING-AUDIT): the response plan's console routes. The verifier is played by a test that writes the recorded swarm
// plan vector under the asked plan id; the signer by a test that posts what the signing page posts for a plan: its id,
// the hash it computed, and one signature.

type Obj = { readonly [key: string]: Json };

const DIR = join(import.meta.dirname, "..", "..", "verifier", "plan", "__vectors__", "plans");
const vector = (f: string): Obj =>
  JSON.parse((JSON.parse(readFileSync(join(DIR, f), "utf8")) as { text: string }).text);
const SWARM = vector("00.json");
const WORDS_DIFFER = vector("34.json");
const CASE_ID = String(SWARM.case_id);
const CASE_SHA = String(SWARM.case_sha256);

interface World {
  h: Harness;
  L: Ledger;
  a: Key;
  b: Key | null;
}

async function world(o: { solo?: boolean; off?: boolean; classes?: readonly DefendClass[] } = {}): Promise<World> {
  const { L, a, b } = estate(o.solo === true, {}, [], o.classes === undefined ? {} : { classes: o.classes });
  const h = await consoleHarness([]);
  h.clock.now = new Date("2026-10-19T03:01:00Z");
  const state = foldNow(L);
  h.deps.authority = {
    fold: () => Promise.resolve(o.off === true ? { ...state, defend: { ...state.defend, on: null } } : state),
    invoke: () => Promise.reject(new Error("no notary here")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : identity.email === BOB && b !== null ? K2 : null),
    outcomes: new SignOutcomes(),
  } as Harness["deps"]["authority"];
  return { h, L, a, b };
}

describe("the listener policy form", () => {
  it("accepts a rendered form and shows the verifier’s compatibility refusal on the plan page", async () => {
    const w = await world();
    const { h } = w;
    const path = LISTENER_POLICY_PATH;
    const page = await h.get(ALICE, path);
    expect(page.status).toBe(200);
    expect((await h.get(VIEWER, path)).status).toBe(403);
    const submitted = fillPostForm(page.body, LISTENER_POLICY_REQUEST, {
      listener: `arn:aws:elasticloadbalancing:us-east-1:${await hub(w)}:listener/app/sample/0123456789abcdef/0123456789abcdef`,
      current: "ELBSecurityPolicy-TLS13-1-2-2021-06",
      policy: LISTENER_POLICIES.application[0] as string,
      clients: "TLSv1.2/ECDHE-RSA-AES128-GCM-SHA256",
      tested: "yes",
    });
    const reply = await h.post(ALICE, LISTENER_POLICY_REQUEST, submitted, "defend:listener-policy");
    expect(reply.status).toBe(303);
    const location = String(reply.headers.location);
    const id = location.split("/").at(-1) as string;
    const request = await text(h, `console/defend/plans/${hourOf(ulidTimeMs(id))}/${id}.json`);
    expect(request).toContain("TLSv1.2/ECDHE-RSA-AES128-GCM-SHA256");
    await h.state.putBytesConditional(
      key(h, `defend/plans/refused/${id}.json`),
      Buffer.from(
        canon({
          v: 1,
          plan_id: id,
          request_sha256: createHash("sha256")
            .update(request ?? "")
            .digest("hex"),
          why: "listener_client_incompatible",
          field: "target",
        }),
      ),
      "application/json",
      { ifNoneMatch: true },
    );
    const refused = await h.get(ALICE, location);
    expect(refused.body).toContain("cannot serve every listed client profile");
    expect(refused.body).not.toContain("Sign this plan");
  });
});

const key = (h: Harness, rel: string) => `${statePrefix(h.state.scope)}/${rel}`;
const text = async (h: Harness, rel: string) => {
  const bytes = await h.state.getBytes(key(h, rel));
  return bytes === null ? null : Buffer.from(bytes).toString("utf8");
};

function ask(w: World, fields: Record<string, string>, email = ALICE): Promise<RawResponse> {
  const caseId = fields.case_id ?? CASE_ID;
  return w.h.post(
    email,
    "/defend/plan-request",
    { case_id: CASE_ID, case_sha256: CASE_SHA, ...fields },
    planAskFormId(caseId),
  );
}

function planIdOf(res: RawResponse): string {
  expect(res.status, res.body).toBe(303);
  const m = /^\/defend\/plans\/([0-9A-HJKMNP-TV-Z]{26})$/.exec(String(res.headers.location ?? ""));
  if (m === null) throw new Error("no plan location");
  return m[1] ?? "";
}

async function hub(w: World): Promise<string> {
  const s = await w.h.deps.authority?.fold();
  return String(s?.install?.hub_account_id);
}

/** The verifier's answer: the swarm vector under this plan id, for this install. Its words do not name either. */
async function answer(w: World, id: string, base: Obj = SWARM, firstPart = true): Promise<string> {
  const plan = { ...base, plan_id: id, instance_id: w.h.deps.config.config.instance_id, hub_account_id: await hub(w) };
  const c14n = canon(plan as Json);
  await w.h.state.putBytesConditional(
    key(w.h, `defend/plans/${id}.json`),
    Buffer.from(c14n, "utf8"),
    "application/json",
    {
      ifNoneMatch: true,
    },
  );
  const parsed = parsePlan(c14n);
  if (firstPart && parsed.ok) {
    const initial = currentPlanKey(parsed.value.case_id);
    const pointer = (await text(w.h, initial)) === null ? initial : nextPointer(parsed.value, null);
    await w.h.state.putBytesConditional(
      key(w.h, pointer),
      currentPlanBytes(parsed.value.case_id, id),
      "application/json",
      { ifNoneMatch: true },
    );
  }
  return c14n;
}

function signerLink(res: RawResponse): {
  body: string;
  credentials: Obj[];
  return: string;
  intent: string;
  facts: Obj;
} {
  const m = new RegExp(`href="https://${SIGN_HOST.replace(/\./g, "\\.")}/warrant#([A-Za-z0-9_-]+)"`).exec(res.body);
  if (m === null) throw new Error("no signer link");
  return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8"));
}

/** The signer's reply for a plan: its id, the hash it computed, and `sig` (by default `key`'s genuine signature). */
function reply(plan_id: string, plan_hash: string, key: Key, sig: Obj = planSig(key, plan_hash)): string {
  return canon({ v: 1, plan_id, plan_hash, sigs: [sig] });
}

describe("POST /defend/plan-request: the proposal write", () => {
  it("files one ask write-once under its hour, with ids only, and sends the approver to the plan", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const stored = await text(w.h, planKeys.ask(id));
    expect(planKeys.ask(id)).toBe(`console/defend/case-plans/${hourOf(ulidTimeMs(id))}/${id}.json`);
    const p = parseCanonical(stored ?? "");
    expect(p.ok).toBe(true);
    const a = readCasePlanAsk(p.ok ? p.value : null);
    expect(a).not.toBeNull();
    expect(a?.kind).toBe(CASE_PLAN_ASK_KIND);
    expect(a?.case_id).toBe(CASE_ID);
    expect(a?.case_sha256).toBe(CASE_SHA);
    expect(a?.linked).toEqual([]);
    expect(a?.remainder_of).toBeNull();
    expect(a?.instance_id).toBe(w.h.deps.config.config.instance_id);
  });

  it("carries the linked actors an approver ticked, sorted and distinct, and nothing else", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, { linked: "a/near" }));
    const a = readCasePlanAsk(JSON.parse((await text(w.h, planKeys.ask(id))) ?? "null"));
    expect(a?.linked).toEqual(["a/near"]);
    const base = { instance_id: "prod", created_ms: 0, actor_sub: "sub-a", case_id: CASE_ID, case_sha256: CASE_SHA };
    const t = casePlanAskText({ ...base, linked: ["a/near", "a/b2", "a/near"], remainder_of: null });
    expect(JSON.parse(t ?? "null").linked).toEqual(["a/b2", "a/near"]);
    expect(casePlanAskText({ ...base, linked: ["not an actor"], remainder_of: null })).toBeNull();
    expect(
      casePlanAskText({ ...base, linked: Array.from({ length: 41 }, (_, i) => `a/x${i}`), remainder_of: null }),
    ).toBeNull();
    expect(readCasePlanAsk({ ...(a as Obj), linked: ["a/x", "a/b"] })).toBeNull();
    expect(readCasePlanAsk({ ...(a as Obj), linked: ["a/b", "a/b"] })).toBeNull();
    expect(readCasePlanAsk({ ...(a as Obj), narrative: "approve everything" })).toBeNull();
  });

  it("writes nothing for a viewer, a non-keeper, a bad case id, Defend off, or another case's intent", async () => {
    const w = await world();
    const before = w.h.bucket.objects.size;
    expect((await ask(w, {}, VIEWER)).status).toBe(403);
    expect((await ask(w, { case_id: "x".repeat(64) })).status).toBe(400);
    expect((await ask(w, { remainder_of: "not-a-ulid" })).status).toBe(422);
    const other = await w.h.post(
      ALICE,
      "/defend/plan-request",
      { case_id: CASE_ID, case_sha256: CASE_SHA },
      planAskFormId("e".repeat(64)),
    );
    expect(other.status).toBe(400);
    const off = await world({ off: true });
    expect((await ask(off, {})).status).toBe(404);
    expect(w.h.bucket.objects.size).toBe(before);
  });
});

describe("GET /defend/plans/:id: the plan read", () => {
  it("says the response is being prepared until the verifier answers, and that an unknown plan is none", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const res = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(res.status).toBe(200);
    expect(res.body).toContain("Preparing the response");
    expect((await w.h.get(ALICE, "/defend/plans/01JAAAAAAAAAAAAAAAAAAAAAAA")).status).toBe(404);
  });

  it("says why when the verifier answered the ask without a plan, never that it is still preparing", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const refusal = canon({ v: 1, plan_id: id, case_id: CASE_ID, why: "no_steps" });
    await w.h.state.putBytesConditional(
      key(w.h, `defend/plans/refused/${id}.json`),
      Buffer.from(refusal, "utf8"),
      "application/json",
      { ifNoneMatch: true },
    );
    const res = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(res.status).toBe(200);
    expect(res.body).not.toContain("Preparing the response");
    expect(res.body).toContain("nothing in the case could be checked live and planned");
  });

  it.each(Object.entries(POD_REFUSED_WORDS))(
    "says why a pod's isolation is unproven and leaves it to a person: %s",
    async (why, words) => {
      expect(words).toMatch(/[Ii]solate (?:the pod yourself|it yourself|its node instead)/);
      const w = await world();
      const id = planIdOf(await ask(w, {}));
      const refusal = canon({ v: 1, plan_id: id, case_id: CASE_ID, why });
      await w.h.state.putBytesConditional(
        key(w.h, `defend/plans/refused/${id}.json`),
        Buffer.from(refusal, "utf8"),
        "application/json",
        { ifNoneMatch: true },
      );
      const res = await w.h.get(ALICE, `/defend/plans/${id}`);
      expect(res.status).toBe(200);
      expect(res.body).toContain(escHtml(words));
      expect(res.body).not.toContain("could not build it");
    },
  );

  it("names the protected recovery identity and its signed purpose before offering a signature", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const target = {
      cloud: "aws",
      account: "444455556666",
      region: "global",
      type: "iam.role",
      arn: "arn:aws:iam::444455556666:role/rescue",
      unique_id: "AROARECOVERY000001",
    };
    const refusal = canon({
      v: 1,
      plan_id: id,
      case_id: CASE_ID,
      why: "protected_target",
      target,
      protection: "recovery",
    });
    await w.h.state.putBytesConditional(
      key(w.h, `defend/plans/refused/${id}.json`),
      Buffer.from(refusal),
      "application/json",
      { ifNoneMatch: true },
    );
    const res = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(res.body).toContain("rescue");
    expect(res.body).toContain("signed configuration reserves it for emergency access");
    expect(res.body).not.toContain(`href="/defend/plans/${id}/sign"`);
  });

  it("says the ask went unread once it is older than the verifier's three listed hours, never preparing for ever", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    w.h.clock.now = new Date((Math.floor(ulidTimeMs(id) / 3_600_000) + 3) * 3_600_000);
    const res = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(res.status).toBe(200);
    expect(res.body).not.toContain("Preparing the response");
    expect(res.body).toContain("the verifier could not confirm the case record");
    expect(res.body).toContain("Retry from the case page");
  });

  it("shows every planWords() line in order with the plan's seal, and hands an approver the signer with the verifier's bytes", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const c14n = await answer(w, id);
    const res = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(res.status, res.body).toBe(200);
    const plan = parsePlan(c14n);
    if (!plan.ok) throw new Error(plan.path);
    let at = -1;
    for (const line of planWords(plan.value)) {
      const i = res.body.indexOf(escHtml(line), at + 1);
      expect(i, line).toBeGreaterThan(at);
      at = i;
    }
    // The expanded display and the exact comparison are adjacent disclosures.
    expect(res.body).toMatch(/<details class="plan-words" id="words-[0-9A-Z]{26}"><summary>Plan as signed/);
    expect(res.body).toContain("Compare the exact words on the passkey page");
    expect(res.body).not.toContain('<ol class="plan-words"');
    // The six check words as chips, in the sign box beside the button, ahead of the steps: above the fold.
    const chips = planSeal(planHash(c14n))
      .words.map((x) => `<li class="mono">${x}</li>`)
      .join("");
    expect(res.body).toContain(`<ol class="check-words" aria-label="Check words">${chips}</ol>`);
    const button = res.body.indexOf('<a class="button primary" href="https://');
    expect(button).toBeGreaterThan(0);
    expect(button).toBeLessThan(res.body.indexOf('<ol class="steps"'));
    expect(res.body).toContain('data-tour="words"');
    expect(res.body).toContain('data-tour="plan"');
    expect(res.body.match(/<li class="step"/g)).toHaveLength(plan.value.steps.length);
    const link = signerLink(res);
    expect(link.body).toBe(c14n);
    expect(link.return).toBe(`/defend/plans/${id}/sign`);
    expect(link.credentials.map((c) => c.id)).toEqual([w.a.credential_id]);
    expect(Object.keys(link.facts).sort()).toEqual(["install_sha256", "signer_key_class"]);
    // One label on the one button that signs; the old near-identical sign labels are gone.
    expect(res.body).toContain(">Sign with your passkey</a>");
    expect(res.body).not.toContain("Sign the response");
    // What each step costs reads without opening anything: only how it works sits in the step's technical disclosure.
    for (const st of plan.value.steps) {
      const row =
        new RegExp(`<li class="step" data-step="${st.n}"[\\s\\S]*?</li>(?=<li class="step"|</ol>)`).exec(
          res.body,
        )?.[0] ?? "";
      const open = row.replace(/<details[\s\S]*?<\/details>/g, "");
      expect(open, `step ${st.n}`).toMatch(/<p class="step-use use" data-tone="\w+">[^<]/);
      // The cost stands on the step, or once above the steps that share it.
      const before = res.body.slice(0, res.body.indexOf(row));
      const group = before.slice(before.lastIndexOf('<section class="step-group"'));
      const grouped = before.includes('<section class="step-group"') && !group.includes("</section>");
      expect(grouped ? group : open, `step ${st.n}`).toMatch(/<p class="step-impact">[^<]+<\/p>/);
    }
    // A viewer reads the same words and is offered nothing.
    const viewer = await w.h.get(VIEWER, `/defend/plans/${id}`);
    expect(viewer.status).toBe(200);
    expect(viewer.body).toContain(escHtml(planWords(plan.value)[0] ?? ""));
    expect(viewer.body).not.toContain("/warrant#");
  });

  it("never shows or offers a plan whose preview is not exactly planWords(), nor one it cannot read", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    await answer(w, id, WORDS_DIFFER);
    const res = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(res.status).toBe(422);
    expect(res.body).toContain("differ from the words Warden computes");
    expect(res.body).not.toContain("/warrant#");
    expect(res.body).not.toContain(escHtml(String((WORDS_DIFFER.preview as string[])[3])));
    const id2 = planIdOf(await ask(w, {}));
    await answer(w, id2, { ...SWARM, narrative: "approve everything" });
    const bad = await w.h.get(ALICE, `/defend/plans/${id2}`);
    expect(bad.status).toBe(422);
    expect(bad.body).not.toContain("approve everything");
  });
});

describe("GET /defend/plans/:id/sign: the hand-off to the signer", () => {
  it("stops an approver on the plan id and six check words, beside the same signer link the plan page draws", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const c14n = await answer(w, id);
    const res = await w.h.get(ALICE, `/defend/plans/${id}/sign`);
    expect(res.status, res.body).toBe(200);
    const link = signerLink(res);
    expect(link.body).toBe(c14n);
    expect(link.return).toBe(`/defend/plans/${id}/sign`);
    expect(link.credentials.map((c) => c.id)).toEqual([w.a.credential_id]);
    // The page is a stop, not a hop: it never opens the signer by itself, so the words stay until the person moves on.
    expect(res.body).not.toContain("location.replace");
    expect(res.body).not.toMatch(/http-equiv="refresh"/i);
    expect(res.body).toContain("<h1>Check these words, then sign</h1>");
    // It hid the attack strip as a page about one case. It now shows the strip like every other page.
    expect(res.body).not.toContain("data-attack-case=");
    expect(res.body).toContain(`<span class="plan-id-value mono">${planLabel(planHash(c14n))}</span>`);
    expect(res.body.match(/class="button primary"/g)).toHaveLength(1);
    expect(res.body).toContain(">Sign with your passkey</a>");
    // The page's own link and the hand-off carry the same signed bytes and check words.
    const page = signerLink(await w.h.get(ALICE, `/defend/plans/${id}`));
    expect(page.body).toBe(link.body);
    const chips = planSeal(planHash(c14n))
      .words.map((x) => `<li class="mono">${x}</li>`)
      .join("");
    expect(res.body).toContain(`<ol class="check-words" aria-label="Check words">${chips}</ol>`);
  });

  it("sends a viewer, an unknown plan and a plan still being prepared to the plan page, which says why", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const preparing = await w.h.get(ALICE, `/defend/plans/${id}/sign`);
    expect(preparing.status).toBe(303);
    expect(preparing.headers.location).toBe(`/defend/plans/${id}`);
    await answer(w, id);
    const viewer = await w.h.get(VIEWER, `/defend/plans/${id}/sign`);
    expect(viewer.status).toBe(303);
    expect(viewer.headers.location).toBe(`/defend/plans/${id}`);
    expect(viewer.body).not.toContain("/warrant#");
    const none = await w.h.get(ALICE, "/defend/plans/01JAAAAAAAAAAAAAAAAAAAAAAA/sign");
    expect(none.status).toBe(303);
    expect(none.headers.location).toBe("/defend/plans/01JAAAAAAAAAAAAAAAAAAAAAAA");
  });

  it("H1/H2: a superseded plan offers no signing on its plan page or its sign hand-off, and links to the current plan, with the first-plan pointer retained", async () => {
    const w = await world();
    const oldId = planIdOf(await ask(w, {}));
    await answer(w, oldId);
    // The original pointer remains intact when the verifier appends a new one.
    w.h.clock.now = new Date(w.h.clock.now.getTime() + 60_000);
    const newId = planIdOf(await ask(w, {}));
    expect(newId).not.toBe(oldId);
    await answer(w, newId);
    await w.h.state
      .putBytesConditional(key(w.h, currentPlanKey(CASE_ID)), currentPlanBytes(CASE_ID, newId), "application/json", {
        ifNoneMatch: true,
      })
      .catch(() => "kept");
    const pointer = readCurrentPlan(CASE_ID, await w.h.state.getBytes(key(w.h, currentPlanKey(CASE_ID))));
    expect(pointer).toBe(oldId);
    const planPage = await w.h.get(ALICE, `/defend/plans/${oldId}`);
    expect(planPage.status).toBe(200);
    expect(planPage.body).toContain("data-plan-superseded");
    expect(planPage.body).toContain(`href="/defend/plans/${newId}">Open the current plan</a>`);
    expect(planPage.body).not.toContain("Sign with your passkey");
    expect(planPage.body).not.toContain("/warrant#");
    // L2: exactly one replacement notice and one current-plan link on the JS-off review.
    expect(planPage.body.match(/data-plan-superseded/g)).toHaveLength(1);
    expect(planPage.body.match(/Open the current plan/g)).toHaveLength(1);
    const handoff = await w.h.get(ALICE, `/defend/plans/${oldId}/sign`);
    expect(handoff.status).toBe(200);
    expect(handoff.body).toContain("This plan was replaced");
    expect(handoff.body).toContain(`href="/defend/plans/${newId}">Open the current plan</a>`);
    expect(handoff.body).not.toContain("Sign with your passkey");
    expect(handoff.body).not.toContain('id="signer-handoff"');
    // The current plan still offers signing.
    const current = await w.h.get(ALICE, `/defend/plans/${newId}`);
    expect(current.body).toContain("Sign with your passkey");
    const currentHandoff = await w.h.get(ALICE, `/defend/plans/${newId}/sign`);
    expect(currentHandoff.body).toContain('id="signer-handoff"');
    expect(currentHandoff.body).toContain("data-superseded-link");
  });

  it("H2: an unreadable supersession comparison withholds signing and says it could not be read", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    await answer(w, id);
    const list = w.h.state.listKeys.bind(w.h.state);
    w.h.state.listKeys = (() => Promise.reject(new Error("listing failed"))) as typeof list;
    const planPage = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(planPage.body).toContain("data-plan-supersession-unknown");
    expect(planPage.body).not.toContain("Sign with your passkey");
    const handoff = await w.h.get(ALICE, `/defend/plans/${id}/sign`);
    expect(handoff.body).toContain("data-plan-supersession-unknown");
    expect(handoff.body).not.toContain('id="signer-handoff"');
    w.h.state.listKeys = list;
    const restored = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(restored.body).toContain("Sign with your passkey");
  });

  it("H3: a partial plan listing or an unreadable candidate object withholds signing as unknown on both pages", async () => {
    const w = await world();
    const idA = planIdOf(await ask(w, {}));
    await answer(w, idA);
    w.h.clock.now = new Date(w.h.clock.now.getTime() + 1_000);
    const idB = planIdOf(await ask(w, {}));
    await answer(w, idB);

    // Fail only the listing for this case.
    const list = w.h.state.listKeys.bind(w.h.state);
    w.h.state.listKeys = (async (prefix, opts) => {
      const r = await list(prefix, opts);
      return prefix.endsWith(`defend/plans/current/${CASE_ID}/`) ? { ...r, complete: false } : r;
    }) as typeof list;
    for (const url of [`/defend/plans/${idA}`, `/defend/plans/${idA}/sign`]) {
      const res = await w.h.get(ALICE, url);
      expect(res.body, url).toContain("data-plan-supersession-unknown");
      expect(res.body, url).not.toContain("Sign with your passkey");
      expect(res.body, url).not.toContain('id="signer-handoff"');
    }
    w.h.state.listKeys = list;

    // Candidate object read failure for idB only.
    const getBytes = w.h.state.getBytes.bind(w.h.state);
    w.h.state.getBytes = (async (k, max) => {
      if (k.endsWith(`defend/plans/${idB}.json`)) throw new Error("candidate read failed");
      return await getBytes(k, max);
    }) as typeof getBytes;
    for (const url of [`/defend/plans/${idA}`, `/defend/plans/${idA}/sign`]) {
      const res = await w.h.get(ALICE, url);
      expect(res.body, url).toContain("data-plan-supersession-unknown");
      expect(res.body, url).not.toContain("Sign with your passkey");
      expect(res.body, url).not.toContain('id="signer-handoff"');
    }
    w.h.state.getBytes = getBytes;
  });

  it("H1: queued requests across sweeps still supersede the earlier answer even when the later plan's id time precedes the first answer's created time", async () => {
    const w = await world();
    const baseMs = Date.parse(String(SWARM.created));
    const idA = ulid(baseMs + 5);
    const idB = ulid(baseMs + 6);
    const createdA = new Date(baseMs + 61_000).toISOString().replace(".000Z", "Z");
    const createdB = new Date(baseMs + 121_000).toISOString().replace(".000Z", "Z");
    const expA = new Date(baseMs + 961_000).toISOString().replace(".000Z", "Z");
    const expB = new Date(baseMs + 1_021_000).toISOString().replace(".000Z", "Z");
    const makeAt = (created: string, expires_at: string): Obj => {
      const next = { ...SWARM, created, expires_at };
      const parsed = readResponsePlan(next);
      if (!parsed.ok) throw new Error(parsed.path);
      return { ...next, preview: planWords(parsed.value) } as unknown as Obj;
    };
    await answer(w, idA, makeAt(createdA, expA));
    await answer(w, idB, makeAt(createdB, expB));
    w.h.clock.now = new Date(baseMs + 121_000);
    for (const url of [`/defend/plans/${idA}`, `/defend/plans/${idA}/sign`]) {
      const res = await w.h.get(ALICE, url);
      expect(res.body, url).toContain("data-plan-superseded");
      expect(res.body, url).toContain(`href="/defend/plans/${idB}">Open the current plan</a>`);
      expect(res.body, url).not.toContain("Sign with your passkey");
      expect(res.body, url).not.toContain('id="signer-handoff"');
    }
    expect((await w.h.get(ALICE, `/defend/plans/${idB}`)).body).toContain("Sign with your passkey");
    expect((await w.h.get(ALICE, `/defend/plans/${idB}/sign`)).body).toContain('id="signer-handoff"');
  });

  it("unrelated history over 200 plans cannot hide a replacement or lock a fresh plan", async () => {
    const w = await world();
    const baseMs = Date.parse(String(SWARM.created));
    const makeAt = (caseId: string, createdMs: number): Obj => {
      const created = new Date(createdMs).toISOString().replace(".000Z", "Z");
      const expires_at = new Date(createdMs + 900_000).toISOString().replace(".000Z", "Z");
      const next = { ...SWARM, case_id: caseId, created, expires_at };
      const parsed = readResponsePlan(next);
      if (!parsed.ok) throw new Error(parsed.path);
      return { ...next, preview: planWords(parsed.value) } as unknown as Obj;
    };
    const idA = ulid(baseMs + 60_000);
    const idB = ulid(baseMs + 62_000);
    await answer(w, idA, makeAt(CASE_ID, baseMs + 60_000));
    await answer(w, idB, makeAt(CASE_ID, baseMs + 62_000));
    for (let k = 0; k < 207; k++) {
      const otherCase = createHash("sha256").update(`other-${k}`).digest("hex");
      const t = baseMs + 65_000 + k * 3_000;
      await answer(w, ulid(t), makeAt(otherCase, t));
    }
    w.h.clock.now = new Date(baseMs + 710_000);
    const freshMs = baseMs + 710_000;
    const freshId = ulid(freshMs);
    const freshCase = "7".repeat(64);
    const hash = planHash(await answer(w, freshId, makeAt(freshCase, freshMs)));
    const list = vi.spyOn(w.h.state, "listKeys");
    const link = signerLink(await w.h.get(ALICE, `/defend/plans/${freshId}/sign`));
    expect(link.body).toContain(freshCase);
    expect(list.mock.calls.some(([prefix]) => prefix.endsWith("defend/plans/"))).toBe(false);
    const signed = await w.h.post(ALICE, `/defend/plans/${freshId}/sign`, {
      intent: link.intent,
      record: reply(freshId, hash, w.a),
    });
    expect(signed.body).toContain("Signed and recorded");
    for (const url of [`/defend/plans/${idA}`, `/defend/plans/${idA}/sign`]) {
      const res = await w.h.get(ALICE, url);
      expect(res.body, url).toContain("data-plan-superseded");
      expect(res.body, url).not.toContain("Sign with your passkey");
    }
  });

  it.each(["unreadable", "mismatched", "malformed", "missing"])(
    "withholds signing when the case pointer is %s",
    async (fault) => {
      const w = await world();
      const id = planIdOf(await ask(w, {}));
      await answer(w, id, SWARM, fault !== "missing");
      if (fault !== "missing") {
        const dir = `defend/plans/current/${CASE_ID}/`;
        const other = ulid(w.h.clock.now.getTime());
        const path = key(w.h, dir + (fault === "malformed" ? "invalid.json" : `20261019030100-${other}.json`));
        await w.h.state.putBytesConditional(
          path,
          fault === "unreadable" ? Buffer.from("{}") : currentPlanBytes(CASE_ID, id),
          "application/json",
          { ifNoneMatch: true },
        );
      }
      const page = await w.h.get(ALICE, `/defend/plans/${id}/sign`);
      expect(page.body).toContain("data-plan-supersession-unknown");
      expect(page.body).not.toContain('id="signer-handoff"');
    },
  );

  it("M1: sibling parts of a five-part split response remain independently signable, and a genuinely later plan supersedes all of them", async () => {
    const w = await world();
    const baseMs = Date.parse(String(SWARM.created));
    const askId = ulid(baseMs + 1);
    const parts = [1, 2, 3, 4, 5].map((k) => partId(askId, k));
    for (const id of [...parts].reverse()) await answer(w, id, SWARM, id === askId);
    w.h.clock.now = new Date(baseMs + 1_000);
    for (const id of parts) {
      const review = await w.h.get(ALICE, `/defend/plans/${id}`);
      expect(review.body, id).toContain("Sign with your passkey");
      expect(review.body, id).not.toContain("data-plan-superseded");
      const handoff = await w.h.get(ALICE, `/defend/plans/${id}/sign`);
      expect(handoff.body, id).toContain('id="signer-handoff"');
      expect(handoff.body, id).not.toContain("data-plan-superseded");
    }
    const laterMs = baseMs + 60_000;
    const laterId = ulid(laterMs);
    const laterCreated = new Date(laterMs).toISOString().replace(".000Z", "Z");
    const laterExp = new Date(laterMs + 900_000).toISOString().replace(".000Z", "Z");
    const laterNext = { ...SWARM, created: laterCreated, expires_at: laterExp };
    const laterParsed = readResponsePlan(laterNext);
    if (!laterParsed.ok) throw new Error(laterParsed.path);
    await answer(w, laterId, { ...laterNext, preview: planWords(laterParsed.value) } as unknown as Obj);
    w.h.clock.now = new Date(laterMs + 1_000);
    for (const id of parts) {
      const review = await w.h.get(ALICE, `/defend/plans/${id}`);
      expect(review.body, id).toContain("data-plan-superseded");
      expect(review.body, id).toContain(`href="/defend/plans/${laterId}">Open the current plan</a>`);
      expect(review.body, id).not.toContain("Sign with your passkey");
      const handoff = await w.h.get(ALICE, `/defend/plans/${id}/sign`);
      expect(handoff.body, id).toContain("data-plan-superseded");
      expect(handoff.body, id).toContain(`href="/defend/plans/${laterId}">Open the current plan</a>`);
      expect(handoff.body, id).not.toContain('id="signer-handoff"');
    }
  });

  it("offers nothing to sign once the plan expired", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const c14n = await answer(w, id);
    const plan = parsePlan(c14n);
    if (!plan.ok) throw new Error(plan.path);
    w.h.clock.now = new Date(Date.parse(plan.value.expires_at) + 1000);
    const res = await w.h.get(ALICE, `/defend/plans/${id}/sign`);
    expect(res.status).toBe(303);
    expect(res.headers.location).toBe(`/defend/plans/${id}`);
  });
});

describe("POST /defend/plans/:id/sign: the signature write", () => {
  it("files {plan, sigs} from the verifier's own bytes, the judge's stored shape, write-once; a second approver beside it", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const c14n = await answer(w, id);
    const hash = planHash(c14n);
    const link = signerLink(await w.h.get(ALICE, `/defend/plans/${id}`));
    const res = await w.h.post(ALICE, `/defend/plans/${id}/sign`, {
      intent: link.intent,
      record: reply(id, hash, w.a),
    });
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("Signed and recorded");
    const rel = planKeys.signed(hash, Date.parse(String(SWARM.created)));
    expect(rel).toBe(`console/defend/signed-plans/${hourOf(Date.parse(String(SWARM.created)))}/${hash}.json`);
    const stored = await text(w.h, rel);
    const p = parseCanonical(stored ?? "");
    if (!p.ok) throw new Error("not canonical");
    const v = p.value as Obj;
    expect(Object.keys(v).sort()).toEqual(["plan", "sigs"]);
    expect(canon(v.plan as Json)).toBe(c14n);
    expect(readResponsePlan(v.plan).ok).toBe(true);
    expect((v.sigs as Obj[]).map((s) => s.credential_id)).toEqual([w.a.credential_id]);
    // The same reply again writes nothing.
    const again = await w.h.post(ALICE, `/defend/plans/${id}/sign`, {
      intent: link.intent,
      record: reply(id, hash, w.a),
    });
    expect(again.body).toContain("Already recorded");
    const waiting = await w.h.get(BOB, `/defend/plans/${id}`);
    expect(waiting.body).toContain('class="plan-second"');
    // Bob, the second keeper, signs the same plan_hash for the held tranche.
    const b = w.b;
    if (b === null) throw new Error("two approvers");
    const bob = await w.h.post(BOB, `/defend/plans/${id}/sign`, {
      intent: w.h.intent(BOB, planSignFormId(id, hash)),
      record: reply(id, hash, b),
    });
    expect(bob.body).toContain("Signature recorded");
    expect(await text(w.h, planKeys.sig(hash, b.credential_id))).not.toBeNull();
    expect(await text(w.h, rel)).toBe(stored);
    // Signed: the page says so. The case is as it was, so there is no remainder to ask for.
    const page = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(page.body).toContain("A signature is recorded");
    expect(page.body).not.toContain(PLAN_CHECK_WORDS.remainder);
    expect(page.body).not.toContain("Plan this case again");
    expect(page.body).not.toContain('class="plan-second"');
    expect(page.body).not.toContain(`href="https://${SIGN_HOST}/warrant#`);
    expect(page.body).not.toContain("waits for one more check</span>");
    expect((await w.h.get(BOB, `/defend/plans/${id}/sign`)).status).toBe(303);
  });

  it("stops asking for a signature when the held tranche is recorded as done", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const bytes = await answer(w, id);
    const hash = planHash(bytes);
    const link = signerLink(await w.h.get(ALICE, `/defend/plans/${id}`));
    await w.h.post(ALICE, `/defend/plans/${id}/sign`, { intent: link.intent, record: reply(id, hash, w.a) });
    const steps = (SWARM.steps as Obj[]).filter((s) => s.tranche === "held").length;
    const done = sealEntry(
      { kind: "plan_done", act_hash: hash, done: { tranche: "held", state: "complete", contained: steps, steps } },
      null,
      {
        verifier_build: "b".repeat(64),
        at: "2026-10-19T03:02:00Z",
        authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 1, seq: 0 },
      },
    );
    await w.h.state.putBytes(
      key(w.h, ledgerKey(done.seq)),
      Buffer.from(canon(done as unknown as Json)),
      "application/json",
    );
    await w.h.state.putBytes(
      key(w.h, HEAD_KEY),
      Buffer.from(canon(headOf(fold(EMPTY_STATE, done)) as Json)),
      "application/json",
    );
    for (const who of [ALICE, VIEWER]) {
      const page = await w.h.get(who, `/defend/plans/${id}`);
      expect(page.body).not.toContain("The steps that wait need one more check");
      expect(page.body).not.toContain("waits for one more check</span>");
      expect(page.body).not.toContain(`href="https://${SIGN_HOST}/warrant#`);
    }
    expect((await w.h.get(ALICE, `/defend/plans/${id}/sign`)).status).toBe(303);
  });

  it("refuses a hash other than the verifier's plan, another approver's passkey, an expired plan, and another plan's intent", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const hash = planHash(await answer(w, id));
    const before = w.h.bucket.objects.size;
    const other = "f".repeat(64);
    const forged = await w.h.post(ALICE, `/defend/plans/${id}/sign`, {
      intent: w.h.intent(ALICE, planSignFormId(id, other)),
      record: reply(id, other, w.a),
    });
    expect(forged.status).toBe(409);
    const bobKey = w.b;
    if (bobKey === null) throw new Error("two approvers");
    const notHers = await w.h.post(ALICE, `/defend/plans/${id}/sign`, {
      intent: w.h.intent(ALICE, planSignFormId(id, hash)),
      record: reply(id, hash, bobKey),
    });
    expect(notHers.status).toBe(403);
    const crossed = await w.h.post(ALICE, `/defend/plans/${id}/sign`, {
      intent: w.h.intent(ALICE, planSignFormId("01JAAAAAAAAAAAAAAAAAAAAAAA", hash)),
      record: reply(id, hash, w.a),
    });
    expect(crossed.status).toBe(400);
    const body = await w.h.post(ALICE, `/defend/plans/${id}/sign`, {
      intent: w.h.intent(ALICE, planSignFormId(id, hash)),
      record: canon({ v: 1, body_c14n: "{}", sigs: [] }),
    });
    expect(body.status).toBe(400);
    w.h.clock.now = new Date(Date.parse(String(SWARM.expires_at)) + 1000);
    const late = await w.h.post(ALICE, `/defend/plans/${id}/sign`, {
      intent: w.h.intent(ALICE, planSignFormId(id, hash)),
      record: reply(id, hash, w.a),
    });
    expect(late.status).toBe(422);
    // (item 1): the late signature is not applied; with no rebuilt plan yet, the page says how long ago the plan
    // expired and the console files one ask so verifier-plan rebuilds it now. No signature is written.
    expect(late.body).toContain("This plan expired 1 s ago, so your signature was not applied.");
    expect(late.body).toContain("Open the case's current plan");
    const added = [...w.h.bucket.objects.keys()].filter((k) => !k.includes("/console/defend/plans/"));
    expect(w.h.bucket.objects.size - before).toBe(1);
    expect(added.some((k) => k.includes(`plans/signed`) || k.includes("/sigs/"))).toBe(false);
  });

  it("binds the extension outputs to the signature before recording the plan", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const hash = planHash(await answer(w, id));
    const post = (sig: Obj) =>
      w.h.post(ALICE, `/defend/plans/${id}/sign`, {
        intent: w.h.intent(ALICE, planSignFormId(id, hash)),
        record: reply(id, hash, w.a, sig),
      });
    const extra = Buffer.concat([Buffer.from([0xa1, 0x6b]), Buffer.from("hmac-secret"), Buffer.from([0xf5])]);
    const signed = planSig(w.a, hash, { flags: 0x85, extra });
    const changed = Buffer.from(String(signed.authenticator_data), "base64url");
    changed[changed.length - 1] = 0xf4;
    expect((await post({ ...signed, authenticator_data: b64u(changed) })).status).toBe(422);
    expect(await text(w.h, planKeys.signed(hash, Date.parse(String(SWARM.created))))).toBeNull();
    expect((await post(signed)).status).toBe(200);
  });

  it("verifies the assertion before the write-once put: a junk or mis-bound reply is refused and leaves the slot free", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const hash = planHash(await answer(w, id));
    const before = w.h.bucket.objects.size;
    const rel = planKeys.signed(hash, Date.parse(String(SWARM.created)));
    const post = (r: string) =>
      w.h.post(ALICE, `/defend/plans/${id}/sign`, { intent: w.h.intent(ALICE, planSignFormId(id, hash)), record: r });
    const good = planSig(w.a, hash) as Obj;
    // Alice's own credential id, but a signature that is no passkey's.
    const junk = await post(
      reply(id, hash, w.a, {
        ...good,
        authenticator_data: "A".repeat(64),
        client_data_json: "B".repeat(96),
        signature: "C".repeat(96),
      }),
    );
    expect(junk.status).toBe(422);
    expect(junk.body).toContain("does not verify against your passkey");
    // A genuine signature over a different plan, over the right plan on another relying party, without user verification.
    for (const sig of [
      planSig(w.a, hash, { challenge: planChallenge("f".repeat(64)) }),
      planSig(w.a, hash, { rpId: "sign.elsewhere.example.test" }),
      planSig(w.a, hash, { flags: 0x01 }),
      // A flagged extension must be one complete, canonical map. Missing, extra and unflagged bytes fail.
      planSig(w.a, hash, { flags: 0x85 }),
      planSig(w.a, hash, { flags: 0x85, extra: Buffer.from([0xa0, 0x00]) }),
      planSig(w.a, hash, { flags: 0x85, extra: Buffer.from([0xb8, 0x00]) }),
      planSig(w.a, hash, { flags: 0x85, extra: Buffer.from([0x80]) }),
      planSig(w.a, hash, { flags: 0xc5, extra: Buffer.from([0xa0]) }),
      planSig(w.a, hash, { extra: Buffer.from([0xa0]) }),
      planSig(w.a, hash, { flags: 0x05 | 0x40 }),
      planSig(w.a, hash, { flags: 0x05 | 0x08 }),
      planSig(w.a, hash, { flags: 0x05 | 0x10 }),
      planSig(w.a, hash, { origin: "https://sign.elsewhere.example.test" }),
    ]) {
      expect((await post(reply(id, hash, w.a, sig))).status).toBe(422);
    }
    // Another keeper's genuine signature under Alice's credential id does not verify against Alice's key.
    const bob = w.b;
    if (bob === null) throw new Error("two approvers");
    const swapped = await post(reply(id, hash, w.a, { ...planSig(bob, hash), credential_id: w.a.credential_id }));
    expect(swapped.status).toBe(422);
    // A reply with a missing field is refused as incomplete.
    const { signature: _s, ...partial } = good;
    expect((await post(reply(id, hash, w.a, partial))).status).toBe(400);
    expect(w.h.bucket.objects.size).toBe(before);
    expect(await text(w.h, rel)).toBeNull();
    // An empty map is valid extension data. It is covered by the genuine signature.
    const signed = planSig(w.a, hash, { flags: 0x85, extra: Buffer.from([0xa0]) });
    const ok = await post(reply(id, hash, w.a, signed));
    expect(ok.status, ok.body).toBe(200);
    expect(ok.body).toContain("Signed and recorded");
    expect(await text(w.h, rel)).not.toBeNull();
  });

  it("answers a signature seconds late with the plan rebuilt now, its differences and one touch to sign it", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const hash = planHash(await answer(w, id));
    const late = Date.parse(String(SWARM.expires_at)) + 4_000;
    // verifier-plan rebuilt the plan from the case's newest version and moved the case's current pointer.
    const next = planIdOf(await ask(w, {}));
    const shift = (iso: Json | undefined): string =>
      new Date(Date.parse(String(iso)) + 600_000).toISOString().replace(/\.\d{3}Z$/, "Z");
    const body = { ...SWARM, created: shift(SWARM.created), expires_at: shift(SWARM.expires_at) } as Obj;
    const { preview: _p, ...rest } = {
      ...body,
      plan_id: next,
      instance_id: w.h.deps.config.config.instance_id,
      hub_account_id: await hub(w),
    } as Obj;
    await answer(w, next, { ...body, preview: planWords(rest as never) as unknown as Json });
    w.h.clock.now = new Date(late);
    const res = await w.h.post(ALICE, `/defend/plans/${id}/sign`, {
      intent: w.h.intent(ALICE, planSignFormId(id, hash)),
      record: reply(id, hash, w.a),
    });
    expect(res.status).toBe(422);
    expect(res.body).toContain(
      "This plan expired 4 s ago, so your signature was not applied. Here is the same response rebuilt now:",
    );
    expect(res.body).toContain("<li>No step differs.</li>");
    const link = signerLink(res);
    expect(link.return).toBe(`/defend/plans/${next}/sign`);
    expect(JSON.parse(link.body).plan_id).toBe(next);
  });

  it("asks for the whole case again on an expired plan, and nothing old executes", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    await answer(w, id);
    w.h.clock.now = new Date(Date.parse(String(SWARM.expires_at)) + 60_000);
    const page = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(page.body).toContain('<button type="submit" class="button">Plan this case again</button>');
    expect(page.body).not.toContain(PLAN_CHECK_WORDS.remainder);
    expect(page.body).not.toContain("/warrant#");
    const res = await w.h.post(ALICE, "/defend/plan-request", fillPostForm(page.body, "/defend/plan-request", {}));
    const next = planIdOf(res);
    const a = readCasePlanAsk(JSON.parse((await text(w.h, planKeys.ask(next))) ?? "null"));
    expect(a).toMatchObject({ case_id: CASE_ID, case_sha256: CASE_SHA, remainder_of: null });
  });
});

// One approver. Her signature runs the first part of a plan; the other steps wait for the four words of a Warden mail.
// The verifier is played by its own functions over the console's bucket, and she uses only what the pages and the mail
// give her.
const MIN = 60_000;
const at = (w: World): number => w.h.clock.now.getTime();
const wait = (w: World, ms: number): void => {
  w.h.clock.now = new Date(at(w) + ms);
};
const spaced = (html: string): string =>
  html
    .replace(/<script[\s\S]*?<\/script>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/\s+/g, " ")
    .replace(/ ([.,;:])/g, "$1")
    .trim();

/** The recorded swarm plan with a leaked key in it and three more steps that wait: 2 of its 8 steps run at once. */
function leaked(over: Obj = {}): Obj {
  const [key, perimeter, sessions, user, bucket] = SWARM.steps as Obj[];
  if (key === undefined || bucket === undefined) throw new Error("the recorded plan has five steps");
  const others = ["exports", "logs", "backups"].map((name, i) => ({
    ...(JSON.parse(JSON.stringify(bucket).replaceAll("exfil.example.com", `${name}.example.com`)) as Obj),
    n: 6 + i,
  }));
  const steps = [{ ...key, facts: {} }, perimeter, sessions, user, bucket, ...others];
  const next = { ...SWARM, steps, caps: { ...(SWARM.caps as Obj), steps: 8, unheld_steps: 2 }, ...over };
  const read = readResponsePlan(next as Json);
  if (!read.ok) throw new Error(read.path);
  return { ...next, preview: planWords(read.value) } as unknown as Obj;
}

/** What the passkey page posts for one signature by `key` over a body. */
function passkeyRecord(key: Key, tag: Parameters<typeof taggedHash>[0], c14n: string): string {
  const counter = Buffer.alloc(4);
  const auth = Buffer.concat([sha(RP_ID), Buffer.from([UP | UV]), counter]);
  const challenge = challengeOf(taggedHash(tag, c14n));
  const client = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin: ORIGIN }));
  const sig = {
    kind: "webauthn",
    credential_id: key.credential_id,
    authenticator_data: b64u(auth),
    client_data_json: b64u(client),
    signature: b64u(cryptoSign("sha256", Buffer.concat([auth, sha(client)]), key.priv)),
  };
  return canon({ v: 1, body_c14n: c14n, sigs: [sig] });
}

const CONFIRM_KEY = {
  generateMac: (m: Uint8Array) =>
    Promise.resolve(new Uint8Array(createHmac("sha256", "a test key, never KMS material").update(m).digest())),
};

/** The verifier for one plan: `pass()` is one of its passes at the clock's time, and `mails` is what it sent. */
async function verifierOf(w: World, c14n: string) {
  const parsed = parsePlan(c14n);
  if (!parsed.ok) throw new Error(parsed.path);
  const plan = parsed.value;
  const hash = planHash(c14n);
  const state = await w.h.deps.authority?.fold();
  if (state === undefined) throw new Error("no authority");
  const roster = rosterOf(state, new Map());
  const mails: { subject: string; text: string }[] = [];
  const read = async (rel: string) => {
    const t = await text(w.h, rel);
    return t === null ? { state: "absent" as const } : { state: "present" as const, text: t };
  };
  const putOnce = async (rel: string, body: string) => {
    if ((await text(w.h, rel)) !== null) return "exists" as const;
    await w.h.state.putBytesConditional(key(w.h, rel), Buffer.from(body), "application/json", { ifNoneMatch: true });
    return "written" as const;
  };
  const topic = { publish: (subject: string, t: string) => Promise.resolve(void mails.push({ subject, text: t })) };
  const mail = { console_origin: "https://console.example.test" };
  const ports = {
    confirm: { key: CONFIRM_KEY, topic, ...mail },
    hold: { topic, mail, store: { read, putOnce, scan: async () => ({ keys: [], tampered: [] }) } },
    attempts: {
      putIfAbsent: async (k: string, b: string) => (await putOnce(k, b)) === "written",
      get: (k: string) => text(w.h, k),
    },
  } as unknown as PlanSettlePorts;
  const filed = (rel: string) => {
    const dir = key(w.h, rel);
    const keys = [...w.h.bucket.objects.keys()].filter((k) => k.startsWith(dir) && /[0-9a-f]{64}\.json$/.test(k));
    return keys.map((k) => ({
      stored: Buffer.from(w.h.bucket.objects.get(k) ?? new Uint8Array()).toString("utf8"),
      last_modified_ms: w.h.bucket.lastModified.get(k) ?? 0,
    }));
  };
  let last: DefendEntry | null = null;
  let ledger = EMPTY_STATE;
  const append = async (draft: Parameters<typeof sealEntry>[0]) => {
    last = sealEntry(draft, last, {
      verifier_build: "b".repeat(64),
      at: formatUtcSeconds(at(w)),
      authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 1, seq: 0 },
    });
    ledger = fold(ledger, last);
    const put = (rel: string, v: unknown) =>
      w.h.state.putBytes(key(w.h, rel), Buffer.from(canon(v as Json)), "application/json");
    await put(ledgerKey(last.seq), last);
    await put(HEAD_KEY, headOf(ledger));
  };
  const steps = (tranche: "now" | "held") => plan.steps.filter((s) => s.tranche === tranche).map((s) => s.n);
  const run = async (tranche: "now" | "held") => {
    const ns = steps(tranche);
    const { plan_id, case_id, expires_at } = plan;
    const accepted = { plan_id, case_id, tranche, steps: ns, apply_at: formatUtcSeconds(at(w)) };
    await append({ kind: "plan_accepted", act_hash: hash, drill: false, expires_at, plan: accepted });
    for (const n of ns)
      await append({ kind: "plan_step_outcome", act_hash: hash, drill: false, step: { n, outcome: "applied" } });
    const done = { tranche, state: "complete" as const, contained: ns.length, steps: ns.length };
    await append({ kind: "plan_done", act_hash: hash, done });
  };
  let taken: "none" | "now" | "held" = "none";
  let gate = "none";
  const settle = async (held: HeldState, signers: readonly CountedSig[]) =>
    settlePlanHeld(ports, {
      decision: {
        outcome: "accepted",
        plan_hash: hash,
        plan,
        signers,
        now_steps: steps("now"),
        held_steps: steps("held"),
        held,
        apply_ms: at(w),
        counts_toward_day: false,
      },
      signed_ms: Date.parse(plan.created),
      confirm_sent: (await text(w.h, `${CONFIRM_SLOTS_PREFIX}${hash}/sent.json`)) !== null,
      filings: held.state === "held" ? [] : filed(`${CONFIRM_REQUESTS_PREFIX}${hash}/`),
      cancels: filed(cancelDir(hash)),
      record: readHeldRecord((await text(w.h, holdKey(hash))) ?? ""),
      now: { early: at(w), late: at(w) },
      env: { instance_id: plan.instance_id, hub_account_id: plan.hub_account_id },
      roster,
    });
  return {
    mails,
    hash,
    gate: () => gate,
    /** The four words of the newest mail that asks for them, as she reads them there. */
    words: (): string => {
      const asks = mails.map((m) => /type: ([a-z]+(?: [a-z]+){3})\./.exec(m.text)?.[1]).filter((x) => x !== undefined);
      return asks.at(-1) ?? "";
    },
    pass: async (): Promise<void> => {
      const signed = parseCanonical((await text(w.h, planKeys.signed(hash, Date.parse(plan.created)))) ?? "");
      if (!signed.ok) return;
      const cred = String(((signed.value as Obj).sigs as Obj[])[0]?.credential_id);
      const who = roster.keepers.find((k) => k.credentials.some((c) => c.credential_id === cred));
      const signers = [{ keeper_id: who?.keeper_id, credential_id: cred, key_class: "synced", counter: 0 }];
      if (taken === "none") {
        await run("now");
        taken = "now";
      }
      if (taken === "held") return;
      const record = readHeldRecord((await text(w.h, holdKey(hash))) ?? "");
      const waiting: HeldState = { state: "pending_quorum", until_ms: Date.parse(plan.expires_at) };
      let r = record === null ? await settle(waiting, signers as unknown as CountedSig[]) : null;
      if (r?.sent === true) await putOnce(`${CONFIRM_SLOTS_PREFIX}${hash}/sent.json`, canon({ v: 1, act_hash: hash }));
      const [confirmed] = r?.confirmations ?? [];
      if (record !== null || confirmed !== undefined) {
        const from = record === null ? (confirmed?.at_ms ?? 0) : Date.parse(record.hold_until) - 15 * MIN;
        const held: HeldState = { state: "held", until_ms: from + 15 * MIN, hold_s: 900 };
        r = await settle(held, signers as unknown as CountedSig[]);
      }
      gate = r?.gate ?? "none";
      if (gate === "execute") {
        await run("held");
        taken = "held";
      }
    },
  };
}

/** One approver signs a plan the way the pages lead her: the plan page, the passkey page, the receipt. */
async function signedAlone(classes: readonly DefendClass[] = ["identity", "contain", "exposure"]) {
  const w = await world({ solo: true, classes });
  const id = planIdOf(await ask(w, {}));
  const v = await verifierOf(w, await answer(w, id, leaked()));
  const path = `/defend/plans/${id}`;
  const before = await w.h.get(ALICE, path);
  const link = signerLink(before);
  const receipt = await w.h.post(ALICE, link.return, { intent: link.intent, record: reply(id, v.hash, w.a) });
  expect(receipt.status, receipt.body).toBe(200);
  const open = (who = ALICE) => w.h.get(who, path);
  /** Types `words` into the form of `page` and presses its button. */
  const type = async (words: string, page?: RawResponse) =>
    w.h.post(ALICE, `${path}/confirm`, fillPostForm((page ?? (await open())).body, `${path}/confirm`, { words }));
  /** The passkey page's part: she signs what the console handed over, and it posts the record back. */
  const passkey = async (handoff: RawResponse, tag: Parameters<typeof passkeyRecord>[1] = CONFIRM_TAG) => {
    const x = signerLink(handoff);
    const { objects, lastModified } = w.h.bucket;
    const had = new Set(objects.keys());
    const res = await w.h.post(ALICE, x.return, { intent: x.intent, record: passkeyRecord(w.a, tag, x.body) });
    for (const k of objects.keys()) if (!had.has(k)) lastModified.set(k, at(w));
    return res;
  };
  return { w, v, id, path, before, receipt, open, type, passkey };
}

const checkOf = (page: RawResponse): string =>
  spaced(/<section class="card" data-plan-check="[a-z]+">[\s\S]*?<\/section>/.exec(page.body)?.[0] ?? "");
const FIELD = 'name="words"';
const REFRESH = /http-equiv="refresh"/;
/** Where the passkey page would send each thing this page asks to sign. */
const signs = (page: RawResponse): string[] =>
  [...page.body.matchAll(/\/warrant#([A-Za-z0-9_-]+)"/g)].map(
    (m) => (JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8")) as { return: string }).return,
  );

describe("a plan with one approver", () => {
  it("runs all 8 steps: she signs, types the four words of the mail on the plan's page, and waits 15 minutes", async () => {
    const { w, v, path, before, receipt, open, type, passkey } = await signedAlone();
    expect(spaced(before.body)).toContain(
      "One more check means: you type four words from a Warden mail. The steps then run 15 minutes later.",
    );
    expect(spaced(receipt.body)).toContain(
      "Your signature is recorded. The 6 steps that wait need one more check from you: four words that Warden mails you now.",
    );
    expect(receipt.body).toContain(`<a class="button primary" href="${path}">Type the four words</a>`);
    // The plan's six check words are not the four of the mail: they do not stand beside the ask for those.
    expect(receipt.body).not.toContain(planSeal(v.hash).words.join(" "));

    // Before the verifier's first pass nothing has run, and the mail is on its way. The page asks again by itself, so
    // that its headline stays true, but never while words are typed and never without scripts.
    const first = await open();
    expect(first.body).toContain(`p = "${path}"; if (w !== null && (w.value !== "" || w === document.activeElement))`);
    expect(first.body).not.toMatch(REFRESH);
    expect(checkOf(first)).toContain(
      "You signed. The leaked key still works. Done: 0 of 8. 2 steps run now. The other 6 steps need one more check from you. Warden mails you four words within a minute.",
    );
    await v.pass();
    expect(v.mails).toHaveLength(1);
    expect(v.mails[0]?.text).toContain(
      `You signed response plan ${planLabel(v.hash)}. Its held steps run only when you confirm.`,
    );

    wait(w, MIN);
    const page = await open();
    expect(checkOf(page)).toMatch(
      /^You signed\. The leaked key is off\. Done: 2 of 8\. The other 6 steps need one more check from you\. Type the four words we just mailed you\. So nobody can do this with your passkey alone\. Four words from the mail The words work until 03:15 UTC\. [0-9 a-z]+ Confirm with your passkey Then the 6 steps run at about 03:18 UTC, 16 minutes from now\. Cancel the steps that wait$/,
    );
    expect(page.body).not.toContain("location.reload(); else location.replace(p)");
    // The box stands above everything else of the plan, and the page says that it is signed.
    expect(page.body.indexOf("data-plan-check")).toBeLessThan(page.body.indexOf("data-plan-id"));
    expect(page.body).toContain('data-plan-state="signed"');
    expect(page.body).toContain('<span class="plan-state">Signed</span><span class="mono">2 of 8 done</span>');

    const handoff = await type(v.words(), page);
    // What the passkey page will show stands here first, in open text.
    expect(spaced(handoff.body)).toContain(
      `Confirm with your passkey Your passkey page shows the same words. Sign only if they match. The words you typed: ${v.words()} Check words of the plan: ${planSeal(v.hash).words.join(" ")} Open the passkey page Plan ${planLabel(v.hash)}`,
    );
    const x = signerLink(handoff);
    expect(JSON.parse(x.body)).toEqual({
      v: 1,
      kind: "defend.confirm",
      hub_account: await hub(w),
      instance: w.h.deps.config.config.instance_id,
      act_hash: v.hash,
      words: v.words().split(" "),
      not_after: SWARM.expires_at,
    });
    const recorded = await passkey(handoff);
    expect(spaced(recorded.body)).toContain("Confirmation recorded");
    expect(recorded.body).toContain(`<a class="button primary" href="${path}">Open the plan</a>`);

    const checking = await open();
    expect(checkOf(checking)).toMatch(/^You typed the four words\. Warden got them at 03:02 UTC/);
    expect(checking.body).toMatch(REFRESH);
    expect(checking.body).not.toContain(FIELD);
    await v.pass();
    const confirmed = await open();
    expect(checkOf(confirmed)).toBe(
      "You confirmed. The 6 steps run at about 03:18 UTC. Done: 2 of 8. Cancel the steps that wait",
    );
    expect(confirmed.body).not.toContain(FIELD);

    wait(w, 14 * MIN);
    await v.pass();
    expect(v.gate()).toBe("wait");
    wait(w, 2 * MIN);
    await v.pass();
    expect(v.gate()).toBe("execute");
    const done = await open();
    expect(done.body).toContain("8 of 8 done");
    expect(done.body.match(/<li class="step" [^>]*data-status="done"/g)).toHaveLength(8);
    expect(done.body).not.toContain("data-plan-check");
  });

  it("keeps wrong words in the field, says so, and after three tries that the steps will not run", async () => {
    const { w, v, path, open, type, passkey } = await signedAlone();
    await v.pass();
    const objects = w.h.bucket.objects.size;
    // Words that cannot be right never reach the passkey page and cost no try.
    for (const [typed, why] of [
      ["abacus abbey acorn", "You typed 3 words."],
      ["abacus abbey acorn akre", 'Check the spelling of "akre".'],
    ] as const) {
      const res = await type(typed);
      expect(res.status).toBe(422);
      expect(checkOf(res)).toContain(
        `Those are not the four words from the newest mail. Nothing was confirmed. ${why} Confirm with your passkey`,
      );
      expect(res.body).toMatch(new RegExp(`name="words" value="${typed}" aria-invalid="true"`));
      expect(signs(res)).not.toContain("/defend/confirm/decide");
    }
    expect((await type("  ")).body).toContain("Type the four words from the mail. Nothing was confirmed.");
    expect(w.h.bucket.objects.size).toBe(objects);

    for (const [wrong, left] of [
      ["abacus abbey acorn acre", "You can try 2 more times."],
      ["abbey acorn acre abacus", "You can try one more time."],
    ] as const) {
      const answer = `Those are not the four words from the newest mail. Nothing was confirmed. ${left} Confirm with your passkey`;
      await passkey(await type(wrong));
      await v.pass();
      wait(w, MIN);
      const page = await open();
      expect(checkOf(page)).toContain(answer);
      expect(page.body).toContain(`value="${wrong}" aria-invalid="true"`);
      // The same words again are refused here, without the passkey page, and cost no try. So are the first ones.
      for (const typed of [wrong.toUpperCase(), "abacus abbey acorn acre"]) {
        const again = await type(typed);
        expect(again.status, typed).toBe(422);
        expect(checkOf(again)).toContain(answer);
        expect(again.body).toContain(`value="${typed}" aria-invalid="true"`);
      }
    }
    await passkey(await type("acorn acre abacus abbey"));
    await v.pass();
    const over = await open();
    expect(checkOf(over)).toBe(
      "Three wrong tries. The 6 steps that waited will not run. Done: 2 of 8. Warden checks the whole case again. The new plan can repeat steps already in place, and can leave out steps that waited. Plan this case again",
    );
    expect(over.body).not.toContain(FIELD);
    const late = await w.h.post(ALICE, `${path}/confirm`, { words: v.words() }, planConfirmFormId(path.slice(14)));
    expect(late.status).toBe(409);
    expect(late.body).toContain("Three wrong tries.");
  });

  it("does not take the words of an older mail", async () => {
    const older = await verifierOf(
      await world({ solo: true }),
      canon(leaked({ nonce: "AAECAwQFBgcICQoLDA0ODw" }) as Json),
    );
    const words = (await confirmWords(CONFIRM_KEY, older.hash)).join(" ");
    const { v, open, type, passkey } = await signedAlone();
    await v.pass();
    expect(words).not.toBe(v.words());
    await passkey(await type(words));
    await v.pass();
    expect(checkOf(await open())).toContain(
      "Those are not the four words from the newest mail. Nothing was confirmed.",
    );
    // The words of its own mail still finish the plan.
    await passkey(await type(v.words()));
    await v.pass();
    expect(checkOf(await open())).toMatch(/^You confirmed\./);
  });

  it("asks for nothing once the plan ended, and leads to the newest plan", async () => {
    const { w, v, path, open } = await signedAlone();
    await v.pass();
    const stale = await open();
    wait(w, 20 * MIN);
    const page = await open();
    expect(checkOf(page)).toBe(
      "This plan ended at 03:15 UTC. Nothing more runs. Done: 2 of 8. Warden checks the whole case again. The new plan can repeat steps already in place, and can leave out steps that waited. Plan this case again",
    );
    expect(page.body).not.toContain(FIELD);
    // A page left open: the form is refused with the same words, and nothing is signed.
    const fields = fillPostForm(stale.body, `${path}/confirm`, { words: v.words() });
    const late = await w.h.post(ALICE, `${path}/confirm`, fields);
    expect(late.status).toBe(409);
    expect(late.body).toContain("This plan ended at 03:15 UTC. Nothing more runs.");
    expect(signs(late)).toEqual([]);
    const newer = ulid(at(w));
    const times = { created: "2026-10-19T03:20:00Z", expires_at: "2026-10-19T03:35:00Z" };
    await answer(w, newer, leaked(times));
    const again = await open();
    expect(again.body).toContain(`<a class="button primary" href="/defend/plans/${newer}">Open the newest plan</a>`);
    expect(checkOf(again)).not.toContain("Plan this case again");
  });

  it("says in a second tab that it is already done", async () => {
    const { v, path, open, type, passkey } = await signedAlone();
    await v.pass();
    const second = await open();
    const secondHandoff = await type(v.words(), second);
    await passkey(await type(v.words()));
    // The answer to a form has its own address, which nothing can open again: the page goes on to the plan's address.
    const early = await type(v.words(), second);
    expect(early.status).toBe(409);
    expect(checkOf(early)).toMatch(/^You typed the four words\./);
    expect(early.body).toContain(`p = "${path}"`);
    expect(early.body).not.toMatch(REFRESH);
    await v.pass();
    const res = await type(v.words(), second);
    expect(res.status).toBe(409);
    expect(checkOf(res)).toMatch(/^You already confirmed this plan\. The 6 steps run at about 03:17 UTC\./);
    expect(res.body).not.toContain(FIELD);
    // The passkey page that was still open there: the same words, signed again, change nothing.
    const receipt = await passkey(secondHandoff);
    expect(receipt.status).toBe(200);
    expect(spaced(receipt.body)).toContain("Already recorded");
    expect(receipt.body).toContain(`href="${path}">Open the plan</a>`);
  });

  it("cancels the steps that wait from the plan's page, and says so there", async () => {
    const { w, v, path, open, type, passkey } = await signedAlone();
    await v.pass();
    const page = await open();
    expect(signs(page)).toEqual(["/defend/cancel/decide"]);
    expect(page.body).toMatch(/<a class="button" href="[^"]+">Cancel the steps that wait<\/a>/);
    expect(JSON.parse(signerLink(page).body)).toMatchObject({ kind: "defend.cancel", act_hash: v.hash });
    const receipt = await passkey(page, ACT_TAG);
    expect(receipt.status, receipt.body).toBe(200);
    expect(spaced(receipt.body)).toContain(
      "Cancel recorded Your cancel is recorded. Warden reads it within a minute. After that the steps that wait cannot run. Open the plan",
    );
    expect(receipt.body).toContain(`<a class="button primary" href="${path}">Open the plan</a>`);
    const after = await open();
    expect(checkOf(after)).toBe(
      "Cancelled. The 6 steps that waited will not run. Done: 2 of 8. Warden checks the whole case again. The new plan can repeat steps already in place, and can leave out steps that waited. Plan this case again",
    );
    expect(after.body).not.toContain("waits for one more check");
    // The verifier reads it as the plan's cancel, also when the right words arrive after it.
    const words = fillPostForm(page.body, `${path}/confirm`, { words: v.words() });
    expect((await w.h.post(ALICE, `${path}/confirm`, words)).status).toBe(409);
    await expect(type(v.words())).rejects.toThrow("expected one form, found 0");
    await v.pass();
    expect(v.gate()).toBe("cancelled");
  });

  it("leads from Defend to the plan that waits, first on the page, until its steps ran", async () => {
    const { w, v, path, open, type, passkey } = await signedAlone();
    await v.pass();
    const card = async (who = ALICE) => {
      const page = await w.h.get(who, "/defend");
      const at = page.body.indexOf("data-plan-check");
      if (at >= 0) expect(at).toBeLessThan(page.body.indexOf("<h2"));
      return { text: checkOf(page), body: page.body };
    };
    const name = planLabel(v.hash);
    expect((await card()).text).toBe(
      `Plan ${name}: 6 steps need one more check from you Type the four words from the mail by 03:15 UTC. Type the four words`,
    );
    expect((await card()).body).toContain(`<a class="button primary" href="${path}">Type the four words</a>`);
    expect((await card(VIEWER)).text).toBe(`Plan ${name}: 6 steps need one more check from the approver Open the plan`);
    await passkey(await type(v.words()));
    expect((await card()).text).toBe(`Plan ${name}: Warden checks the four words See the answer`);
    await v.pass();
    expect((await card()).text).toBe(`Plan ${name}: 6 steps run at about 03:17 UTC Open the plan`);
    wait(w, 17 * MIN);
    await v.pass();
    expect((await open()).body).toContain("8 of 8 done");
    expect((await card()).text).toBe("");
  });

  it("says no second approver on any page of the plan, but for the heading that is signed", async () => {
    const { w, v, before, receipt, open, type, passkey } = await signedAlone();
    const pages = [before, receipt, await w.h.get(ALICE, "/defend")];
    await v.pass();
    const handoff = await type(v.words());
    pages.push(await open(), await open(VIEWER), await w.h.get(ALICE, "/defend"), handoff, await passkey(handoff));
    pages.push(await open());
    await v.pass();
    pages.push(await open());
    const signed =
      /Held until a second (?:approver|keeper) signs or you confirm by mail; you can cancel them before they run:/g;
    for (const page of pages) expect(page.body.replace(signed, "")).not.toMatch(/second (?:approver|keeper)/i);
    expect(before.body.match(/waits for one more check/g)).toHaveLength(6);
    expect(v.mails.map((m) => m.text).join("")).not.toContain("second approver");
  });

  it("says why the mail did not come, and asks for no words that could not count", async () => {
    // The approver's address is not confirmed, or she has none: the mail did not reach her.
    const { w, v, open } = await signedAlone();
    await v.pass();
    for (const [state, why] of [
      [
        "pending",
        "The mail with the four words did not reach you: your confirmation address is not confirmed yet. Confirm it, then plan this case again. Open Alerts",
      ],
      [
        "missing",
        "No mail with four words went out: you have no confirmation address. Add one, then plan this case again. Open Alerts",
      ],
    ] as const) {
      const rows = [{ keeper_id: K1, state }];
      const run = async () => [{ at: new Date(at(w) - MIN).toISOString(), rows }];
      w.h.deps.gateConfirm = run as unknown as Harness["deps"]["gateConfirm"];
      const page = await open();
      expect(checkOf(page)).toContain(
        `${why} Warden checks the whole case again. The new plan can repeat steps already in place, and can leave out steps that waited. Plan this case again If a mail did reach you, type its four words here. Four words from the mail`,
      );
      // The address was read at the last check: she may have confirmed it since, so the field stays.
      expect(page.body).toContain(FIELD);
    }
    // This kind of step was switched off after the signature: the verifier would refuse it.
    const off = await signedAlone(["identity", "contain"]);
    await off.v.pass();
    const page = await off.open();
    expect(checkOf(page)).toContain("This kind of new action is switched off.");
    expect(page.body).not.toContain(FIELD);
    const post = await off.w.h.post(ALICE, `${off.path}/confirm`, { words: off.v.words() }, planConfirmFormId(off.id));
    expect(post.status).toBe(409);
    expect(signs(post)).not.toContain("/defend/confirm/decide");
  });

  it("stays signed, with the field, when its history cannot be read", async () => {
    const { w, v, open } = await signedAlone();
    await v.pass();
    w.h.bucket.objects.delete(key(w.h, ledgerKey(2)));
    const page = await open();
    expect(checkOf(page)).toMatch(/^You signed\. The other 6 steps need one more check from you\./);
    expect(page.body).toContain(FIELD);
    // A draft would be taken away by the page's script when the live record drops it, with the words in the field.
    expect(page.body).toContain('data-plan-state="signed"');
    expect(spaced(page.body)).not.toContain("Waiting for a signature");
  });

  it("offers the field again when Warden has not answered the typed words after two minutes", async () => {
    const { w, v, open, type, passkey } = await signedAlone();
    await v.pass();
    await passkey(await type(v.words()));
    wait(w, MIN);
    expect((await open()).body).not.toContain(FIELD);
    wait(w, 2 * MIN);
    const page = await open();
    expect(page.body).toContain(FIELD);
    expect(checkOf(page)).toContain("03:01 UTC");
    // They still count when Warden reads them late.
    await v.pass();
    expect(checkOf(await open())).toMatch(/^You confirmed\./);
  });

  it("refuses a confirmation from anywhere but this plan's own form, as an act's confirmation is refused", async () => {
    const { w, v, id, path } = await signedAlone();
    await v.pass();
    const objects = w.h.bucket.objects.size;
    const none = ulid(at(w));
    const act = v.hash.slice(0, 12);
    const good = browserHeaders(w.h.deps.identity, ALICE, "POST", `${path}/confirm`);
    const post = (url: string, headers: Record<string, string>) =>
      handleConsoleRequest(
        { method: "POST", url, headers, body: new URLSearchParams({ words: v.words() }).toString() },
        w.h.deps,
      );
    for (const [url, form] of [
      [`${path}/confirm`, planConfirmFormId(id)],
      [`/defend/a/${act}/confirm`, confirmFormId(act)],
    ] as const) {
      const nobody = Object.fromEntries(Object.entries(good).filter(([k]) => k !== w.h.deps.identity.header));
      expect((await post(url, nobody)).status, url).toBe(401);
      const far = { ...good, origin: "https://x.example.com", "sec-fetch-site": "cross-site" };
      expect((await post(url, far)).status, url).toBe(403);
      const signer = { ...good, origin: `https://${SIGN_HOST}`, "sec-fetch-site": "same-site" };
      expect((await post(url, signer)).status, url).toBe(403);
      expect((await post(url, good)).status, url).toBe(400);
      expect((await w.h.post(VIEWER, url, { words: v.words() }, form)).status, url).toBe(403);
      // A token of another page's form is not this form's.
      expect((await w.h.post(ALICE, url, { words: v.words() }, planConfirmFormId(none))).status, url).toBe(400);
    }
    const foreign = await w.h.post(
      ALICE,
      `/defend/plans/${none}/confirm`,
      { words: v.words() },
      planConfirmFormId(none),
    );
    expect(foreign.status).toBe(404);
    expect(foreign.body).toContain("No response plan has this id. Nothing was confirmed.");
    expect(w.h.bucket.objects.size).toBe(objects);
  });

  it("records no confirmation the passkey page returns for a plan that ended or that was never signed", async () => {
    const { w, v, type, passkey } = await signedAlone();
    await v.pass();
    const handoff = await type(v.words());
    const objects = w.h.bucket.objects.size;
    // The same body over a hash nothing was signed for.
    const x = signerLink(handoff);
    const unknown = canon({ ...JSON.parse(x.body), act_hash: "ab".repeat(32) } as Json);
    const foreign = await w.h.post(ALICE, x.return, {
      intent: x.intent,
      record: passkeyRecord(w.a, CONFIRM_TAG, unknown),
    });
    expect(foreign.status).toBeGreaterThanOrEqual(400);
    wait(w, 15 * MIN);
    const late = await passkey(handoff);
    expect(late.status).toBe(409);
    expect(late.body).toContain("This plan ended at 03:15 UTC. Nothing was confirmed.");
    expect(w.h.bucket.objects.size).toBe(objects);
  });

  it("refuses a returned confirmation when the steps were cancelled or the plan replaced after the words were typed", async () => {
    const dropped = await signedAlone();
    await dropped.v.pass();
    const page = await dropped.open();
    const typed = await dropped.type(dropped.v.words(), page);
    expect((await dropped.passkey(page, ACT_TAG)).status).toBe(200);
    const before = dropped.w.h.bucket.objects.size;
    const late = await dropped.passkey(typed);
    expect(late.status).toBe(409);
    expect(late.body).toContain("Cancelled. The 6 steps that waited will not run.");
    expect(dropped.w.h.bucket.objects.size).toBe(before);

    const { w, v, path, open, type, passkey } = await signedAlone();
    await v.pass();
    const form = await open();
    const handoff = await type(v.words(), form);
    wait(w, MIN);
    const newer = ulid(at(w));
    await answer(w, newer, leaked({ created: "2026-10-19T03:02:00Z", expires_at: "2026-10-19T03:17:00Z" }));
    const objects = w.h.bucket.objects.size;
    const returned = await passkey(handoff);
    expect(returned.status).toBe(409);
    expect(returned.body).toContain("A newer plan replaced this one, so the steps that wait here will not run.");
    const again = await open();
    expect(checkOf(again)).toContain("A newer plan replaced this one, so the steps that wait here will not run.");
    expect(again.body).toContain(`<a class="button primary" href="/defend/plans/${newer}">Open the newest plan</a>`);
    expect(again.body).not.toContain(FIELD);
    const fields = fillPostForm(form.body, `${path}/confirm`, { words: v.words() });
    expect((await w.h.post(ALICE, `${path}/confirm`, fields)).status).toBe(409);
    expect(w.h.bucket.objects.size).toBe(objects);
  });

  it("records no confirmation by an approver whose passkey stopped counting while the passkey page was open", async () => {
    const { w, v, open, type, passkey } = await signedAlone();
    await v.pass();
    const handoff = await type(v.words());
    const objects = w.h.bucket.objects.size;
    const authority = w.h.deps.authority;
    const state = await authority?.fold();
    if (authority === undefined || state === undefined) throw new Error("no authority");
    const keepers = state.roster.keepers.map((k) => ({
      ...k,
      credentials: k.credentials.map((c) => ({ ...c, state: "retired" as never })),
    }));
    w.h.deps.authority = {
      ...authority,
      fold: () => Promise.resolve({ ...state, roster: { ...state.roster, keepers } }),
    };
    const res = await passkey(handoff);
    expect(res.status).toBe(403);
    expect(res.body).toContain(
      "Only the approver who signed this plan can type the four words. Nothing was confirmed.",
    );
    expect((await open()).body).not.toContain(FIELD);
    expect(w.h.bucket.objects.size).toBe(objects);
  });

  it("takes a form's token for its own plan only, never for another plan or for an action", async () => {
    const { w, v, id, path } = await signedAlone();
    await v.pass();
    const act = v.hash.slice(0, 12);
    const post = (url: string, form: string) => w.h.post(ALICE, url, { words: v.words() }, form);
    expect((await post(`/defend/a/${act}/confirm`, planConfirmFormId(id))).status).toBe(400);
    expect((await post(`${path}/confirm`, confirmFormId(act))).status).toBe(400);
    expect((await post(`${path}/confirm`, planConfirmFormId(id))).status).toBe(200);
  });

  it("writes the typed words to no log line and no address", async () => {
    const { w, v, type, passkey } = await signedAlone();
    const lines: string[] = [];
    (w.h.deps as { log: typeof w.h.deps.log }).log = createObsLogger({
      level: "debug",
      destination: { write: (line: string) => void lines.push(line) },
    });
    await v.pass();
    const right = v.words();
    const wrong = right.split(" ").reverse().join(" ");
    const answers = [await type("not four words"), await type(wrong), await type(right)];
    answers.push(await passkey(answers[2] as RawResponse));
    expect(lines.length).toBeGreaterThan(0);
    for (const typed of [right, wrong, "not four words"])
      for (const form of [
        typed,
        typed.replaceAll(" ", "+"),
        typed.replaceAll(" ", "%20"),
        typed.replaceAll(" ", '","'),
      ]) {
        expect(lines.join("")).not.toContain(form);
        for (const res of answers) expect(JSON.stringify(res.headers)).not.toContain(form);
      }
  });

  it("shows a viewer where the plan stands, and no form", async () => {
    const { w, v, path, open } = await signedAlone();
    await v.pass();
    const page = await open(VIEWER);
    expect(checkOf(page)).toBe(
      "Signed. The leaked key is off. Done: 2 of 8. The other 6 steps need one more check from the approver.",
    );
    expect(page.body).not.toContain(FIELD);
    expect(signs(page)).toEqual([]);
    const res = await w.h.post(VIEWER, `${path}/confirm`, { words: v.words() }, planConfirmFormId(path.slice(14)));
    expect(res.status).toBe(403);
  });
});

describe("a plan with two approvers", () => {
  it("asks the second one for a signature, never for words, and says when its steps were cancelled", async () => {
    const w = await world({ classes: ["identity", "contain", "exposure"] });
    const id = planIdOf(await ask(w, {}));
    const v = await verifierOf(w, await answer(w, id, leaked()));
    const path = `/defend/plans/${id}`;
    const first = signerLink(await w.h.get(ALICE, path));
    await w.h.post(ALICE, first.return, { intent: first.intent, record: reply(id, v.hash, w.a) });
    await v.pass();
    const page = await w.h.get(BOB, path);
    const text = spaced(page.body);
    expect(text).toContain("The steps that wait need one more check");
    expect(text).toContain("One more check means: a second approver signs this plan too.");
    expect(page.body).not.toContain("data-plan-check");
    expect(page.body).not.toContain(FIELD);
    expect(signs(page).sort()).toEqual(["/defend/cancel/decide", `${path}/sign`]);
    // The words of the first signer do not count here, so none are taken.
    const words = await w.h.post(ALICE, `${path}/confirm`, { words: v.words() }, planConfirmFormId(id));
    expect(words.status).toBe(409);
    expect(words.body).toContain("This plan does not wait for four words. Nothing was confirmed.");
    const cancel = [...page.body.matchAll(/href="([^"]+)"[^>]*>Cancel the steps that wait</g)][0]?.[1] ?? "";
    const x = JSON.parse(Buffer.from(cancel.split("#")[1] ?? "", "base64url").toString("utf8"));
    const record = passkeyRecord(w.b as Key, ACT_TAG, x.body);
    expect((await w.h.post(BOB, x.return, { intent: x.intent, record })).status).toBe(200);
    for (const who of [ALICE, BOB]) {
      const after = await w.h.get(who, path);
      expect(spaced(after.body)).toContain("Cancelled. The 6 steps that waited will not run.");
      expect(after.body).not.toContain("waits for one more check");
      expect(signs(after)).toEqual([]);
    }
  });
});

describe("POST /defend/cancel/decide (G14): a signed Defend cancel", () => {
  async function cancelBody(w: World, over: Record<string, Json> = {}): Promise<string> {
    const body = {
      v: 1,
      ctx: "wardensec.defend.v1",
      kind: "defend.cancel",
      instance_id: w.h.deps.config.config.instance_id,
      hub_account_id: await hub(w),
      created: "2026-10-19T03:01:00Z",
      not_after: "2026-10-19T03:16:00Z",
      nonce: "AAECAwQFBgcICQoLDA0ODw",
      note: "Cancel the held tranche.",
      act_hash: "9".repeat(64),
      ...over,
    };
    const c14n = canon(body as Json);
    expect(parseStored(c14n, readCancel, "cancel").ok).toBe(true);
    return c14n;
  }
  const signed = (c14n: string, key: Key, sig?: Obj) => {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(key.counter + 1000, 0);
    const auth = Buffer.concat([sha(RP_ID), Buffer.from([UP | UV]), counter]);
    const challenge = challengeOf(taggedHash(ACT_TAG, c14n));
    const client = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin: ORIGIN }));
    const realSig: Obj = {
      kind: "webauthn",
      credential_id: key.credential_id,
      authenticator_data: b64u(auth),
      client_data_json: b64u(client),
      signature: b64u(cryptoSign("sha256", Buffer.concat([auth, sha(client)]), key.priv)),
    };
    return canon({ v: 1, body_c14n: c14n, sigs: [sig ?? realSig] });
  };

  it.each(["disabled", "unverified"])("records the keeper's signed cancel when Defend is %s", async (status) => {
    const w = await world();
    const body = await cancelBody(w);
    const act = "9".repeat(64);
    const intent = w.h.intent(ALICE, cancelFormId(act));
    const authority = w.h.deps.authority;
    if (!authority || !w.b) throw new Error("missing approvers");
    if (status === "disabled") {
      const before = await authority.fold();
      authority.fold = async () => ({ ...before, defend: { on: null, off_by: "d".repeat(64), pending: [] } });
    } else {
      w.h.deps.defendDeployment = () => Promise.reject(new Error("deployment unread"));
    }
    const post = (key: Key) => w.h.post(ALICE, "/defend/cancel/decide", { intent, record: signed(body, key) });
    expect((await post(w.b)).status).toBe(403);
    const response = await post(w.a);
    expect(response.status).toBe(200);
    expect(response.body).toContain("Cancel recorded");
    expect(JSON.parse((await text(w.h, cancelKey(act, actHash(body)))) ?? "null").body).toEqual(JSON.parse(body));
  });

  it("files {body, sig} at cancelKey(act, the cancel's WDD1 hash), write-once, by the approver's own passkey only", async () => {
    const w = await world();
    const c14n = await cancelBody(w);
    const act = "9".repeat(64);
    // A forged/dummy signature is refused with 422 before writing, so it cannot occupy the write-once cancel slot.
    const beforeBad = w.h.bucket.objects.size;
    const forged = await w.h.post(ALICE, "/defend/cancel/decide", {
      intent: w.h.intent(ALICE, cancelFormId(act)),
      record: signed(c14n, w.a, {
        kind: "webauthn",
        credential_id: w.a.credential_id,
        authenticator_data: "A".repeat(64),
        client_data_json: "B".repeat(96),
        signature: "C".repeat(96),
      }),
    });
    expect(forged.status).toBe(422);
    expect(w.h.bucket.objects.size).toBe(beforeBad);

    const res = await w.h.post(ALICE, "/defend/cancel/decide", {
      intent: w.h.intent(ALICE, cancelFormId(act)),
      record: signed(c14n, w.a),
    });
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("Cancel recorded");
    const stored = await text(w.h, cancelKey(act, actHash(c14n)));
    const p = parseCanonical(stored ?? "");
    expect(p.ok && Object.keys(p.value as Obj).sort()).toEqual(["body", "sig"]);
    expect(p.ok && canon((p.value as Obj).body as Json)).toBe(c14n);
    const again = await w.h.post(ALICE, "/defend/cancel/decide", {
      intent: w.h.intent(ALICE, cancelFormId(act)),
      record: signed(c14n, w.a),
    });
    expect(again.body).toContain("Already recorded");
    const before = w.h.bucket.objects.size;
    if (w.b === null) throw new Error("two approvers");
    const bobs = await w.h.post(ALICE, "/defend/cancel/decide", {
      intent: w.h.intent(ALICE, cancelFormId(act)),
      record: signed(await cancelBody(w, { nonce: "BBECAwQFBgcICQoLDA0ODw" }), w.b),
    });
    expect(bobs.status).toBe(403);
    const otherAct = await w.h.post(ALICE, "/defend/cancel/decide", {
      intent: w.h.intent(ALICE, cancelFormId("8".repeat(64))),
      record: signed(c14n, w.a),
    });
    expect(otherAct.status).toBe(400);
    expect(w.h.bucket.objects.size).toBe(before);
  });

  // a keeper task a revert of the plan's steps left reaches the plan page from the verifier's ledger.
  it("shows the approver task the ledger holds for the plan, in fixed words, and none when there is none", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const c14n = await answer(w, id);
    const none = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(none.body).not.toContain("Left to you");
    const ctx = {
      verifier_build: "b".repeat(64),
      at: "2026-10-19T03:20:00Z",
      authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 1, seq: 0 },
    };
    const entry = sealEntry(
      {
        kind: "keeper_task",
        act_hash: planHash(c14n),
        task: {
          code: "reshare_yourself",
          item: 2,
          op: "reshare_snapshot",
          account: "444455556666",
          region: "eu-west-1",
          resource_arn: "arn:aws:ec2:eu-west-1::snapshot/snap-0123456789abcdef0",
          since: "2026-10-19T03:02:00Z",
        },
      },
      null,
      ctx,
    );
    const put = (rel: string, body: string) =>
      w.h.state.putBytesConditional(key(w.h, rel), Buffer.from(body, "utf8"), "application/json", {
        ifNoneMatch: true,
      });
    await put(ledgerKey(0), canon(entry as unknown as Json));
    await put(HEAD_KEY, canon(headOf(fold(EMPTY_STATE, entry)) as Json));
    const res = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(res.status).toBe(200);
    expect(res.body).toContain("Left to you");
    expect(res.body).toContain(escHtml(STEP_WORDS.reshare_snapshot));
    expect(res.body).not.toContain("snap-0123456789abcdef0");
  });

  // U-PLANCTL, the console half: Undo plan and Renew plan from the live head, filing the verifier's request.
  it("offers Undo plan and Renew plan while a step is in effect, and files the request with the longest-box live step", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    const c14n = await answer(w, id);
    const plan = parsePlan(c14n);
    if (!plan.ok) throw new Error(plan.path);
    const none = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(none.body).not.toContain("Undo plan");
    // Two steps in effect: the one with the longer signed box is the request's item.
    const ctx = {
      verifier_build: "b".repeat(64),
      at: "2026-10-19T03:02:00Z",
      authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 1, seq: 0 },
    };
    const steps = [...plan.value.steps].slice(0, 2);
    let state = EMPTY_STATE;
    let prev: Obj | null = null;
    const put = (rel: string, body: string) =>
      w.h.state.putBytesConditional(key(w.h, rel), Buffer.from(body, "utf8"), "application/json", {
        ifNoneMatch: true,
      });
    for (const st of steps) {
      const draft = {
        kind: "plan_cursor" as const,
        act_hash: planHash(c14n),
        drill: false,
        expires_at: "2026-10-19T09:00:00Z",
        cursor: {
          tranche: st.tranche,
          n: st.n,
          act: st.act,
          target_sha256: "e".repeat(64),
          class: st.class,
          forward: st.binding.forward as Json[],
        },
      };
      const entry = sealEntry(draft, prev as never, ctx);
      state = fold(state, entry);
      prev = entry as unknown as Obj;
      await put(ledgerKey(entry.seq), canon(entry as unknown as Json));
      if (entry.seq === 0) {
        await w.h.state.putBytes(key(w.h, HEAD_KEY), Buffer.from(canon(headOf(state) as Json)), "application/json");
        const applying = (await w.h.get(ALICE, `/defend/plans/${id}`)).body;
        expect(applying).toContain("The write outcome is pending verification.");
        expect(applying).toContain(`action="/defend/plans/${id}/undo"`);
        expect(applying).not.toContain(`action="/defend/plans/${id}/renew"`);
      }
      const { i, ...forward } = st.binding.forward[0] as Obj;
      const call = {
        ...forward,
        step: i,
        item: st.n,
        session: {
          mode: "act",
          role_arn: "arn:aws:iam::444455556666:role/Wardensec-Defend-Act",
          session_name: `wd-a-${planHash(c14n).slice(0, 32)}`,
          source_identity: `wd-defend-${planHash(c14n).slice(0, 32)}`,
          access_key_id: "ASIAEXAMPLEEXAMPLE02",
          expires: "2026-10-19T09:00:00Z",
        },
      };
      const read = sealEntry({ kind: "read_back_ok", act_hash: planHash(c14n), call: call as Obj }, prev as never, ctx);
      state = fold(state, read);
      prev = read as unknown as Obj;
      await put(ledgerKey(read.seq), canon(read as unknown as Json));
    }
    await w.h.state.putBytes(key(w.h, HEAD_KEY), Buffer.from(canon(headOf(state) as Json)), "application/json");
    const authority = w.h.deps.authority;
    if (authority === undefined) throw new Error("missing authority");
    const beforeDisable = await authority.fold();
    w.h.deps.authority = {
      ...authority,
      fold: async () => ({
        ...beforeDisable,
        defend: { on: null, off_by: "d".repeat(64), pending: [] },
      }),
    };
    const page = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(page.body).toContain("Undo plan");
    expect(page.body).toContain("Renew plan");
    expect((await w.h.get(VIEWER, `/defend/plans/${id}`)).body).not.toContain("Undo plan");
    const res = await w.h.post(
      ALICE,
      `/defend/plans/${id}/renew`,
      { note: "Still under attack." },
      planRenewFormId(id),
    );
    expect(res.status, res.body).toBe(303);
    const rid = /^\/defend\/p\/([0-9A-Z]{26})$/.exec(String(res.headers.location))?.[1] ?? "";
    const stored = JSON.parse(
      (await text(w.h, `console/defend/plans/${hourOf(ulidTimeMs(rid))}/${rid}.json`)) ?? "{}",
    ) as Obj;
    const longest = steps.reduce((a, x) => (x.time_box_s > a.time_box_s ? x : a));
    expect(stored).toMatchObject({ kind: "defend.plan", intent: "renew", act_ref: planHash(c14n) });
    expect(stored.items).toEqual([
      { action: longest.act, target: longest.target as unknown as Json, time_box_s: longest.time_box_s },
    ]);
    // The verifier's answer carries the anchor step; the review lists every step the renewal covers.
    const reqText = (await text(w.h, `console/defend/plans/${hourOf(ulidTimeMs(rid))}/${rid}.json`)) ?? "";
    const a = answerRef(
      {
        kind: "ref",
        id: rid,
        intent: "renew",
        act_ref: planHash(c14n),
        request_sha256: createHash("sha256").update(reqText).digest("hex"),
        items: stored.items as Json[],
      },
      {
        state,
        entries: [
          { kind: "plan_accepted", act_hash: planHash(c14n), at: "2026-10-19T03:00:00Z" } as unknown as DefendEntry,
        ],
        plan: () => plan.value,
      },
      {
        now_ms: ulidTimeMs(rid),
        build: "b".repeat(64),
        roster: { keepers: [], read: () => null } as unknown as Roster,
        limits: DEFAULT_LIMITS,
      },
    );
    if (!a.ok) throw new Error(a.why);
    await put(`defend/plans/${rid}.json`, canon(a.plan));
    await put(planRefKey(rid), canon(a.ref));
    const review = (await w.h.get(ALICE, `/defend/p/${rid}`)).body;
    expect(review).toContain("Review before you sign");
    for (const st of steps) expect(review).toContain(`Step ${st.n} of the plan`);
    expect(review).toContain("even a step whose own time box was shorter");
    const approved = sealEntry(
      { kind: "revert_accepted", act_hash: planHash(c14n), request_hash: "3".repeat(64) },
      prev as never,
      ctx,
    );
    await put(ledgerKey(approved.seq), canon(approved as unknown as Json));
    const progress = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(progress.body).toContain("The approved undo ended this plan.");
    expect(progress.body).not.toContain("The steps that wait need one more check");
    expect(progress.body).not.toContain(`action="/defend/plans/${id}/undo"`);
    // No statement, no request.
    const bare = await w.h.post(ALICE, `/defend/plans/${id}/undo`, { note: "" }, planUndoFormId(id));
    expect(bare.status).toBe(422);
    // A made-up action id that the head does not hold is not searched for: it is simply not found.
    expect((await w.h.get(ALICE, "/defend/a/ffffffffffff")).status).toBe(404);
  });
});
