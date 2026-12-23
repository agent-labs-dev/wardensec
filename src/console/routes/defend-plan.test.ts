import { createHash, sign as cryptoSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { canon, parseCanonical } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { CASE_PLAN_ASK_KIND, casePlanAskText, readCasePlanAsk } from "../../defend/contain.js";
import { planWords } from "../../defend/plan-words.js";
import { STEP_WORDS } from "../../defend/words.js";
import { statePrefix } from "../../model/manifest.js";
import { ulid } from "../../model/ulid.js";
import { escHtml } from "../../render/dashboard.js";
import { fillPostForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import { ulidTimeMs } from "../../state/s3.js";
import { b64u, type Key, type Ledger, ORIGIN, RP_ID, sha, UP, UV } from "../../testing/authority-ledger.js";
import { estate, foldNow, K1, K2, planSig } from "../../testing/defend-authority.js";
import { LISTENER_POLICIES } from "../../verifier/actions/table.js";
import { ACT_TAG, actHash, challengeOf, taggedHash } from "../../verifier/challenge.js";
import { cancelKey } from "../../verifier/hold.js";
import { DEFAULT_LIMITS } from "../../verifier/judge/limits.js";
import type { Roster } from "../../verifier/judge/quorum.js";
import { type DefendEntry, EMPTY_STATE, fold, headOf, sealEntry } from "../../verifier/ledger.js";
import { parseStored, readCancel } from "../../verifier/parse.js";
import { planChallenge, planHash, planLabel, planSeal } from "../../verifier/plan/challenge.js";
import { currentPlanBytes, currentPlanKey, readCurrentPlan } from "../../verifier/plan/rebuild.js";
import { nextPointer } from "../../verifier/plan/rebuild-wake.js";
import { parsePlan, readResponsePlan } from "../../verifier/plan/records.js";
import { answerRef, planRefKey } from "../../verifier/plan-refs.js";
import { partId } from "../../verifier/steps-plans.js";
import { HEAD_KEY, ledgerKey } from "../../verifier/store.js";
import { ALICE, BOB, consoleHarness, type Harness, SIGN_HOST, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { LISTENER_POLICY_PATH, LISTENER_POLICY_REQUEST } from "../plan/listener-policy.js";
import type { RawResponse } from "../server.js";
import {
  cancelFormId,
  hourOf,
  planAskFormId,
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

async function world(o: { solo?: boolean; off?: boolean } = {}): Promise<World> {
  const { L, a, b } = estate(o.solo === true);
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
    // Each step's effect reads without opening anything: it sits outside the step's technical disclosure.
    for (const st of plan.value.steps) {
      const row =
        new RegExp(`<li class="step" data-step="${st.n}"[\\s\\S]*?</li>(?=<li class="step"|</ol>)`).exec(
          res.body,
        )?.[0] ?? "";
      const open = row.replace(/<details[\s\S]*?<\/details>/g, "");
      expect(open, `step ${st.n}`).toMatch(/<p class="step-does" data-signed>[^<]+<\/p>/);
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
    expect(res.body).toContain(`data-attack-case="${JSON.parse(c14n).case_id}"`);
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
    // Signed: the page says so and offers the remainder.
    const page = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(page.body).toContain("A signature is recorded");
    expect(page.body).toContain('<button type="submit" class="button">Plan the remainder</button>');
    expect(page.body).not.toContain('class="plan-second"');
    expect(page.body).not.toContain(`href="https://${SIGN_HOST}/warrant#`);
    expect(page.body).not.toContain("waits for a second approver</span>");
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
      expect(page.body).not.toContain("The held steps wait for a second approver");
      expect(page.body).not.toContain("waits for a second approver</span>");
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

  it("offers Plan the remainder on an expired plan, which asks again with remainder_of and nothing old executes", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, {}));
    await answer(w, id);
    w.h.clock.now = new Date(Date.parse(String(SWARM.expires_at)) + 60_000);
    const page = await w.h.get(ALICE, `/defend/plans/${id}`);
    expect(page.body).toContain('<button type="submit" class="button">Plan the remainder</button>');
    expect(page.body).not.toContain("/warrant#");
    const res = await w.h.post(
      ALICE,
      "/defend/plan-request",
      { case_id: CASE_ID, case_sha256: CASE_SHA, remainder_of: id },
      planAskFormId(CASE_ID),
    );
    const next = planIdOf(res);
    const a = readCasePlanAsk(JSON.parse((await text(w.h, planKeys.ask(next))) ?? "null"));
    expect(a?.remainder_of).toBe(id);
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
    expect(progress.body).not.toContain("The held steps wait for a second approver");
    expect(progress.body).not.toContain(`action="/defend/plans/${id}/undo"`);
    // No statement, no request.
    const bare = await w.h.post(ALICE, `/defend/plans/${id}/undo`, { note: "" }, planUndoFormId(id));
    expect(bare.status).toBe(422);
    // A made-up action id that the head does not hold is not searched for: it is simply not found.
    expect((await w.h.get(ALICE, "/defend/a/ffffffffffff")).status).toBe(404);
  });
});
