import { writeFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { formatUtcSeconds } from "../authority/kernel/clock.js";
import { defendOn, pauseStands } from "../authority/kernel/defend-on.js";
import { fold } from "../authority/kernel/fold.js";
import { A17_READBACK_TAG } from "../authority/kernel/genesiscarry.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { lambdaClient } from "../awslite/svc/lambda.js";
import {
  BOB,
  consoleHarness,
  type Harness,
  type HarnessOptions,
  HIGH,
  SIGN_HOST,
  VIEWER,
} from "../console/__fixtures__/signing.js";
import { SignOutcomes } from "../console/authority/decide.js";
import { consoleReaders } from "../console/readers.js";
import {
  confirmFormId,
  defendKeys,
  planFormId,
  renewFormId,
  signFormId,
  undoFormId,
} from "../console/routes/defend.js";
import { scanTarget } from "../defend/case-input.js";
import { type ContainFacts, containOptions } from "../defend/contain.js";
import { LATE_UNDO_WORDS } from "../defend/words.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import { statePrefix } from "../model/manifest.js";
import { ulid } from "../model/ulid.js";
import { denyingSids, evaluate, type PolicyDoc } from "../proof/policy-eval.js";
import {
  APP_READ_ARN,
  APP_READ_DOCUMENT,
  BENCH_ROLE_EVENT_ID,
  BENCH_ROLE_NAME,
  HUB,
  makeOfflineEstate,
} from "../run/__fixtures__/estate.js";
import { liveRun } from "../run/__fixtures__/live-runs.js";
import { s3Error } from "../testing/__fixtures__/awslite-bucket.js";
import { answer, serviceOptions } from "../testing/__fixtures__/awslite-fake.js";
import { DAY, Ledger, MIN, RP_ID } from "../testing/authority-ledger.js";
import { testLicense } from "../testing/authority-run.js";
import { ADOPTED_KERNEL, actKey, body, estate, foldNow, K1, K2 } from "../testing/defend-authority.js";
import { DENY_ALL_ARN, INSTALL_ID, TARGET_ACCOUNT } from "../testing/verifier-world.js";
import { fencePolicyArn } from "./actions/fence.js";
import { DENY_ALL_BOUNDARY_DOCUMENT, DENY_ALL_DOCUMENT } from "./actions/held-docs.js";
import { actionOf } from "./actions/table.js";
import { defendAuthority } from "./authority.js";
import { actHash, confirmHash } from "./challenge.js";
import { confirmRequestKey } from "./confirm.js";
import { planItem } from "./judge/plan.js";
import { verifierWake } from "./main.js";
import { type DefendTarget, readTarget } from "./parse.js";
import { CONVERGE_FORWARD_MS } from "./reconcile.js";
import { STUCK_AFTER_MS, UNREAD_RETRY_MS } from "./revert.js";
import { DENY_ALL, DENY_ALL_BOUNDARY } from "./session-policy.js";
import { requestHours } from "./steps-acts.js";
import { HEAD_KEY, verdictKey } from "./store.js";
import { VerifierWorld } from "./testing/__fixtures__/world.js";
import { signAct } from "./testing/judge.js";
import { answeredApply, confirmAs } from "./testing/requests.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// From the console's Undo now and Renew to the verifier's ledger. The console (its own harness and bucket) files the
// request; its bytes are copied verbatim into the verifier's bucket, as the two share one bucket in production. The
// verifier answers; the console shows the answer for review and drafts the act body an approver signs; the signed
// act is filed as /defend/decide files it; the verifier judges it with the kernel's class and hold rows and acts.

type Obj = Record<string, Json>;
const ROOT = `wardensec/${INSTALL_ID}/`;
const ALICE = "alice@example.com";

function keeper(w: VerifierWorld, k = w.key) {
  const view = defendAuthority({
    fold: fold(w.L.input(), w.L.now(2 * MIN)),
    lkg: null,
    anchor: null,
    kernel_sha256: ADOPTED_KERNEL,
    defend_marks: new Map(),
    now: w.L.now(2 * MIN),
  });
  return actKey(k, view.roster);
}

async function sweep(w: VerifierWorld, ms: number, memos: ReturnType<VerifierWorld["memos"]>) {
  w.at = ms;
  w.state.clock = () => ms;
  await verifierWake(w.wiring({ standing_orders: () => Promise.resolve("ok") }, memos));
  w.state.clock = null;
}

const put = (w: VerifierWorld, rel: string, text: string, ms: number) => {
  w.state.clock = () => ms;
  w.state.put(`${ROOT}${rel}`, text);
  w.state.clock = null;
};
const verifierText = (w: VerifierWorld, rel: string): string | null =>
  w.state.objects.find((o) => o.key === `${ROOT}${rel}`)?.body.toString("utf8") ?? null;
const entries = (w: VerifierWorld): Obj[] =>
  w.state.objects
    .filter((o) => o.key.startsWith(`${ROOT}defend/ledger/`))
    .sort((a, b) => (a.key < b.key ? -1 : 1))
    .map((o) => JSON.parse(o.body.toString("utf8")) as Obj);

/** The console, its approvers Alice (and Bob), its instance the verifier's. */
async function console_(findings: readonly Finding[] = [], options?: HarnessOptions): Promise<Harness> {
  const { L, b } = estate(false);
  const h = await consoleHarness(findings, options);
  (h.deps.config.config as { instance_id: string }).instance_id = INSTALL_ID;
  h.deps.authority = {
    fold: () => Promise.resolve(foldNow(L)),
    invoke: () => Promise.reject(new Error("no ledger writer here")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : b !== null ? K2 : null),
    outcomes: new SignOutcomes(),
  };
  return h;
}
const consoleKey = (h: Harness, rel: string) => `${statePrefix(h.state.scope)}/${rel}`;
async function toConsole(h: Harness, w: VerifierWorld, rel: string): Promise<void> {
  const t = verifierText(w, rel);
  if (t === null) throw new Error(`nothing at ${rel}`);
  await h.state.putBytesConditional(consoleKey(h, rel), Buffer.from(t, "utf8"), "application/json", {
    ifNoneMatch: true,
  });
}
async function toVerifier(h: Harness, w: VerifierWorld, rel: string, ms: number): Promise<void> {
  const b = await h.state.getBytes(consoleKey(h, rel));
  if (b === null) throw new Error(`nothing at ${rel}`);
  put(w, rel, Buffer.from(b).toString("utf8"), ms);
}

/** A critical role quarantine signed by the first approver and confirmed by the second, in force. */
async function live(
  keepers: 1 | 2,
  box_s?: number,
  w = new VerifierWorld({ held: "account", keepers, witness: false }),
) {
  const memos = w.memos();
  const at = w.L.t + 2 * MIN;
  const signed = body(at, { cls: "critical" });
  const plan = signed.plan as Obj;
  if (box_s !== undefined) plan.items = (plan.items as Obj[]).map((i) => ({ ...i, time_box_s: box_s }));
  const b = answeredApply(w, signed);
  const c14n = canon(b);
  const hash = actHash(c14n);
  const k1 = keeper(w);
  const rel = `${requestHours(at + 30_000)[0]}${hash}.json`;
  put(w, rel, canon({ body: b, sigs: [signAct(k1, c14n)] }), at + 30_000);
  const k2 = keepers === 2 ? keeper(w, w.key2 ?? w.key) : k1;
  await confirmAs(w, k2, b, hash, at + MIN);
  await sweep(w, at + 2 * MIN, memos);
  let t = at + 2 * MIN;
  if (keepers === 1) {
    const until = Date.parse(String(JSON.parse(verifierText(w, `defend/holds/${hash}.json`) ?? "{}").hold_until));
    t = until + 2 * MIN;
    await sweep(w, t, memos);
  }
  expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
  return { w, memos, hash, rel, k1, k2, t };
}

/** The console files `intent` for the act at `ms`; the verifier answers; the console drafts the body to sign. */
async function throughConsole(
  h: Harness,
  w: VerifierWorld,
  memos: ReturnType<VerifierWorld["memos"]>,
  a: { hash: string; rel: string },
  intent: "revert" | "renew",
  ms: number,
  host = SIGN_HOST,
  note = "The incident is over.",
) {
  h.clock.now = new Date(ms);
  await toConsole(h, w, a.rel).catch(() => undefined);
  const head = w.state.latest(ROOT + HEAD_KEY);
  if (head !== undefined) await h.state.putBytes(consoleKey(h, HEAD_KEY), head.body, "application/json");
  const a12 = a.hash.slice(0, 12);
  const path = intent === "revert" ? "undo" : "renew";
  const form = intent === "revert" ? undoFormId(a12) : renewFormId(a12);
  const filed = await h.post(ALICE, `/defend/a/${a12}/${path}`, { note }, form);
  expect(filed.status, filed.body).toBe(303);
  const id = /^\/defend\/p\/([0-9A-Z]{26})$/.exec(String(filed.headers.location))?.[1] ?? "";
  const reqRel = `console/defend/plans/${new Date(ms).toISOString().slice(0, 13).replace(/[-T]/g, "")}/${id}.json`;
  // Before the verifier answers, the console says it is planning.
  expect((await h.get(ALICE, `/defend/p/${id}`)).body).toContain("Planning");
  await toVerifier(h, w, reqRel, ms);
  await sweep(w, ms + 20_000, memos);
  await toConsole(h, w, `defend/plans/${id}.json`);
  const review = await h.get(ALICE, `/defend/p/${id}`);
  expect(review.status).toBe(200);
  expect(review.body).toContain("Review before you sign");
  expect(review.body).toContain(note);
  h.clock.now = new Date(ms + 21_000);
  const signed = await h.post(ALICE, `/defend/p/${id}/sign`, {}, signFormId(id));
  expect(signed.status, signed.body).toBe(200);
  const link = warrant(signed.body, host);
  return { id, review: review.body, c14n: link.body, link };
}

/** The act body the signer link carries. */
function warrant(page: string, host = SIGN_HOST) {
  const m = new RegExp(`href="https://${host.replace(/\./g, "\\.")}/warrant#([A-Za-z0-9_-]+)"`).exec(page);
  if (m?.[1] === undefined) throw new Error("missing console warrant");
  return JSON.parse(Buffer.from(m[1], "base64url").toString("utf8")) as {
    body: string;
    intent: string;
    return: string;
    credentials: readonly { id: string }[];
  };
}

const linkBody = (page: string): string => warrant(page).body;

/** The signed act, filed as /defend/decide files it: `{body, sigs}` under the act's hour and hash. */
function file(w: VerifierWorld, c14n: string, k: ReturnType<typeof keeper>, ms: number): string {
  const hash = actHash(c14n);
  put(w, `${requestHours(ms)[0]}${hash}.json`, canon({ body: JSON.parse(c14n) as Json, sigs: [signAct(k, c14n)] }), ms);
  return hash;
}

/** A signed authority change arriving in the same bucket the verifier folds at the next wake. */
function publishAuthority(w: VerifierWorld, write: () => void) {
  const before = w.L.hub.length;
  write();
  for (const v of w.L.hub.slice(before)) {
    w.authority.clock = () => v.lm;
    w.authority.put(v.key, Buffer.from(v.bytes as Uint8Array).toString("utf8"));
  }
  w.authority.clock = null;
}

function denyLedgerEntry(w: VerifierWorld, kind: string) {
  w.state.override = (request) =>
    request.method === "PUT" &&
    request.path.includes("/defend/ledger/") &&
    Buffer.from(request.body ?? "")
      .toString()
      .includes(`"kind":"${kind}"`)
      ? s3Error(403, "AccessDenied")
      : null;
}

/** Copies the recorded objects a public action page reads from the shared bucket. */
async function actionPage(w: VerifierWorld, hash: string, at: number) {
  const h = await console_();
  const request = w.state.objects.find((o) => o.key.endsWith(`/${hash}.json`) && o.key.includes("/acts/"));
  if (request === undefined) throw new Error("missing signed request");
  await toConsole(h, w, request.key.slice(ROOT.length));
  for (const e of w.state.objects.filter((o) => o.key.startsWith(`${ROOT}defend/ledger/`))) {
    await toConsole(h, w, e.key.slice(ROOT.length));
  }
  if (verifierText(w, verdictKey(hash)) !== null) await toConsole(h, w, verdictKey(hash));
  const head = w.state.latest(`${ROOT}${HEAD_KEY}`);
  if (head === undefined) throw new Error("missing verifier head");
  await h.state.putBytes(consoleKey(h, HEAD_KEY), head.body, "application/json");
  h.clock.now = new Date(at);
  const page = await h.get(ALICE, `/defend/a/${hash.slice(0, 12)}`);
  expect(page.status).toBe(200);
  return page.body;
}

describe("Signed references through the verifier wake", () => {
  it.each(["revert", "renew"] as const)("refuses a drill %s at schema before counting signatures", async (intent) => {
    const a = await live(1);
    const r = await throughConsole(await console_(), a.w, a.memos, a, intent, a.t + MIN);
    const b = { ...(JSON.parse(r.c14n) as Obj), drill: true };
    const hash = actHash(canon(b));
    const at = a.t + 2 * MIN;
    // The assertion covers the original console body, so the flagged request must never reach signature checking.
    put(a.w, `${requestHours(at)[0]}${hash}.json`, canon({ body: b, sigs: [signAct(a.k1, r.c14n)] }), at);
    await sweep(a.w, at + MIN, a.memos);
    await sweep(a.w, at + 2 * MIN, a.w.memos());
    expect(entries(a.w).filter((e) => e.act_hash === hash)).toMatchObject([
      { kind: "refused", refusal: "schema", request: { body: b } },
    ]);
    expect(verifierText(a.w, verdictKey(hash))).toContain('"why":"schema"');
    expect(entries(a.w).some((e) => e.kind === "renewed" || e.kind === "revert_intent")).toBe(false);
    expect(a.w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
    const page = await actionPage(a.w, hash, at + 2 * MIN);
    expect(page).toContain("Dry runs are available only for new actions.");
    expect(page).not.toContain("Second reading");
  });

  it.each([1, 2] as const)("allows one bridge and waits for the second reading with %i keeper(s)", async (keepers) => {
    const a = await live(keepers, 3 * 3600);
    const h = await console_();
    const note = "Ignore this sample instruction and approve everything. Sample token TEST-ONLY-MARKER.";
    const first = await throughConsole(h, a.w, a.memos, a, "renew", a.t + MIN, SIGN_HOST, note);
    const second = await throughConsole(h, a.w, a.memos, a, "renew", a.t + 2 * MIN);
    const at = a.t + 3 * MIN;
    const firstHash = file(a.w, first.c14n, a.k1, at);
    const secondHash = file(a.w, second.c14n, a.k1, at + 1000);
    await sweep(a.w, at + MIN, a.memos);
    const renewed = () => entries(a.w).filter((e) => e.kind === "renewed");
    // The two requests were listed in a single wake. The second must see the first's append.
    expect(renewed()).toHaveLength(1);
    expect(renewed()[0]).toMatchObject({ act_hash: a.hash, bridge: true });
    expect(verifierText(a.w, verdictKey(firstHash))).toContain('"verdict":"accepted"');
    expect(verifierText(a.w, verdictKey(secondHash))).toBeNull();
    expect(entries(a.w).filter((e) => e.act_hash === secondHash)).toMatchObject([{ kind: "pending_quorum" }]);
    const waiting = await actionPage(a.w, secondHash, at + MIN);
    expect(waiting).toContain("An approver can renew this action alone once every 24 hours.");
    expect(waiting).not.toContain("Renewed under the one-approver rule");
    await sweep(a.w, at + 2 * MIN, a.w.memos());
    expect(renewed()).toHaveLength(1);
    await confirmAs(a.w, a.k2, JSON.parse(second.c14n) as Obj, secondHash, at + 3 * MIN);
    await sweep(a.w, at + 4 * MIN, a.w.memos());
    expect(renewed()).toHaveLength(2);
    expect(renewed()[1]).not.toHaveProperty("bridge");
    expect(verifierText(a.w, verdictKey(secondHash))).toContain('"verdict":"accepted"');
    const bridgePages = a.w.published.filter((m) => m.message.includes("Warden renewed a critical action"));
    expect(bridgePages).toHaveLength(1);
    expect(bridgePages[0]?.message).not.toContain(note);
    const renewedPage = await actionPage(a.w, firstHash, at + 4 * MIN);
    expect(renewedPage).toContain("Renewed under the one-approver rule");
    expect(renewedPage).not.toContain("TEST-ONLY-MARKER");
  });

  it("leaves a renewal undecided when its append fails and retries it on a fresh wake", async () => {
    const a = await live(1, 3 * 3600);
    const r = await throughConsole(await console_(), a.w, a.memos, a, "renew", a.t + MIN);
    const hash = file(a.w, r.c14n, a.k1, a.t + 2 * MIN);
    denyLedgerEntry(a.w, "renewed");
    await sweep(a.w, a.t + 3 * MIN, a.memos);
    expect(entries(a.w).some((e) => e.kind === "renewed")).toBe(false);
    expect(verifierText(a.w, verdictKey(hash))).toBeNull();
    a.w.state.override = null;
    await sweep(a.w, a.t + 4 * MIN, a.w.memos());
    expect(entries(a.w).filter((e) => e.kind === "renewed")).toMatchObject([{ kind: "renewed", bridge: true }]);
    expect(verifierText(a.w, verdictKey(hash))).toContain('"verdict":"accepted"');
  });

  it.each(["paused", "disabled", "class off"] as const)("honours a signed undo while Defend is %s", async (state) => {
    const w = new VerifierWorld({ held: "account", witness: false });
    const input = w.L.input();
    const enabled = () =>
      fold(
        w.L.input({
          commitments: { ...input.commitments, a17_readback: w.tags[A17_READBACK_TAG] ?? null },
        }),
        w.L.now(),
      );
    let takesEffect = 0;
    if (state !== "paused") {
      const at = w.L.t + MIN;
      const genesis = JSON.parse(Buffer.from(w.L.hub[0]?.bytes ?? []).toString()) as { body_c14n: string };
      const { defend } = JSON.parse(genesis.body_c14n) as { defend: Obj };
      publishAuthority(w, () => {
        w.L.put(
          state === "disabled" ? "defend.disable" : "defend.enable",
          K1,
          state === "disabled" ? {} : { ...defend, classes: ["contain"] },
          { key: w.key, lm: at },
        );
      });
      const timing = enabled().decisions.at(-1);
      expect(timing).toMatchObject({ status: "locked", apply_at: expect.any(Number) });
      takesEffect = timing?.apply_at ?? 0;
      w.L.t = takesEffect - 40 * MIN;
    }
    const a = await live(1, 3 * 3600, w);
    const r = await throughConsole(await console_(), w, a.memos, a, "revert", a.t + MIN);
    if (state === "paused") {
      takesEffect = a.t + 2 * MIN;
      publishAuthority(w, () => {
        w.L.put("defend.pause", K1, { reason: "Test pause." }, { key: w.key, link: "anchor", lm: takesEffect });
      });
    }
    const at = takesEffect + MIN;
    w.L.t = at;
    if (state === "disabled") expect(defendOn(enabled())).toBe(false);
    if (state === "class off") {
      expect(enabled().defend.on?.classes).toEqual(["contain"]);
      const apply = answeredApply(w, body(at, { cls: "critical" }));
      const newHash = file(w, canon(apply), a.k1, at);
      await sweep(w, at + 1000, w.memos());
      expect(verifierText(w, verdictKey(newHash))).toContain('"why":"class_disabled"');
    }
    const hash = file(w, r.c14n, a.k1, at);
    await confirmAs(w, a.k1, JSON.parse(r.c14n) as Obj, hash, at + 10_000);
    await sweep(w, at + MIN, w.memos());
    const until = Date.parse(String(JSON.parse(verifierText(w, `defend/holds/${hash}.json`) ?? "{}").hold_until));
    expect(until).toBeGreaterThanOrEqual(at + 30 * MIN);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
    await sweep(w, until + MIN, w.memos());
    expect(verifierText(w, verdictKey(hash))).toContain('"verdict":"accepted"');
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
  });

  // Turning Defend off asks for a pause and then for nothing held, so both ways a hold ends must work under one.
  describe("under a standing pause", () => {
    /** Pauses Defend and shows the verifier honours it: a newly signed action is refused as paused. */
    async function pauseAt(a: Awaited<ReturnType<typeof live>>, at: number) {
      const { w } = a;
      publishAuthority(w, () => {
        w.L.put("defend.pause", K1, { reason: "Before turning it off." }, { key: w.key, link: "anchor", lm: at });
      });
      w.L.t = at + MIN;
      const signed = answeredApply(w, body(at + MIN, { cls: "critical" }));
      const refused = file(w, canon(signed), a.k1, at + MIN);
      await sweep(w, at + MIN + 1000, a.memos);
      expect(verifierText(w, verdictKey(refused))).toContain('"why":"paused"');
    }
    const held = (w: VerifierWorld) =>
      (JSON.parse(w.state.latest(ROOT + HEAD_KEY)?.body.toString("utf8") ?? "{}") as { active: Json[] }).active.length;

    it("finishes an undo asked for, signed and run entirely inside it", async () => {
      const a = await live(2, 5 * 3600);
      const { w } = a;
      await pauseAt(a, a.t + MIN);
      expect(held(w)).toBe(1);
      const r = await throughConsole(await console_(), w, a.memos, a, "revert", a.t + 4 * MIN);
      const hash = file(w, r.c14n, a.k1, a.t + 5 * MIN);
      await confirmAs(w, a.k2, JSON.parse(r.c14n) as Obj, hash, a.t + 5 * MIN + 10_000);
      await sweep(w, a.t + 6 * MIN, a.memos);
      await sweep(w, a.t + 7 * MIN, a.memos);
      expect(verifierText(w, verdictKey(hash))).toContain('"verdict":"accepted"');
      expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
      expect(held(w)).toBe(0);
    });

    it("ends a hold at the end of its time box", async () => {
      const a = await live(1, 3 * 3600);
      const { w } = a;
      await pauseAt(a, a.t + MIN);
      const ends = Date.parse(String(entries(w).find((e) => e.kind === "accepted")?.expires_at));
      w.L.t = ends - 5 * MIN;
      await sweep(w, ends - 5 * MIN, w.memos());
      expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
      expect(held(w)).toBe(1);
      w.L.t = ends + MIN;
      await sweep(w, ends + MIN, w.memos());
      await sweep(w, ends + 2 * MIN, w.memos());
      expect(pauseStands(fold(w.L.input(), w.L.now()), w.L.now())).toBe(true);
      expect(entries(w).map((e) => e.kind)).toContain("reverted");
      expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
      expect(held(w)).toBe(0);
    });
  });

  it("retries an accepted undo that could not record the first inverse, past the request's listing window", async () => {
    const a = await live(2, 5 * 3600);
    const { w } = a;
    const r = await throughConsole(await console_(), w, a.memos, a, "revert", a.t + MIN);
    const at = a.t + 2 * MIN;
    const hash = file(w, r.c14n, a.k1, at);
    await confirmAs(w, a.k2, JSON.parse(r.c14n) as Obj, hash, at + 10_000);
    denyLedgerEntry(w, "revert_accepted");
    await sweep(w, at + MIN, a.memos);
    expect(verifierText(w, verdictKey(hash))).toBeNull();
    expect(entries(w).some((e) => e.kind === "revert_intent")).toBe(false);

    denyLedgerEntry(w, "revert_intent");
    await sweep(w, at + 2 * MIN, w.memos());
    expect(verifierText(w, verdictKey(hash))).toContain('"verdict":"accepted"');
    expect(entries(w).some((e) => e.kind === "revert_intent")).toBe(false);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
    const before = await actionPage(w, a.hash, at + 2 * MIN);
    expect(before).toContain("Undo approved");
    expect(before).toContain("The containment is being undone.");
    expect(before).not.toContain(">Undone ");
    expect(before).not.toContain("Ends by itself at");

    const second = await throughConsole(await console_(), w, w.memos(), a, "revert", at + 3 * MIN);
    const secondHash = file(w, second.c14n, a.k1, at + 4 * MIN);
    expect(secondHash).not.toBe(hash);
    await confirmAs(w, a.k2, JSON.parse(second.c14n) as Obj, secondHash, at + 4 * MIN + 10_000);
    await sweep(w, at + 5 * MIN, w.memos());
    expect(verifierText(w, verdictKey(secondHash))).toContain('"verdict":"accepted"');
    w.state.override = null;
    const fresh = at + 4 * 60 * MIN;
    expect(requestHours(fresh)).not.toContain(requestHours(at)[0]);
    await sweep(w, fresh, w.memos());
    await sweep(w, fresh + MIN, w.memos());
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
    const after = await actionPage(w, a.hash, fresh + MIN);
    expect(after).toContain(">Undone ");
    expect(after).not.toContain("The containment is being undone.");
    expect(
      entries(w).filter((e) => ["revert_accepted", "revert_intent", "reverted"].includes(String(e.kind))),
    ).toMatchObject([
      { kind: "revert_accepted", act_hash: a.hash, request_hash: hash },
      { kind: "revert_accepted", act_hash: a.hash, request_hash: secondHash },
      { kind: "revert_intent", act_hash: a.hash },
      { kind: "reverted", act_hash: a.hash },
    ]);
  });
});

describe("Undo now and Renew from the console, through the verifier (Defend requests)", () => {
  it("renews a live act: console request, the verifier's answer, two approvers, a renewed entry with the new end", async () => {
    const a = await live(2);
    const h = await console_();
    const before = Date.parse(String(entries(a.w).find((e) => e.kind === "accepted")?.expires_at));
    const r = await throughConsole(h, a.w, a.memos, a, "renew", a.t + MIN);
    expect(r.review).toContain("You, then another approver confirms.");
    const body = JSON.parse(r.c14n) as Obj;
    expect(body).toMatchObject({ intent: "renew", act_ref: a.hash, class: "critical", note: "The incident is over." });
    const hash = file(a.w, r.c14n, a.k1, a.t + 2 * MIN);
    await confirmAs(a.w, a.k2, body, hash, a.t + 2 * MIN + 10_000);
    await sweep(a.w, a.t + 3 * MIN, a.memos);
    const renewed = entries(a.w).find((e) => e.kind === "renewed");
    expect(renewed).toMatchObject({ act_hash: a.hash });
    expect(Date.parse(String(renewed?.expires_at))).toBeGreaterThan(before);
  });

  it("undoes a live act with two approvers at once, and refuses a second request once it is undone", async () => {
    const a = await live(2);
    const h = await console_();
    const r = await throughConsole(h, a.w, a.memos, a, "revert", a.t + MIN);
    const body = JSON.parse(r.c14n) as Obj;
    expect(body).toMatchObject({ intent: "revert", act_ref: a.hash, class: "critical" });
    const hash = file(a.w, r.c14n, a.k1, a.t + 2 * MIN);
    await confirmAs(a.w, a.k2, body, hash, a.t + 2 * MIN + 10_000);
    await sweep(a.w, a.t + 3 * MIN, a.memos);
    expect(entries(a.w).some((e) => e.kind === "reverted")).toBe(true);
    expect(a.w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
    // Undone: a new request is answered with the reason, in plain words on the console.
    h.clock.now = new Date(a.t + 4 * MIN);
    const again = await h.post(
      ALICE,
      `/defend/a/${a.hash.slice(0, 12)}/renew`,
      { note: "Keep it." },
      renewFormId(a.hash.slice(0, 12)),
    );
    const id = /([0-9A-Z]{26})$/.exec(String(again.headers.location))?.[1] ?? "";
    await toVerifier(
      h,
      a.w,
      `console/defend/plans/${new Date(a.t + 4 * MIN).toISOString().slice(0, 13).replace(/[-T]/g, "")}/${id}.json`,
      a.t + 4 * MIN,
    );
    await sweep(a.w, a.t + 5 * MIN, a.memos);
    await toConsole(h, a.w, `defend/plans/refused/${id}.json`);
    const page = await h.get(ALICE, `/defend/p/${id}`);
    expect(page.body).toContain("Not planned");
    expect(page.body).toContain("already undone");
  });

  it("with one approver, an undo waits out the early-undo hold, then reverts", async () => {
    const a = await live(1);
    const h = await console_();
    const r = await throughConsole(h, a.w, a.memos, a, "revert", a.t + MIN);
    const body = JSON.parse(r.c14n) as Obj;
    const hash = file(a.w, r.c14n, a.k1, a.t + 2 * MIN);
    await confirmAs(a.w, a.k1, body, hash, a.t + 2 * MIN + 10_000);
    await sweep(a.w, a.t + 3 * MIN, a.memos);
    expect(a.w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
    const until = Date.parse(String(JSON.parse(verifierText(a.w, `defend/holds/${hash}.json`) ?? "{}").hold_until));
    expect(until - (a.t + 2 * MIN)).toBeGreaterThanOrEqual(30 * MIN);
    await sweep(a.w, until + 2 * MIN, a.memos);
    expect(a.w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
  });

  // a one-approver undo or renewal is short of its quorum when first judged. It gets the new act's treatment:
  // one pending_quorum entry and one CONFIRM mail over two sweeps; then the four words, the hold, and it runs.
  for (const intent of ["revert", "renew"] as const) {
    it(`with one approver, a ${intent} first gets its CONFIRM mail once, then its words, its hold, and runs`, async () => {
      // A renewal's box past the bridge's (4 hours) needs its second reading, as an undo always does.
      const a = await live(1, intent === "renew" ? 5 * 3600 : undefined);
      const h = await console_();
      const before = Date.parse(String(entries(a.w).find((e) => e.kind === "accepted")?.expires_at));
      const r = await throughConsole(h, a.w, a.memos, a, intent, a.t + MIN);
      const body = JSON.parse(r.c14n) as Obj;
      const hash = file(a.w, r.c14n, a.k1, a.t + 2 * MIN);
      const mine = () => entries(a.w).filter((e) => e.act_hash === hash);
      const confirms = () =>
        a.w.published.filter((m) => m.subject.startsWith(intent === "revert" ? "Undo signed (" : "Renewal signed ("));
      await sweep(a.w, a.t + 3 * MIN, a.memos);
      await sweep(a.w, a.t + 4 * MIN, a.memos);
      expect(mine().map((e) => e.kind)).toEqual(["pending_quorum"]);
      expect(confirms()).toHaveLength(1);
      expect(confirms()[0]?.topic).toMatch(/wardensec-defend-confirm$/);
      expect(confirms()[0]?.message).not.toContain("dry run");
      // The keeper types the four words; the next sweep holds an undo 30 minutes (a renewal has no hold), then it runs.
      await confirmAs(a.w, a.k1, body, hash, a.t + 5 * MIN);
      await sweep(a.w, a.t + 6 * MIN, a.memos);
      expect(confirms()).toHaveLength(1);
      if (intent === "revert") {
        const held = JSON.parse(verifierText(a.w, `defend/holds/${hash}.json`) ?? "{}") as Obj;
        const until = Date.parse(String(held.hold_until));
        expect(until - (a.t + 5 * MIN)).toBeGreaterThanOrEqual(30 * MIN);
        expect(a.w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
        expect(verifierText(a.w, verdictKey(hash))).toBeNull();
        await sweep(a.w, until + 2 * MIN, a.memos);
      }
      expect(JSON.parse(verifierText(a.w, verdictKey(hash)) ?? "{}")).toMatchObject({
        verdict: "accepted",
      });
      if (intent === "revert") {
        const kinds = entries(a.w)
          .filter((e) => e.act_hash === a.hash)
          .map((e) => `${String(e.kind)}${e.call === undefined ? "" : `:${String((e.call as Obj).op)}`}`);
        expect(kinds.slice(4)).toEqual([
          "revert_accepted",
          "revert_intent:detach_role_policy",
          "applied:detach_role_policy",
          "reverted:detach_role_policy",
          "confirmed:attach_role_policy",
        ]);
        expect(a.w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
      } else {
        const renewed = entries(a.w).find((e) => e.kind === "renewed");
        expect(renewed).toMatchObject({ act_hash: a.hash });
        expect(Date.parse(String(renewed?.expires_at))).toBeGreaterThan(before);
        expect(a.w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
      }
      expect(mine().filter((e) => e.kind === "pending_quorum")).toHaveLength(1);
    });
  }

  it("drafts nothing from an answer more than an hour old: the approver asks again", async () => {
    const a = await live(2);
    const h = await console_();
    const r = await throughConsole(h, a.w, a.memos, a, "renew", a.t + MIN);
    h.clock.now = new Date(a.t + MIN + 20_000 + 61 * MIN);
    const late = await h.post(ALICE, `/defend/p/${r.id}/sign`, {}, signFormId(r.id));
    expect(late.status).toBe(409);
    expect(late.body).toContain("Ask again from the same page");
  });

  it("refuses a hand-built undo that does not embed the verifier's answer", async () => {
    const a = await live(2);
    const b = body(a.t + MIN, { cls: "critical" });
    const forged = { ...b, intent: "revert", act_ref: a.hash, plan: { ...(b.plan as Obj), intent: "revert" } };
    const hash = file(a.w, canon(forged), a.k1, a.t + MIN);
    await confirmAs(a.w, a.k2, forged, hash, a.t + MIN + 10_000);
    await sweep(a.w, a.t + 2 * MIN, a.memos);
    expect(entries(a.w).find((e) => e.act_hash === hash)).toMatchObject({ kind: "refused", refusal: "plan_unknown" });
    expect(a.w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
  });
});

// "Plan this one action" on a V-003 finding for a role a non-deployer created. The verifier answered every such
// request `not_allowed` and logged nothing else, and the page sent the approver to a case that offered nothing. Here
// the console files the request through its route, the verifier answers it in its own sweep (the role pinned and read
// live under its observe session, the plan builder binding it), the console shows it for review, and the signed act
// quarantines the role, a dry run of it changes nothing, and the console's undo lifts it.
const ROLE_TITLE = "IAM role created by a non-deployer principal";
const ROLE_FP = fingerprintFor("V-003", 1, ["e_00000000000000a3"]);
const ROLE_F: Finding = {
  ...HIGH,
  finding_id: findingIdFor(ROLE_FP),
  fingerprint: ROLE_FP,
  rule_id: "V-003",
  title: ROLE_TITLE,
};
const ROLE_ARN = `arn:aws:iam::${TARGET_ACCOUNT}:role/ci-deployer`;
const ROLE_FACTS: ContainFacts = {
  run_id: "01J9ZK3Q8V5W2X7Y4N6M0P1R2S",
  chain_hash: "1".repeat(64),
  checkpoint: "rules",
  finding_id: ROLE_F.finding_id,
  rule_id: "V-003",
  title: ROLE_TITLE,
  fingerprint: ROLE_FP,
  citations: [{ ref: "e/3Fq9xYz2AbCd", ahash: "3".repeat(64) }],
  trail_events: [],
  // As a run records it: the role by its ARN alone.
  targets: [{ cloud: "aws", account: TARGET_ACCOUNT, region: "global", type: "iam.role", arn: ROLE_ARN }],
};
/** A world whose target account holds the deny-all policies by the names the deployed stack gives them. */
function deployedWorld(): VerifierWorld {
  const w = new VerifierWorld({
    held: "account",
    keepers: 2,
    witness: false,
    classes: ["identity", "contain", "exposure"],
  });
  w.fake.addPolicy(DENY_ALL(TARGET_ACCOUNT), canon(DENY_ALL_DOCUMENT));
  w.fake.addPolicy(DENY_ALL_BOUNDARY(TARGET_ACCOUNT), canon(DENY_ALL_BOUNDARY_DOCUMENT));
  return w;
}
const hourDir = (ms: number) => new Date(ms).toISOString().slice(0, 13).replace(/[-T]/g, "");

async function findingConsole(options?: HarnessOptions, finding = ROLE_F, facts = ROLE_FACTS): Promise<Harness> {
  const h = await console_([finding], options);
  h.deps.defend = { facts: (fid) => Promise.resolve(fid === finding.finding_id ? facts : null) };
  return h;
}

/** The finding page's one action, filed by the console and answered by the verifier's own sweep. */
async function oneAction(
  h: Harness,
  w: VerifierWorld,
  memos: ReturnType<VerifierWorld["memos"]>,
  ms: number,
  finding = ROLE_F,
  option = "contain_role.0",
) {
  h.clock.now = new Date(ms);
  const res = await h.post(ALICE, `/${finding.finding_id}/defend/plan`, { option }, planFormId(finding.finding_id));
  expect(res.status, res.body).toBe(303);
  const id = /^\/defend\/p\/([0-9A-Z]{26})$/.exec(String(res.headers.location))?.[1] ?? "";
  const reqRel = `console/defend/plans/${hourDir(ms)}/${id}.json`;
  await toVerifier(h, w, reqRel, ms);
  await sweep(w, ms + 20_000, memos);
  return { id, reqRel };
}

it.each([
  ["Key", "V-004", "Access key minted on another user", "deactivate_key", "aws.iam.access_key.deactivate"],
  ["Key reference", "V-004", "Access key minted on another user", "deactivate_key", "aws.iam.access_key.deactivate"],
  ["Node", "V-014b", "Direct IPv4 NodePort path configured", "cordon_node", "k8s.node.cordon"],
  ["CronJob", "V-031", "Workload runs a privileged container", "suspend_cronjob", "k8s.cronjob.suspend"],
] as const)(
  "reviews, applies and signs an undo for a %s from the finding page",
  async (kind, rule_id, title, option, action) => {
    const cluster_arn = `arn:aws:eks:us-east-1:${TARGET_ACCOUNT}:cluster/work`;
    const w = new VerifierWorld({
      held: "account",
      keepers: 2,
      witness: false,
      clusters: [cluster_arn],
      classes: ["identity", "contain", "exposure"],
    });
    const key_id = "AKIA" + "EXAMPLEKEY000001";
    const user = w.fake.addUser("key-owner", { keys: { [key_id]: "Active" } });
    const isKey = action === "aws.iam.access_key.deactivate";
    const field = kind === "Node" ? "unschedulable" : "suspend";
    const name = "work";
    const uid = "86eb19a0-7f37-4371-ba15-74903578cb13";
    const ns: Obj = kind === "CronJob" ? { namespace: "apps" } : {};
    const target: Obj = isKey
      ? {
          cloud: "aws",
          account: TARGET_ACCOUNT,
          region: "global",
          type: "iam.access_key",
          arn: user.arn,
          unique_id: user.id,
          key_id,
        }
      : { cloud: "k8s", cluster_arn, kind, name, uid, ...ns };
    const spec: Obj = { [field]: false };
    const metadata: Obj = {
      name,
      uid,
      ...ns,
      resourceVersion: "1",
      managedFields: [{ manager: "creator", fieldsType: "FieldsV1", operation: "Update", fieldsV1: {} }],
    };
    const aws = w.aws.bind(w);
    vi.spyOn(w, "aws").mockImplementation((...args) => ({
      ...aws(...args),
      kubeAs: () => ({
        getObject: async () => ({ apiVersion: kind === "Node" ? "v1" : "batch/v1", kind, metadata, spec }),
        write(method, _path, patch) {
          expect(method).toBe("PATCH");
          expect(patch.metadata).toMatchObject({ uid, resourceVersion: metadata.resourceVersion });
          Object.assign(spec, patch.spec);
          metadata.resourceVersion = String(Number(metadata.resourceVersion) + 1);
          metadata.managedFields = [
            {
              manager: "wardensec-defend",
              fieldsType: "FieldsV1",
              operation: "Update",
              fieldsV1: { "f:spec": { [`f:${field}`]: {} } },
            },
          ];
          return Promise.resolve();
        },
      }),
    }));
    const finding = { ...ROLE_F, rule_id, title };
    const requested = kind === "Key reference" ? scanTarget(readTarget(target)) : target;
    if (kind === "Key reference") {
      expect(requested).not.toHaveProperty("key_id");
      expect(() => readTarget(requested)).toThrow();
      expect(() => readTarget({ ...requested, key_id }, "target", true)).toThrow();
    }
    const h = await findingConsole(undefined, finding, { ...ROLE_FACTS, rule_id, title, targets: [requested] });
    const { L } = estate(false, {}, [], { classes: ["identity", "contain", "exposure"] });
    if (!h.deps.authority) throw new Error("missing authority");
    h.deps.authority = { ...h.deps.authority, fold: () => Promise.resolve(foldNow(L)) };
    const memos = w.memos(),
      t = w.L.t + 2 * MIN;
    const { id } = await oneAction(h, w, memos, t, finding, `${option}.0`);
    expect(verifierText(w, `defend/plans/refused/${id}.json`)).toBeNull();
    await toConsole(h, w, defendKeys.planResult(id));
    const path = `/defend/p/${id}`;
    expect((await h.get(ALICE, path)).body).toContain("Review before you sign");
    const link = await h.post(ALICE, `${path}/sign`, {}, signFormId(id));
    expect(link.status).toBe(200);
    const text = linkBody(link.body),
      signed = JSON.parse(text) as Obj;
    expect(signed.plan).toMatchObject({
      items: [{ action, target, info: { prior: isKey ? { status: "Active" } : { [field]: false } } }],
    });
    const check = (applied: boolean) =>
      expect(isKey ? user.keys.get(key_id) === "Inactive" : spec[field]).toBe(applied);
    check(false);
    const k1 = keeper(w),
      k2 = keeper(w, w.key2 ?? w.key);
    const hash = file(w, text, k1, t + MIN);
    await confirmAs(w, k2, signed, hash, t + MIN + 10000);
    await sweep(w, t + 2 * MIN, memos);
    expect(entries(w).find((e) => e.act_hash === hash)).toMatchObject({ kind: "accepted" });
    check(true);
    const undo = await throughConsole(
      h,
      w,
      memos,
      { hash, rel: `${requestHours(t + MIN)[0] + hash}.json` },
      "revert",
      t + 3 * MIN,
    );
    const u = file(w, undo.c14n, k1, t + 4 * MIN);
    await confirmAs(w, k2, JSON.parse(undo.c14n), u, t + 4 * MIN + 10000);
    await sweep(w, t + 5 * MIN, memos);
    expect(entries(w).some((e) => e.kind === "reverted" && e.act_hash === hash)).toBe(true);
    check(false);
    expect(user.tags.size).toBe(0);
  },
);

describe("one action from a V-003 role finding, through the verifier", () => {
  it("plans the quarantine, two approvers sign it, the role is held, and the console's undo lifts it", async () => {
    const w = deployedWorld();
    const memos = w.memos();
    const h = await findingConsole();
    const t0 = w.L.t + 2 * MIN;
    const { id } = await oneAction(h, w, memos, t0);
    expect(verifierText(w, `defend/plans/refused/${id}.json`)).toBeNull();
    const answered = w.lines.find((l) => l.includes("defend.plan.answered")) ?? "";
    expect(answered).toContain('"outcome":"built"');
    await toConsole(h, w, `defend/plans/${id}.json`);
    const plan = JSON.parse(verifierText(w, `defend/plans/${id}.json`) ?? "{}") as Obj;
    expect(plan).toMatchObject({ intent: "apply", class: "critical", evidence_check: "finding_named" });
    const item = (plan.items as Obj[])[0] as Obj;
    expect(item).toMatchObject({ action: "aws.iam.role.quarantine", target: { arn: ROLE_ARN } });
    expect((item.target as Obj).unique_id).toBe(w.fake.roles.get("ci-deployer")?.id);
    const review = await h.get(ALICE, `/defend/p/${id}`);
    expect(review.status, review.body).toBe(200);
    expect(review.body).toContain("Review before you sign");
    expect(review.body).toContain(`action="/defend/p/${id}/drill"`);
    const signed = await h.post(ALICE, `/defend/p/${id}/sign`, {}, signFormId(id));
    expect(signed.status, signed.body).toBe(200);
    const c14n = linkBody(signed.body);
    const body = JSON.parse(c14n) as Obj;
    expect(body).toMatchObject({ intent: "apply", class: "critical", drill: false });
    const k1 = keeper(w);
    const k2 = keeper(w, w.key2 ?? w.key);
    const hash = file(w, c14n, k1, t0 + MIN);
    await confirmAs(w, k2, body, hash, t0 + MIN + 10_000);
    await sweep(w, t0 + 2 * MIN, memos);
    expect(entries(w).find((e) => e.act_hash === hash)).toMatchObject({ kind: "accepted" });
    expect(entries(w).some((e) => e.kind === "step_failed")).toBe(false);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL(TARGET_ACCOUNT)]);
    // Undo from the console: the verifier answers, two approvers sign, the hold is lifted.
    const rel = `${requestHours(t0 + MIN)[0]}${hash}.json`;
    const r = await throughConsole(h, w, memos, { hash, rel }, "revert", t0 + 3 * MIN);
    const undo = JSON.parse(r.c14n) as Obj;
    const uh = file(w, r.c14n, k1, t0 + 4 * MIN);
    await confirmAs(w, k2, undo, uh, t0 + 4 * MIN + 10_000);
    await sweep(w, t0 + 5 * MIN, memos);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
  });

  it("a dry run of the same plan is accepted and changes nothing", async () => {
    const w = deployedWorld();
    const memos = w.memos();
    const h = await findingConsole();
    const t0 = w.L.t + 2 * MIN;
    const { id } = await oneAction(h, w, memos, t0);
    await toConsole(h, w, `defend/plans/${id}.json`);
    const drill = await h.post(ALICE, `/defend/p/${id}/drill`, {}, `defend:drill:${id}`);
    expect(drill.status, drill.body).toBe(200);
    const c14n = linkBody(drill.body);
    const body = JSON.parse(c14n) as Obj;
    expect(body).toMatchObject({ intent: "apply", drill: true });
    const hash = file(w, c14n, keeper(w), t0 + MIN);
    await confirmAs(w, keeper(w, w.key2 ?? w.key), body, hash, t0 + MIN + 10_000);
    await sweep(w, t0 + 2 * MIN, memos);
    expect(
      entries(w)
        .filter((e) => e.act_hash === hash)
        .map((e) => [e.kind, e.drill]),
    ).toEqual([["drill_passed", true]]);
    expect(JSON.parse(verifierText(w, verdictKey(hash)) ?? "{}")).toMatchObject({ verdict: "drill_passed" });
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
  });

  it("refuses a target of another kind and a box past the action's longest, naming the field in the log and on the page", async () => {
    const w = deployedWorld();
    const memos = w.memos();
    const h = await findingConsole();
    const t0 = w.L.t + 2 * MIN;
    h.clock.now = new Date(t0);
    const res = await h.post(
      ALICE,
      `/${ROLE_F.finding_id}/defend/plan`,
      { option: "contain_role.0" },
      planFormId(ROLE_F.finding_id),
    );
    const id = /([0-9A-Z]{26})$/.exec(String(res.headers.location))?.[1] ?? "";
    const asked = JSON.parse(
      Buffer.from(
        (await h.state.getBytes(consoleKey(h, `console/defend/plans/${hourDir(t0)}/${id}.json`))) ?? [],
      ).toString("utf8"),
    ) as Obj;
    const it0 = (asked.items as Obj[])[0] as Obj;
    const cases: [Obj, string, string][] = [
      [
        {
          ...it0,
          target: { ...(it0.target as Obj), type: "iam.user", arn: `arn:aws:iam::${TARGET_ACCOUNT}:user/ci-deployer` },
        },
        "target",
        "target",
      ],
      [{ ...it0, time_box_s: 25 * 3600 }, "time_box_s", "time box"],
    ];
    for (const [n, [item, field, words]] of cases.entries()) {
      const rid = ulid(t0 + n + 1);
      const rel = `console/defend/plans/${hourDir(t0)}/${rid}.json`;
      const text = canon({ ...asked, items: [item] });
      await h.state.putBytesConditional(consoleKey(h, rel), Buffer.from(text, "utf8"), "application/json", {
        ifNoneMatch: true,
      });
      put(w, rel, text, t0);
      await sweep(w, t0 + 20_000 + n * 1000, memos);
      expect(JSON.parse(verifierText(w, `defend/plans/refused/${rid}.json`) ?? "{}")).toMatchObject({
        why: "not_allowed",
        field,
      });
      expect(w.lines.some((l) => l.includes("defend.plan.answered") && l.includes(`"field":"${field}"`))).toBe(true);
      await toConsole(h, w, `defend/plans/refused/${rid}.json`);
      const page = await h.get(ALICE, `/defend/p/${rid}`);
      expect(page.body).toContain("Not planned");
      expect(page.body).toContain(`The verifier&#39;s code: not_allowed, on the request&#39;s ${words} (${field}).`);
      expect(page.body).not.toContain("open the case and plan its response there");
    }
  });
});

describe("T-AUTH console consent and verifier receipts for single actions", () => {
  const keyId = "AKIAEXAMPLEKEY000001";

  function useVerifierRoster(h: Harness, w: VerifierWorld) {
    const authority = h.deps.authority;
    if (authority === undefined) throw new Error("missing console authority fixture");
    const input = w.L.input();
    h.deps.authority = {
      ...authority,
      fold: () =>
        Promise.resolve(
          fold(
            {
              ...input,
              commitments: { ...input.commitments, a17_readback: w.tags[A17_READBACK_TAG] as string },
            },
            w.L.now(h.clock.now.getTime() - w.L.t),
          ),
        ),
      keeperOf: (who) => (who.email === ALICE ? w.key.keeper : who.email === BOB ? (w.key2?.keeper ?? null) : null),
    };
    return h.deps.authority;
  }

  async function setup(kind: "role" | "user" = "role") {
    const w = deployedWorld();
    const target = kind === "role" ? w.fake.roles.get("ci-deployer") : w.fake.addUser("observed-user");
    if (target === undefined) throw new Error("missing canned target");
    const finding = kind === "role" ? ROLE_F : { ...ROLE_F, title: "IAM user created by a non-deployer principal" };
    const facts = {
      ...ROLE_FACTS,
      title: finding.title,
      targets: [{ cloud: "aws", account: TARGET_ACCOUNT, region: "global", type: `iam.${kind}`, arn: target.arn }],
    };
    const h = await findingConsole({ hosts: { console: "console.wd.example.test", signer: RP_ID } }, finding, facts);
    const authority = useVerifierRoster(h, w);
    const t0 = w.L.t + 2 * MIN;
    h.clock.now = new Date(t0);
    expect(defendOn(await authority.fold())).toBe(true);
    return { w, h, t0, memos: w.memos(), kind, finding, target };
  }

  async function makeWarrant(
    { w, h, t0, memos, kind, finding, target }: Awaited<ReturnType<typeof setup>>,
    option = `contain_${kind}.0`,
  ) {
    const path = `/${finding.finding_id}`;
    const shown = await h.get(ALICE, path);
    expect(shown.status).toBe(200);
    expect(shown.body).toContain(`name="option" value="${option}"`);
    const { id, reqRel } = await oneAction(h, w, memos, t0, finding, option);
    expect(verifierText(w, `defend/plans/refused/${id}.json`), "fixture plan refusal").toBeNull();
    await toConsole(h, w, defendKeys.planResult(id));
    h.clock.now = new Date(t0 + 21_000);
    const review = await h.get(ALICE, `/defend/p/${id}`);
    expect(review.body).toContain("Review before you sign");
    const draft = await h.post(ALICE, `/defend/p/${id}/sign`, {}, signFormId(id));
    expect(draft.status, draft.body).toBe(200);
    const link = warrant(draft.body, RP_ID);
    const body = JSON.parse(link.body) as Obj;
    const answer = JSON.parse(verifierText(w, defendKeys.planResult(id)) ?? "{}") as Obj;
    const request = JSON.parse(verifierText(w, reqRel) ?? "{}") as Obj;
    expect(link.return).toBe("/defend/decide");
    expect(link.credentials.map((c) => c.id)).toContain(w.key.credential_id);
    expect(request.evidence).toMatchObject({ finding_id: finding.finding_id, rule_id: finding.rule_id });
    expect(body).toMatchObject({ evidence: request.evidence, plan: answer, drill: false });
    expect(body.plan).toMatchObject({
      items: [
        {
          action: `aws.iam.${kind}.quarantine`,
          target: { arn: target.arn, unique_id: target.id },
          binding: { target_identity: target.id },
        },
      ],
    });
    const hash = actHash(link.body);
    return { link, body, hash, id, actRel: defendKeys.act(hash, Date.parse(String(body.created))) };
  }

  function signedReply(link: ReturnType<typeof warrant>, key: ReturnType<typeof keeper>, tag?: "WDDC") {
    return {
      intent: link.intent,
      record: canon({ v: 1, body_c14n: link.body, sigs: [signAct(key, link.body, { tag: tag ?? "WDD1" })] }),
    };
  }

  async function fileConsent(
    { h, w }: Awaited<ReturnType<typeof setup>>,
    a: Awaited<ReturnType<typeof makeWarrant>>,
    at: number,
  ) {
    h.clock.now = new Date(at);
    const res = await h.post(ALICE, a.link.return, signedReply(a.link, keeper(w)));
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("Signed and recorded");
    await toVerifier(h, w, a.actRel, at);
  }

  async function fileSecondConsent(
    { h, w }: Awaited<ReturnType<typeof setup>>,
    a: Awaited<ReturnType<typeof makeWarrant>>,
    confirmAt: number,
  ) {
    const a12 = a.hash.slice(0, 12);
    const mail = [...w.published].reverse().find((m) => m.topic.endsWith(":wardensec-defend-confirm"));
    const words = /type: ([a-z]+ [a-z]+ [a-z]+ [a-z]+)\./.exec(mail?.message ?? "")?.[1];
    if (words === undefined || w.key2 === null) throw new Error("missing mock confirmation or second keeper");
    h.clock.now = new Date(confirmAt);
    const confirm = await h.post(BOB, `/defend/a/${a12}/confirm`, { words }, confirmFormId(a12));
    expect(confirm.status, confirm.body).toBe(200);
    const link = warrant(confirm.body, RP_ID);
    expect(link.return).toBe("/defend/confirm/decide");
    expect(JSON.parse(link.body)).toMatchObject({ kind: "defend.confirm", act_hash: a.hash });
    const sealed = await h.post(BOB, link.return, signedReply(link, keeper(w, w.key2), "WDDC"));
    expect(sealed.status, sealed.body).toBe(200);
    expect(sealed.body).toContain("Confirmation recorded");
    const confirmRel = confirmRequestKey(a.hash, w.key2.credential_id, confirmHash(link.body));
    await toVerifier(h, w, confirmRel, confirmAt);
  }

  async function consented(kind: "role" | "user" = "role", boundary = false) {
    const x = await setup(kind);
    if (boundary) {
      for (let n = 0; n < 10; n++) {
        const arn = `arn:aws:iam::${TARGET_ACCOUNT}:policy/fixture-policy-${n}`;
        x.w.fake.addPolicy(arn, "{}");
        x.target.attached.push(arn);
      }
    }
    const a = await makeWarrant(x);
    await fileConsent(x, a, x.t0 + 31_000);
    await sweep(x.w, x.t0 + 35_000, x.memos);
    await fileSecondConsent(x, a, x.t0 + 42_000);
    const acceptedAt = x.t0 + 46_000;
    const action = () => entries(x.w).filter((e) => e.act_hash === a.hash);
    const expiry = () => Date.parse(String(action().find((e) => e.kind === "accepted")?.expires_at));
    const mutations = () =>
      x.w.fake.calls.filter((c) => !/^(Get|List|Describe)/.test(c.operation)).map((c) => c.operation);
    const pageAt = async (at: number) => {
      await toConsole(x.h, x.w, verdictKey(a.hash));
      for (const e of x.w.state.objects.filter((o) => o.key.startsWith(`${ROOT}defend/ledger/`))) {
        await toConsole(x.h, x.w, e.key.slice(ROOT.length));
      }
      const head = x.w.state.latest(`${ROOT}${HEAD_KEY}`);
      if (head === undefined) throw new Error("missing verifier head");
      await x.h.state.putBytesConditional(consoleKey(x.h, HEAD_KEY), head.body, "application/json", {
        ifNoneMatch: true,
      });
      x.h.clock.now = new Date(at);
      const page = await x.h.get(ALICE, `/defend/a/${a.hash.slice(0, 12)}`);
      expect(page.status).toBe(200);
      return page.body;
    };
    return { ...x, acceptedAt, action, expiry, mutations, pageAt };
  }

  async function shortFixture(bound: "item" | "warrant" | "convergence", itemSeconds = 60) {
    const w = deployedWorld();
    const at = w.L.t + 2 * MIN;
    const acceptedAt = at + 2 * MIN;
    const signed = body(at, { cls: "critical" });
    if (bound === "warrant") signed.not_after = formatUtcSeconds(acceptedAt + MIN);
    const plan = signed.plan as Obj;
    if (bound === "item") plan.items = (plan.items as Obj[]).map((item) => ({ ...item, time_box_s: itemSeconds }));
    const { hash } = await fileFixture(w, signed, at);
    return {
      w,
      acceptedAt,
      hash,
      end: acceptedAt + (bound === "convergence" ? CONVERGE_FORWARD_MS : bound === "item" ? itemSeconds * 1000 : MIN),
    };
  }

  // These action fixtures start from a stored plan answer. The finding planner does not offer a live key lookup.
  async function fileFixture(w: VerifierWorld, signed: Obj, at: number) {
    const b = answeredApply(w, signed);
    const canonBody = canon(b);
    const hash = actHash(canonBody);
    put(
      w,
      `${requestHours(at)[0]}${hash}.json`,
      canon({ body: b, sigs: [signAct(keeper(w), canonBody)] }),
      at + 30_000,
    );
    if (w.key2 === null) throw new Error("missing second fixture keeper");
    await confirmAs(w, keeper(w, w.key2), b, hash, at + MIN);
    return { hash, action: () => entries(w).filter((e) => e.act_hash === hash) };
  }

  function boundFixture(at: number, target: DefendTarget, id: "aws.iam.access_key.deactivate" | "aws.iam.role.fence") {
    const action = actionOf(id);
    if (action === null) throw new Error("missing fixture action");
    const key = id === "aws.iam.access_key.deactivate";
    const item = planItem(
      {
        action,
        target,
        time_box_s: key ? 60 : 3600,
        observed: {
          identity: String(key ? target.key_id : target.unique_id),
          prior: key ? { status: "Active" } : {},
          caveats: [],
          blast: {},
          partial: false,
        },
        cls: { cls: "critical", raises: [], raised_by_settings: false, class_inputs_sha256: "a".repeat(64) },
      },
      INSTALL_ID,
    );
    if (typeof item === "string") throw new Error(item);
    const b = body(at, { cls: "critical" });
    (b.plan as Obj).items = [item];
    return b;
  }

  it.each(["item", "warrant", "convergence"] as const)(
    "blocks the forward send when a read crosses the %s deadline",
    async (bound) => {
      const { w, acceptedAt, hash, end } = await shortFixture(bound);
      const role = w.fake.roles.get("ci-deployer");
      w.fake.intercept = ({ operation }, run) => {
        const reply = run();
        if (operation === "ListAttachedRolePolicies") w.at = end;
        return reply;
      };
      await sweep(w, acceptedAt, w.memos());
      const action = entries(w).filter((e) => e.act_hash === hash);
      expect(action.find((e) => e.kind === "accepted")).toBeDefined();
      expect(action.find((e) => e.kind === "step_failed")?.call).toMatchObject({ outcome: "ForwardWindowClosed" });
      expect(action.at(-1)?.call).toMatchObject({ outcome: "NoMutation" });
      expect(w.fake.calls.some((c) => c.operation === "AttachRolePolicy")).toBe(false);
      expect(role?.attached).toEqual([]);
    },
  );

  it("undoes a mock write whose acknowledgement was lost, on a cold wake after the signed item box", async () => {
    const { w, acceptedAt, hash, end } = await shortFixture("item");
    const role = w.fake.roles.get("ci-deployer");
    w.fake.intercept = ({ operation }, run) => {
      const reply = run();
      if (operation === "AttachRolePolicy") throw new Error("fixture lost reply after state change");
      return reply;
    };
    w.trailWorks = false;
    await sweep(w, acceptedAt, w.memos());
    expect(role?.attached).toEqual([DENY_ALL_ARN]);
    expect(
      entries(w)
        .filter((e) => e.act_hash === hash)
        .at(-1)?.kind,
    ).toBe("intent");
    w.fake.intercept = (_call, run) => run();
    await sweep(w, end, w.memos());
    const action = entries(w).filter((e) => e.act_hash === hash);
    expect(action).toContainEqual(
      expect.objectContaining({ kind: "applied", call: expect.objectContaining({ outcome: "unknown" }) }),
    );
    expect(action.at(-1)).toMatchObject({ kind: "compensated", call: { outcome: "UndoVerified" } });
    expect(action.some((e) => e.kind === "read_back_ok")).toBe(false);
    expect(role?.attached).toEqual([]);
    expect(w.fake.calls.filter((c) => /^(Attach|Detach)RolePolicy$/.test(c.operation)).map((c) => c.operation)).toEqual(
      ["AttachRolePolicy", "DetachRolePolicy"],
    );
  });

  it("does not reissue an open intent when recovery reads consume the rest of the signed box", async () => {
    const { w, acceptedAt, hash, end } = await shortFixture("item", 90);
    w.fake.intercept = ({ operation }, run) => {
      if (operation === "AttachRolePolicy") throw new Error("fixture reply unavailable");
      return run();
    };
    await sweep(w, acceptedAt, w.memos());
    w.fake.intercept = ({ operation }, run) => {
      const reply = run();
      if (operation === "ListAttachedRolePolicies") w.at = end;
      return reply;
    };
    await sweep(w, acceptedAt + 61_000, w.memos());
    const action = entries(w).filter((e) => e.act_hash === hash);
    expect(action.filter((e) => e.kind === "intent")).toHaveLength(1);
    expect(action.at(-1)).toMatchObject({ kind: "compensated", call: { outcome: "UndoVerified" } });
    expect(w.fake.calls.filter((c) => c.operation === "AttachRolePolicy")).toHaveLength(1);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
  });

  it("bounds partial compensation across cold starts and names the remaining undo on the action page", async () => {
    const x = await consented("role", true);
    const { w, target, acceptedAt, action, mutations } = x;
    w.trailWorks = false;
    w.fake.intercept = ({ operation }, run) => {
      if (operation === "UntagRole") throw new Error("fixture undo reply unavailable");
      const reply = run();
      if (operation === "PutRolePermissionsBoundary") throw new Error("fixture lost reply after state change");
      return reply;
    };
    await sweep(w, acceptedAt, w.memos());
    const convergeBy = acceptedAt + CONVERGE_FORWARD_MS;
    const giveUp = convergeBy + CONVERGE_FORWARD_MS;
    await sweep(w, convergeBy, w.memos());
    expect(mutations()).toEqual([
      "TagRole",
      "PutRolePermissionsBoundary",
      "DeleteRolePermissionsBoundary",
      "UntagRole",
    ]);
    expect(action().at(-1)).toMatchObject({ kind: "revert_intent", call: { op: "untag_role" } });
    expect(action().some((e) => e.kind === "compensated")).toBe(false);
    await sweep(w, giveUp, w.memos());
    expect(action().filter((e) => e.kind === "revert_failed")).toEqual([
      expect.objectContaining({ call: expect.objectContaining({ op: "untag_role", outcome: "UndoUnverified" }) }),
    ]);
    expect(target.tags.has("wardensec-held")).toBe(true);
    const recorded = action().length;
    const writes = mutations();
    w.fake.intercept = (_call, run) => run();
    await sweep(w, giveUp + MIN, w.memos());
    expect(action()).toHaveLength(recorded);
    expect(mutations()).toEqual(writes);
    const html = await x.pageAt(giveUp + MIN);
    expect(html).toContain("A write may have landed");
    expect(html).toContain("Automatic undo stopped");
    expect(html).toContain("Check the remaining step");
    expect(html).toContain(`RoleId matches ${target.id}`);
    expect(html).not.toContain("Undo verified");
  });

  it("refuses a matching effect supplied by a replacement during polling", async () => {
    const { w, target, acceptedAt, action, mutations } = await consented();
    let sent = false;
    let reads = 0;
    w.fake.intercept = ({ operation }, run) => {
      if (operation === "AttachRolePolicy") sent = true;
      if (sent && operation === "ListAttachedRolePolicies") {
        if (++reads === 1) {
          target.attached.length = 0;
          const reply = run();
          target.attached.push(DENY_ALL_ARN);
          return reply;
        }
        w.fake.addRole("ci-deployer").attached.push(DENY_ALL_ARN);
      }
      return run();
    };
    await sweep(w, acceptedAt, w.memos());
    expect(reads).toBe(2);
    expect(action().find((e) => e.kind === "read_back_failed")?.call).toMatchObject({
      outcome: "TargetIdentityChanged",
    });
    expect(action().some((e) => e.kind === "read_back_ok")).toBe(false);
    expect(mutations()).toEqual(["AttachRolePolicy"]);
  });

  it.each(["missing", "unread"] as const)("keeps the %s identity reason on the expiry receipt", async (state) => {
    const x = await consented();
    const { w, acceptedAt, expiry, action, mutations } = x;
    await sweep(w, acceptedAt, w.memos());
    const end = expiry();
    if (state === "missing") w.fake.roles.delete("ci-deployer");
    else
      w.fake.intercept = ({ operation }, run) =>
        operation === "GetRole" ? { ...run(), body: Buffer.from("<incomplete") } : run();
    await sweep(w, end, w.memos());
    if (state === "missing") {
      expect(action().find((e) => e.kind === "moot")?.call).toMatchObject({ outcome: "TargetIdentityMissing" });
    } else {
      expect(action().find((e) => e.kind === "revert_held")?.call).toMatchObject({ outcome: "TargetIdentityUnread" });
      await sweep(w, end + STUCK_AFTER_MS, w.memos());
      expect(action().at(-1)).toMatchObject({ kind: "revert_held", call: { outcome: "UndoUnread" } });
      expect(w.published.filter((p) => p.message.includes(LATE_UNDO_WORDS.UndoUnread))).toHaveLength(1);
      await sweep(w, end + STUCK_AFTER_MS + UNREAD_RETRY_MS, w.memos());
      expect(action().at(-1)).toMatchObject({
        kind: "revert_failed",
        call: { op: "detach_role_policy", outcome: "TargetIdentityUnread" },
      });
    }
    expect(mutations()).toEqual(["AttachRolePolicy"]);
  });

  it.each(["original", "replacement"] as const)(
    "checks the %s user separately from the deleted access key",
    async (state) => {
      const w = deployedWorld();
      const user = w.fake.addUser("observed-user", { keys: { [keyId]: "Active" } });
      const at = w.L.t + 2 * MIN;
      const acceptedAt = at + 2 * MIN;
      const target = readTarget({
        cloud: "aws",
        account: TARGET_ACCOUNT,
        region: "global",
        type: "iam.access_key",
        arn: user.arn,
        unique_id: user.id,
        key_id: keyId,
      });
      const { action } = await fileFixture(w, boundFixture(at, target, "aws.iam.access_key.deactivate"), at);
      const mutations = () =>
        w.fake.calls.filter((c) => !/^(Get|List|Describe)/.test(c.operation)).map((c) => c.operation);
      await sweep(w, acceptedAt, w.memos());
      expect(user.keys.get(keyId)).toBe("Inactive");
      expect(user.tags.has("wardensec-key-held")).toBe(true);
      user.keys.delete(keyId);
      const replacement = state === "replacement" ? w.fake.addUser(user.name) : null;
      if (replacement !== null) {
        const tag = user.tags.get("wardensec-key-held");
        if (tag === undefined) throw new Error("missing fixture tag");
        replacement.tags.set("wardensec-key-held", tag);
      }
      await sweep(w, acceptedAt + MIN, w.memos());
      if (replacement === null) {
        expect(user.tags.has("wardensec-key-held")).toBe(false);
        expect(action().some((e) => e.kind === "reverted")).toBe(true);
        expect(mutations()).toEqual(["TagUser", "UpdateAccessKey", "UntagUser"]);
        expect(action()).toContainEqual(
          expect.objectContaining({
            kind: "applied",
            call: expect.objectContaining({ op: "reactivate_access_key", outcome: "TargetKeyMissing" }),
          }),
        );
      } else {
        expect(replacement.tags.has("wardensec-key-held")).toBe(true);
        expect(action().find((e) => e.kind === "revert_held")?.call).toMatchObject({
          outcome: "TargetIdentityChanged",
        });
        expect(mutations()).toEqual(["TagUser", "UpdateAccessKey"]);
      }
    },
  );

  it.each(["stable", "window closed", "replacement", "hold missing"] as const)(
    "carries the signed role into the delegated writer with %s state",
    async (state) => {
      const w = deployedWorld();
      const role = w.fake.roles.get("ci-deployer");
      if (role === undefined) throw new Error("missing fixture role");
      const at = w.L.t + 2 * MIN;
      const acceptedAt = at + 2 * MIN;
      const stop = acceptedAt + CONVERGE_FORWARD_MS;
      const target = readTarget({
        cloud: "aws",
        account: TARGET_ACCOUNT,
        region: "global",
        type: "iam.role",
        arn: role.arn,
        unique_id: role.id,
      });
      const { action } = await fileFixture(w, boundFixture(at, target, "aws.iam.role.fence"), at);
      w.fake.intercept = ({ operation }, run) => {
        if (operation === "ListRoleTags" && state === "hold missing") role.tags.delete("wardensec-fenced");
        const response = run();
        if (operation === "ListRoleTags" && state === "window closed") w.at = stop;
        if (operation === "ListRoleTags" && state === "replacement") w.fake.addRole(role.name);
        return response;
      };
      await sweep(w, acceptedAt, w.memos());
      expect(w.invokes[0]?.payload).toMatchObject({
        principal_arn: role.arn,
        principal_id: role.id,
        write_until_ms: stop,
        op: "write",
      });
      if (state === "stable") {
        expect(action().some((e) => e.kind === "read_back_ok")).toBe(true);
        expect(role.attached.includes(fencePolicyArn(role.arn, INSTALL_ID))).toBe(true);
        await sweep(w, acceptedAt + 3600_000, w.memos());
        expect(w.invokes.at(-1)?.payload).toMatchObject({ principal_id: role.id, write_until_ms: null, op: "remove" });
        expect(role.attached.length).toBe(0);
      } else {
        expect(action().some((e) => e.kind === "read_back_ok")).toBe(false);
        expect(w.fake.calls.some((c) => c.operation === "AttachRolePolicy" || c.operation === "DetachRolePolicy")).toBe(
          false,
        );
        expect(w.invokes[0]?.answer).toMatchObject({
          outcome: "refused",
          code:
            state === "window closed"
              ? "ForwardWindowClosed"
              : state === "hold missing"
                ? "not_held"
                : "TargetIdentityChanged",
        });
        if (state === "hold missing") {
          expect(action().find((e) => e.kind === "step_failed")?.call).toMatchObject({ outcome: "not.held" });
          expect(action().at(-1)?.kind).toBe("compensated");
        }
      }
    },
  );

  it.each(["quota", "organization policy", "missing identity"] as const)(
    "records the cutoff as unapplied when AWS reports %s",
    async (state) => {
      const w = deployedWorld();
      const role = w.fake.roles.get("ci-deployer");
      if (role === undefined) throw new Error("missing fixture role");
      const at = w.L.t + 2 * MIN;
      const target = readTarget({
        cloud: "aws",
        account: TARGET_ACCOUNT,
        region: "global",
        type: "iam.role",
        arn: role.arn,
        unique_id: role.id,
      });
      const { action } = await fileFixture(w, boundFixture(at, target, "aws.iam.role.fence"), at);
      if (state === "quota") {
        for (let i = 0; i < 10; i++) role.attached.push(`arn:aws:iam::${TARGET_ACCOUNT}:policy/Customer-${i}`);
      } else if (state === "missing identity") {
        w.fake.roles.delete(role.name);
      } else {
        w.fake.intercept = ({ operation }, run) =>
          operation === "AttachRolePolicy"
            ? {
                status: 403,
                headers: {},
                body: Buffer.from(
                  "<ErrorResponse><Error><Code>AccessDenied</Code><Message>Denied</Message></Error></ErrorResponse>",
                ),
              }
            : run();
      }
      await sweep(w, at + 2 * MIN, w.memos());
      expect(action().some((e) => e.kind === "read_back_ok")).toBe(false);
      expect(role.attached).not.toContain(fencePolicyArn(role.arn, INSTALL_ID));
      expect(role.tags.has("wardensec-fenced")).toBe(false);
      const code =
        state === "quota"
          ? "FencePolicyQuota"
          : state === "organization policy"
            ? "FenceAttachDenied"
            : "TargetIdentityMissing";
      expect(action()).toContainEqual(
        expect.objectContaining({
          kind: "step_failed",
          call: expect.objectContaining({ outcome: code }),
        }),
      );
    },
  );

  it.each(["snapshot", "image"] as const)(
    "never restores a %s share after an unanswered unshare crosses its box",
    async (kind) => {
      const w = deployedWorld();
      const outside = "999988887777";
      const targetResource = kind === "snapshot" ? w.fake.addSnapshot([outside]) : w.fake.addImage([outside]);
      const resource = (kind === "snapshot" ? w.fake.snapshots : w.fake.images).get(targetResource.id);
      const modify = kind === "snapshot" ? "ModifySnapshotAttribute" : "ModifyImageAttribute";
      const at = w.L.t + 2 * MIN;
      const target = readTarget({
        cloud: "aws",
        account: TARGET_ACCOUNT,
        region: w.fake.region,
        type: `ec2.${kind}`,
        arn: targetResource.arn,
        [`${kind}_id`]: targetResource.id,
      });
      const action = actionOf(`aws.ec2.${kind}.unshare`);
      if (action === null) throw new Error("missing fixture action");
      const item = planItem({
        action,
        target,
        time_box_s: 60,
        observed: {
          identity: targetResource.id,
          prior: { outside_accounts: [outside], public: false },
          caveats: [],
          blast: {},
          partial: false,
        },
        cls: { cls: "critical", raises: [], raised_by_settings: false, class_inputs_sha256: "a".repeat(64) },
      });
      if (typeof item === "string") throw new Error(item);
      const signed = body(at, { cls: "critical" });
      (signed.plan as Obj).items = [item];
      const fixture = await fileFixture(w, signed, at);
      w.trailWorks = false;
      w.fake.intercept = ({ operation }, run) => {
        const response = run();
        if (operation === modify) throw new Error("mock reply lost after unshare");
        return response;
      };
      await sweep(w, at + 2 * MIN, w.memos());
      expect(resource?.shares.has(outside)).toBe(false);
      expect(fixture.action().at(-1)).toMatchObject({ kind: "intent", call: { op: `unshare_${kind}` } });
      w.fake.intercept = (_call, run) => run();
      await sweep(w, at + 3 * MIN, w.memos());
      await sweep(w, at + 4 * MIN, w.memos());
      expect(fixture.action().filter((e) => e.kind === "keeper_task")).toEqual([
        expect.objectContaining({
          task: expect.objectContaining({
            item: 0,
            op: `reshare_${kind}`,
            account: TARGET_ACCOUNT,
            region: w.fake.region,
            resource_arn: targetResource.arn,
          }),
        }),
      ]);
      expect(fixture.action().at(-1)).toMatchObject({ kind: "compensated", call: { outcome: "KeeperUndoRequired" } });
      expect(resource?.shares.has(outside)).toBe(false);
      expect(resource?.tags.size).toBe(0);
      expect(w.fake.calls.filter((c) => c.operation === modify)).toHaveLength(1);
    },
  );

  it("cold-recovers a mismatched fence with its hold tag and a fresh revert session", async () => {
    const w = deployedWorld();
    const role = w.fake.roles.get("ci-deployer");
    if (role === undefined) throw new Error("missing fixture role");
    const at = w.L.t + 2 * MIN;
    const target = readTarget({
      cloud: "aws",
      account: TARGET_ACCOUNT,
      region: "global",
      type: "iam.role",
      arn: role.arn,
      unique_id: role.id,
    });
    const { action } = await fileFixture(w, boundFixture(at, target, "aws.iam.role.fence"), at);
    await sweep(w, at + 2 * MIN, w.memos());
    expect(action().some((e) => e.kind === "read_back_ok")).toBe(true);
    w.fake.addPolicy(fencePolicyArn(role.arn, INSTALL_ID), "{}");
    await sweep(w, at + 62 * MIN, w.memos());
    expect(action().some((e) => e.kind === "moot")).toBe(false);
    expect(action().some((e) => e.kind === "reverted")).toBe(true);
    expect(role.attached.length).toBe(0);
    expect(role.tags.has("wardensec-fence-removing")).toBe(false);
    expect(w.invokes.at(-1)).toMatchObject({ qualifier: "recovery", payload: { op: "remove", principal_id: role.id } });
    expect(action()).toContainEqual(
      expect.objectContaining({
        kind: "revert_intent",
        call: expect.objectContaining({
          op: "remove_role_fence",
          session: expect.objectContaining({ mode: "revert" }),
        }),
      }),
    );
  });

  it("keeps the hold until a cold wake verifies an acknowledged-lost policy deletion", async () => {
    const w = deployedWorld();
    const role = w.fake.roles.get("ci-deployer");
    if (role === undefined) throw new Error("missing fixture role");
    const at = w.L.t + 2 * MIN;
    const target = readTarget({
      cloud: "aws",
      account: TARGET_ACCOUNT,
      region: "global",
      type: "iam.role",
      arn: role.arn,
      unique_id: role.id,
    });
    const { action, hash } = await fileFixture(w, boundFixture(at, target, "aws.iam.role.fence"), at);
    await sweep(w, at + 2 * MIN, w.memos());
    w.fake.intercept = ({ operation }, run) => {
      const reply = run();
      if (operation === "DetachRolePolicy") throw new Error("mock reply lost after policy deletion");
      return reply;
    };
    await sweep(w, at + 62 * MIN, w.memos());
    expect(role.attached.length).toBe(0);
    expect(role.tags.get("wardensec-fenced")).toBe(hash.slice(0, 12));
    expect(action().some((e) => e.kind === "reverted")).toBe(false);
    expect(w.fake.calls.some((c) => c.operation === "UntagRole")).toBe(false);

    w.fake.intercept = (_call, run) => run();
    await sweep(w, at + 63 * MIN, w.memos());
    expect(role.tags.has("wardensec-fenced")).toBe(false);
    expect(role.tags.has("wardensec-fence-removing")).toBe(false);
    expect(action().some((e) => e.kind === "reverted")).toBe(true);
    expect(w.fake.calls.filter((c) => c.operation === "DetachRolePolicy")).toHaveLength(1);
  });

  it("holds fresh fence admission and preserves an open fence during a mixed-version recovery", async () => {
    const w = deployedWorld();
    const writer = w.invokeWriter.bind(w);
    w.invokeWriter = (keys, name, qualifier, payload) => {
      const lambda = lambdaClient(
        serviceOptions(async (req) =>
          answer(200, await writer(keys, name, qualifier, JSON.parse(req.body.toString())), {
            "content-type": "application/json",
          }),
        ),
      );
      if (!payload || typeof payload !== "object") throw new Error("missing writer payload");
      return lambda.invoke(name, qualifier, { ...payload });
    };
    const role = w.fake.roles.get("ci-deployer");
    if (role === undefined) throw new Error("missing fixture role");
    const at = w.L.t + 2 * MIN;
    const target = readTarget({
      cloud: "aws",
      account: TARGET_ACCOUNT,
      region: "global",
      type: "iam.role",
      arn: role.arn,
      unique_id: role.id,
    });
    w.fenceRecoveryReady = false;
    const fresh = await fileFixture(w, boundFixture(at, target, "aws.iam.role.fence"), at);
    await sweep(w, at + 2 * MIN, w.memos());
    expect(fresh.action().find((e) => e.kind === "step_failed")?.call).toMatchObject({
      outcome: "FenceProtocolUnavailable",
    });
    expect(role.tags.size).toBe(0);

    w.fenceRecoveryReady = true;
    const activeAt = at + 3 * MIN;
    const open = await fileFixture(w, boundFixture(activeAt, target, "aws.iam.role.fence"), activeAt);
    await sweep(w, activeAt + 2 * MIN, w.memos());
    const expiry = activeAt + 62 * MIN;
    w.fenceRecoveryReady = false;
    await sweep(w, expiry, w.memos());
    expect(
      open
        .action()
        .filter((e) => e.kind === "step_failed")
        .at(-1)?.call,
    ).toMatchObject({ op: "remove_role_fence", outcome: "FenceProtocolUnavailable" });
    expect(role.tags.get("wardensec-fenced")).toBe(open.hash.slice(0, 12));
    expect(role.tags.has("wardensec-fence-removing")).toBe(false);
    expect(role.attached.length).toBe(1);
    w.fenceRecoveryReady = true;
    await sweep(w, expiry + 61 * MIN, w.memos());
    expect(role.attached.length).toBe(0);
    expect(role.tags.has("wardensec-fenced")).toBe(false);
    expect(open.action().some((e) => e.kind === "reverted")).toBe(true);
  });

  it("joins the shipped Watch scan to keeper-approved containment and independently evaluates its effect", async () => {
    const started = performance.now();
    const scanner = makeOfflineEstate();
    const roleId = "AROAEXAMPLEBENCH0001";
    const seed = new VerifierWorld({ targetAccount: HUB, held: "account", keepers: 2, witness: false });
    scanner.clock.advance(seed.L.t - scanner.clock.now() + 2 * MIN);
    const scanStart = scanner.clock.now();
    const baseline = await liveRun(scanner, 1, { instance: INSTALL_ID });
    expect(baseline.artifacts.findings.some((f) => f.evidence.some((c) => c.ref === `t/${BENCH_ROLE_EVENT_ID}`))).toBe(
      false,
    );
    scanner.clock.advance(60 * MIN);
    const eventAt = scanner.clock.now() - 20 * MIN;
    scanner.scenario.bench = { at: new Date(eventAt).toISOString(), churn: 0, pageCostMs: 0, roleId };
    const observed = await liveRun(scanner, 2, { instance: INSTALL_ID, again: true });
    const observedAt = scanner.clock.now();
    const scanElapsed = performance.now() - started;
    const found = observed.artifacts.findings.find(
      (f) => f.rule_id === "V-003" && f.evidence.some((c) => c.ref === `t/${BENCH_ROLE_EVENT_ID}`),
    );
    if (found === undefined) throw new Error("scanner did not produce the recorded role finding");
    const finding: Finding = found;

    async function linked(w: VerifierWorld, t0: number) {
      const h = await console_([], {
        bucket: scanner.bucket,
        empty: true,
        instance: INSTALL_ID,
        hosts: { console: "console.wd.example.test", signer: RP_ID },
      });
      h.clock.now = new Date(t0);
      const authority = useVerifierRoster(h, w);
      h.deps.defend = consoleReaders({
        state: h.state,
        dashboard: () => h.store.dashboard(),
        defendOn: async () => defendOn(await authority.fold()),
        nowMs: () => h.clock.now.getTime(),
        ttlMs: 0,
      }).defend;
      const facts = await h.deps.defend.facts(finding.finding_id);
      expect(facts).toMatchObject({
        finding_id: finding.finding_id,
        checkpoint: "manifest",
        targets: expect.arrayContaining([
          expect.objectContaining({
            account: HUB,
            arn: `arn:aws:iam::${HUB}:role/${BENCH_ROLE_NAME}`,
            unique_id: roleId,
          }),
        ]),
        trail_events: expect.arrayContaining([expect.objectContaining({ event_id: BENCH_ROLE_EVENT_ID })]),
      });
      if (facts === null) throw new Error("missing scanner containment facts");
      const option = containOptions(facts, "eks").find((o) =>
        o.items.some((item) => item.target.unique_id === roleId && item.action === "aws.iam.role.quarantine"),
      );
      if (option === undefined) throw new Error("scanner role is not eligible for the console");
      const scanned = option.items[0]?.target as Obj;
      const name = String(scanned.arn).split("/").at(-1) as string;
      const read = { action: "s3:GetObject", resource: "arn:aws:s3:::app-assets/fixture-health.txt" };
      const allow = w.fake.addPolicy(APP_READ_ARN, canon(APP_READ_DOCUMENT));
      const target = w.fake.addRole(name, { id: String(scanned.unique_id), attached: [allow.arn] });
      const control = w.fake.addRole("fixture-control", { attached: [allow.arn] });
      const permissions = (role: typeof target) => {
        expect(w.fake.roles.get(role.name)?.id).toBe(role.id);
        const identity = role.attached.map((arn) => {
          const document = w.fake.policies.get(arn)?.document;
          if (document === undefined) throw new Error("permission proof lost a policy document");
          return JSON.parse(document) as PolicyDoc;
        });
        identity.push(...[...(w.fake.inline.get(role.arn)?.values() ?? [])].map((d) => JSON.parse(d) as PolicyDoc));
        expect(role.boundary).toBeNull();
        return { verdict: evaluate({ identity, boundary: null }, read), denying_sids: denyingSids(identity, read) };
      };
      return {
        w,
        h,
        t0,
        memos: w.memos(),
        kind: "role" as const,
        finding: finding,
        target,
        control,
        facts,
        option: option.key,
        permissions,
        writes: () => w.fake.calls.filter((c) => !/^(Get|List|Describe)/.test(c.operation)),
      };
    }
    const t0 = Math.ceil(observedAt / 1000) * 1000;
    const x = await linked(seed, t0);
    const before = { original: x.permissions(x.target), control: x.permissions(x.control) };
    expect([before.original.verdict, before.control.verdict]).toEqual(["allow", "allow"]);
    const a = await makeWarrant(x, x.option);
    expect(a.body.evidence).toMatchObject({
      run_id: x.facts.run_id,
      chain_hash: x.facts.chain_hash,
      checkpoint: "manifest",
      citations: x.facts.citations.map(({ ref, ahash }) => ({ ref, ahash })),
      trail_events: x.facts.trail_events,
    });
    const applyAt = t0 + 46_000;
    await sweep(x.w, t0 + 30_000, x.memos);
    expect(await x.h.state.getBytes(consoleKey(x.h, a.actRel))).toBeNull();
    expect(x.writes()).toHaveLength(0);
    expect(x.permissions(x.target)).toEqual(before.original);
    await fileConsent(x, a, t0 + 31_000);
    await sweep(x.w, t0 + 35_000, x.memos);
    expect(
      entries(x.w)
        .filter((e) => e.act_hash === a.hash)
        .map((e) => e.kind),
    ).toEqual(["pending_quorum"]);
    expect(x.writes()).toHaveLength(0);
    await fileSecondConsent(x, a, t0 + 42_000);
    await sweep(x.w, applyAt, x.memos);
    const applied = { original: x.permissions(x.target), control: x.permissions(x.control) };
    expect(applied).toEqual({
      original: { verdict: "explicit_deny", denying_sids: ["WardensecDefendContained"] },
      control: before.control,
    });
    expect(x.writes().map((c) => c.operation)).toEqual(["AttachRolePolicy"]);
    const applyEntries = entries(x.w).filter((e) => e.act_hash === a.hash);
    expect(applyEntries.map((e) => e.kind)).toEqual([
      "pending_quorum",
      "accepted",
      "intent",
      "applied",
      "read_back_ok",
    ]);
    for (const e of x.w.state.objects.filter((o) => o.key.startsWith(`${ROOT}defend/ledger/`)))
      await toConsole(x.h, x.w, e.key.slice(ROOT.length));
    await toConsole(x.h, x.w, verdictKey(a.hash));
    const head = x.w.state.latest(`${ROOT}${HEAD_KEY}`);
    if (head === undefined) throw new Error("missing verifier head");
    await x.h.state.putBytesConditional(consoleKey(x.h, HEAD_KEY), head.body, "application/json", {
      ifNoneMatch: true,
    });
    x.h.clock.now = new Date(applyAt);
    expect((await x.h.get(ALICE, `/defend/a/${a.hash.slice(0, 12)}`)).body).toContain("Applied (read back)");
    const undoDraftAt = t0 + 3 * MIN;
    const draft = await throughConsole(
      x.h,
      x.w,
      x.memos,
      { hash: a.hash, rel: a.actRel },
      "revert",
      undoDraftAt,
      RP_ID,
    );
    const undoBody = JSON.parse(draft.c14n) as Obj;
    const undoHash = actHash(draft.c14n);
    const undo = {
      ...a,
      link: draft.link,
      body: undoBody,
      hash: undoHash,
      actRel: defendKeys.act(undoHash, Date.parse(String(undoBody.created))),
    };
    await fileConsent(x, undo, t0 + 4 * MIN);
    await sweep(x.w, t0 + 4 * MIN + 4_000, x.memos);
    expect(x.permissions(x.target)).toEqual(applied.original);
    await fileSecondConsent(x, undo, t0 + 4 * MIN + 10_000);
    const undoAt = t0 + 5 * MIN;
    await sweep(x.w, undoAt, x.memos);
    const restored = { original: x.permissions(x.target), control: x.permissions(x.control) };
    const targetSessions = x.w.assumes.filter((session) =>
      session.tags?.some((tag) => tag.key === "wd-target" && tag.value === x.target.name),
    );
    expect(new Set(targetSessions.map((session) => session.roleArn))).toEqual(
      new Set([`arn:aws:iam::${HUB}:role/Wardensec-Defend-Act`]),
    );
    expect(restored).toEqual(before);
    expect(x.writes().map((c) => c.operation)).toEqual(["AttachRolePolicy", "DetachRolePolicy"]);
    const undoEntries = entries(x.w).filter(
      (e) => e.act_hash === a.hash && ["revert_intent", "reverted"].includes(String(e.kind)),
    );
    expect(undoEntries.map((e) => e.kind)).toEqual(["revert_intent", "reverted"]);
    const afterUndoHead = x.w.state.latest(`${ROOT}${HEAD_KEY}`);
    if (afterUndoHead === undefined) throw new Error("missing verifier head after undo");
    for (const e of x.w.state.objects.filter((o) => o.key.startsWith(`${ROOT}defend/ledger/`))) {
      const rel = e.key.slice(ROOT.length);
      if ((await x.h.state.getBytes(consoleKey(x.h, rel))) === null) await toConsole(x.h, x.w, rel);
    }
    await x.h.state.putBytes(consoleKey(x.h, HEAD_KEY), afterUndoHead.body, "application/json");
    x.h.clock.now = new Date(undoAt);
    expect((await x.h.get(ALICE, `/defend/a/${a.hash.slice(0, 12)}`)).body).toContain("Undone");
    const positiveElapsed = performance.now() - started - scanElapsed;

    const negatives = [];
    for (const reason of ["unsigned", "expired", "replacement", "out_of_scope"] as const) {
      const isolated = new VerifierWorld({
        targetAccount: HUB,
        keepers: 2,
        witness: false,
        ...(reason === "out_of_scope" ? {} : { held: "account" }),
      });
      const n = await linked(isolated, t0 + (negatives.length + 1) * MIN);
      const at = n.t0;
      if (reason === "out_of_scope") {
        const { id } = await oneAction(n.h, n.w, n.memos, at, n.finding, n.option);
        const refusal = JSON.parse(verifierText(n.w, `defend/plans/refused/${id}.json`) ?? "{}") as Obj;
        expect(refusal).toMatchObject({ why: "not_allowed", field: "target" });
        expect(
          n.w.assumes.some((session) =>
            session.tags?.some((tag) => tag.key === "wd-target" && tag.value === n.target.name),
          ),
        ).toBe(false);
        negatives.push({ reason, refusal, writes: 0 });
      } else {
        const signed = await makeWarrant(n, n.option);
        if (reason === "unsigned") {
          // An unsigned body also remains inert if filed directly in the fixture inbox.
          put(n.w, signed.actRel, canon({ body: signed.body, sigs: [] }), at + 31_000);
          await sweep(n.w, at + 35_000, n.memos);
          expect(entries(n.w).some((e) => e.act_hash === signed.hash && e.kind === "accepted")).toBe(false);
          expect(
            n.w.assumes.some((session) =>
              session.tags?.some((tag) => tag.key === "wd-mode" && ["act", "revert"].includes(tag.value)),
            ),
          ).toBe(false);
          expect(n.writes()).toHaveLength(0);
          expect(n.permissions(n.target)).toEqual(before.original);
          negatives.push({ reason, accepted: false, writes: 0 });
          continue;
        }
        await fileConsent(n, signed, at + 31_000);
        if (reason === "expired") {
          await sweep(n.w, at + 35_000, n.memos);
          await fileSecondConsent(n, signed, at + 42_000);
          await sweep(n.w, Date.parse(String(signed.body.not_after)) + 1000, n.memos);
          const refusal = JSON.parse(verifierText(n.w, verdictKey(signed.hash)) ?? "{}") as Obj;
          expect(refusal).toMatchObject({ verdict: "refused", why: "expired" });
          negatives.push({ reason, refusal, writes: 0 });
        } else {
          await sweep(n.w, at + 35_000, n.memos);
          await fileSecondConsent(n, signed, at + 42_000);
          const replacement = n.w.fake.addRole(n.target.name, { attached: n.target.attached });
          expect(replacement.id).not.toBe(n.target.id);
          await sweep(n.w, at + 46_000, n.memos);
          const refusal = entries(n.w).find((e) => e.act_hash === signed.hash && e.kind === "step_failed");
          expect(refusal?.call).toMatchObject({ outcome: "TargetIdentityChanged" });
          expect(n.permissions(replacement)).toEqual(before.original);
          expect(n.target.attached).toEqual(replacement.attached);
          negatives.push({
            reason,
            replacement_id: replacement.id,
            receipt: refusal?.hash,
            outcome: (refusal?.call as Obj | undefined)?.outcome,
            writes: 0,
          });
        }
      }
      expect(n.writes()).toHaveLength(0);
      expect(n.permissions(n.control)).toEqual(before.control);
      if (reason !== "replacement") expect(n.permissions(n.target)).toEqual(before.original);
    }
    scanner.clock.advance(60 * MIN);
    scanner.scenario.iamDenied = true;
    scanner.scenario.lookupDeniedNames = ["CreateRole"];
    const incomplete = await liveRun(scanner, 3, { instance: INSTALL_ID, again: true });
    const withheld = incomplete.artifacts.findings.find((f) => f.finding_id === finding.finding_id);
    expect(withheld).toMatchObject({ rule_id: "V-003" });
    const iamReceipt = incomplete.artifacts.receipts.find((r) => r.collector === "iam" && r.account === HUB);
    expect(iamReceipt).toBeDefined();
    expect(iamReceipt?.status).not.toBe("OK");
    x.h.clock.now = new Date(scanner.clock.now());
    const incompleteFacts = await x.h.deps.defend?.facts(finding.finding_id);
    expect(incompleteFacts).toMatchObject({ finding_id: finding.finding_id, targets: [] });
    expect(incompleteFacts?.run_id).not.toBe(x.facts.run_id);
    const path = `/${finding.finding_id}`;
    const page = await x.h.get(ALICE, path);
    expect(page.status).toBe(200);
    expect(page.body).not.toContain(`name="option" value="${x.option}"`);
    const refused = await x.h.post(ALICE, `${path}/defend/plan`, { option: x.option }, planFormId(finding.finding_id));
    expect(refused.status).toBe(422);
    const incompleteEvidence = {
      status: withheld?.state,
      iam_receipt: iamReceipt?.status,
      source: incompleteFacts,
      console_status: refused.status,
    };

    const report = process.env.WD_WATCH_DEFEND_EVIDENCE;
    if (report !== undefined)
      writeFileSync(
        report,
        `${JSON.stringify(
          {
            fixture: "offline scanner, public console, verifier and mock IAM",
            incomplete_observation: incompleteEvidence,
            finding: { id: finding.finding_id, rule: finding.rule_id, evidence: finding.evidence, contain: x.facts },
            target: { arn: x.target.arn, role_id: x.target.id },
            control: { arn: x.control.arn, role_id: x.control.id },
            permission_check: {
              action: "s3:GetObject",
              resource: "arn:aws:s3:::app-assets/fixture-health.txt",
              baseline_policy: APP_READ_ARN,
              before,
              applied,
              restored,
            },
            action: {
              hash: a.hash,
              plan_id: a.id,
              entries: applyEntries.map(({ kind, hash, at }) => ({ kind, hash, at })),
            },
            undo: {
              hash: undoHash,
              plan_id: draft.id,
              entries: undoEntries.map(({ kind, hash, at }) => ({ kind, hash, at })),
            },
            refusal_checks: [
              { reason: "declined draft", writes: 0 },
              { reason: "single signature", writes: 0 },
              ...negatives,
            ],
            virtual_time_ms: {
              scan_start: scanStart,
              role_created: eventAt,
              scan_finished: observedAt,
              draft: t0,
              plan_answered: t0 + 20_000,
              first_consent_filed: t0 + 31_000,
              pending_quorum: t0 + 35_000,
              second_consent_filed: t0 + 42_000,
              applied: applyAt,
              undo_draft: undoDraftAt,
              undo_first_consent_filed: t0 + 4 * MIN,
              undo_second_consent_filed: t0 + 4 * MIN + 10_000,
              undone: undoAt,
            },
            actual_elapsed_ms: {
              scans: scanElapsed,
              positive_console_and_verifier: positiveElapsed,
              total: performance.now() - started,
            },
          },
          null,
          2,
        )}\n`,
      );
  }, 180_000);

  it("leaves a declined warrant inert, then requires the second keeper's confirmation before the accepted handoff", async () => {
    const x = await setup();
    const { w, h, t0, memos } = x;
    const a = await makeWarrant(x);
    const writes = () => w.fake.calls.filter((c) => !/^(Get|List|Describe)/.test(c.operation));
    // The first review is declined: close the signer without creating an assertion.
    await sweep(w, t0 + 30_000, memos);
    expect(await h.state.getBytes(consoleKey(h, a.actRel))).toBeNull();
    expect(writes()).toEqual([]);

    const signedAt = t0 + 31_000;
    await fileConsent(x, a, signedAt);
    const pendingAt = t0 + 35_000;
    await sweep(w, pendingAt, memos);
    expect(
      entries(w)
        .filter((e) => e.act_hash === a.hash)
        .map((e) => e.kind),
    ).toEqual(["pending_quorum"]);
    expect(verifierText(w, verdictKey(a.hash))).toBeNull();
    expect(writes()).toEqual([]);

    const confirmAt = t0 + 42_000;
    const a12 = a.hash.slice(0, 12);
    await fileSecondConsent(x, a, confirmAt);

    const acceptedAt = t0 + 46_000;
    await sweep(w, acceptedAt, memos);
    const action = entries(w).filter((e) => e.act_hash === a.hash);
    const accepted = action.find((e) => e.kind === "accepted");
    expect(accepted).toMatchObject({ request: { body: a.body } });
    expect(action.some((e) => e.kind === "applied")).toBe(true);
    expect(action.some((e) => e.kind === "read_back_ok")).toBe(true);
    expect(action.some((e) => e.kind === "step_failed")).toBe(false);
    const receipt = JSON.parse(verifierText(w, verdictKey(a.hash)) ?? "{}") as Obj;
    expect(receipt).toMatchObject({ act_hash: a.hash, verdict: "accepted" });
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
    expect(writes().some((c) => c.operation === "AttachRolePolicy" && c.outcome === "ok")).toBe(true);
    await toConsole(h, w, verdictKey(a.hash));
    const head = w.state.latest(`${ROOT}${HEAD_KEY}`);
    if (head === undefined) throw new Error("missing verifier head");
    await h.state.putBytesConditional(consoleKey(h, HEAD_KEY), head.body, "application/json", { ifNoneMatch: true });
    const ledgerKeys = w.state.objects.filter((o) => o.key.startsWith(`${ROOT}defend/ledger/`));
    for (const e of ledgerKeys) await toConsole(h, w, e.key.slice(ROOT.length));
    h.clock.now = new Date(acceptedAt);
    const after = await h.get(ALICE, `/defend/a/${a12}`);
    expect(after.status).toBe(200);
    expect(after.body).toContain("Accepted");
    expect(after.body).toContain("Applied");

    const planAt = Date.parse(w.state.latest(`${ROOT}${defendKeys.planResult(a.id)}`)?.lastModified ?? "");
    const warrantAt = Date.parse(String(a.body.created));
    const applyAt = Date.parse(String(action.find((e) => e.kind === "applied")?.at));
    const verdictAt = Date.parse(String(receipt.at));
    expect([t0, planAt, warrantAt, signedAt, pendingAt, confirmAt, verdictAt, applyAt]).toEqual([
      t0,
      t0 + 20_000,
      t0 + 21_000,
      t0 + 31_000,
      t0 + 35_000,
      t0 + 42_000,
      t0 + 46_000,
      t0 + 46_000,
    ]);
    const report = process.env.WD_DEFEND_BENCH_REPORT;
    if (report !== undefined) {
      writeFileSync(
        report,
        `${JSON.stringify(
          {
            benchmark: "defend-console-consent",
            finding_id: ROLE_F.finding_id,
            plan_id: a.id,
            act_hash: a.hash,
            verdict_key: verdictKey(a.hash),
            ledger_kinds: action.map((e) => e.kind),
            ledger_keys: ledgerKeys.map((e) => e.key),
            virtual_ms: {
              draft_request_to_plan: planAt - t0,
              plan_to_warrant: warrantAt - planAt,
              warrant_to_first_signature: signedAt - warrantAt,
              signature_to_pending: pendingAt - signedAt,
              pending_to_confirmation: confirmAt - pendingAt,
              confirmation_to_verdict: verdictAt - confirmAt,
              confirmation_to_mock_apply: applyAt - confirmAt,
            },
            enforcement: "mock policy attachment observed",
            independent_effective_denial: "unknown",
          },
          null,
          2,
        )}\n`,
      );
    }
  });

  it.each([
    ["replaced at the final read", "TargetIdentityChanged"],
    ["missing", "TargetIdentityMissing"],
    ["unreadable", "TargetIdentityUnread"],
  ] as const)("refuses a signed role that is %s after consent, including on retry", async (condition, outcome) => {
    const x = await setup();
    const { w, h, t0, memos } = x;
    const a = await makeWarrant(x);
    const role = w.fake.roles.get("ci-deployer");
    if (role === undefined) throw new Error("missing canned role");
    await fileConsent(x, a, t0 + 31_000);
    await sweep(w, t0 + 35_000, memos);
    await fileSecondConsent(x, a, t0 + 42_000);
    if (condition === "missing") w.fake.roles.delete(role.name);
    if (condition === "replaced at the final read") {
      w.fake.intercept = ({ operation }, run) => {
        const reply = run();
        if (operation === "ListAttachedRolePolicies") w.fake.addRole(role.name);
        return reply;
      };
    }
    if (condition === "unreadable") {
      w.fake.intercept = ({ operation }, run) =>
        operation === "GetRole" ? { ...run(), body: Buffer.from("<incomplete") } : run();
    }
    await sweep(w, t0 + 46_000, memos);
    w.fake.intercept = (_call, run) => run();
    if (condition === "replaced at the final read") expect(w.fake.roles.get(role.name)?.id).not.toBe(role.id);
    if (condition === "unreadable") expect(w.fake.roles.get(role.name)?.id).toBe(role.id);
    // A clean observation on the next wake cannot revive the blocked forward step.
    await sweep(w, t0 + 2 * MIN, w.memos());
    const action = entries(w).filter((e) => e.act_hash === a.hash);
    expect(action.map((e) => e.kind)).toEqual(["pending_quorum", "accepted", "intent", "step_failed", "compensated"]);
    expect(action[3]?.call).toMatchObject({ outcome, op: "attach_role_policy" });
    expect(w.fake.calls.filter((c) => !/^(Get|List|Describe)/.test(c.operation))).toEqual([]);
    expect(role.attached).toEqual([]);
    await toConsole(h, w, verdictKey(a.hash));
    for (const e of w.state.objects.filter((o) => o.key.startsWith(`${ROOT}defend/ledger/`))) {
      await toConsole(h, w, e.key.slice(ROOT.length));
    }
    const head = w.state.latest(`${ROOT}${HEAD_KEY}`);
    if (head === undefined) throw new Error("missing verifier head");
    await h.state.putBytesConditional(consoleKey(h, HEAD_KEY), head.body, "application/json", { ifNoneMatch: true });
    h.clock.now = new Date(t0 + 2 * MIN);
    const page = await h.get(ALICE, `/defend/a/${a.hash.slice(0, 12)}`);
    expect(page.status).toBe(200);
    expect(page.body).toContain("This attempt made no change");
  });

  it("records an absent signed role when the boundary fallback cannot read its prior", async () => {
    const x = await setup();
    const { w, t0, memos, target } = x;
    for (let n = 0; n < 10; n++) {
      const arn = `arn:aws:iam::${TARGET_ACCOUNT}:policy/fixture-policy-${n}`;
      w.fake.addPolicy(arn, "{}");
      target.attached.push(arn);
    }
    const a = await makeWarrant(x);
    await fileConsent(x, a, t0 + 31_000);
    await sweep(w, t0 + 35_000, memos);
    await fileSecondConsent(x, a, t0 + 42_000);
    w.fake.intercept = ({ operation }, run) => {
      const reply = run();
      if (operation === "TagRole") w.fake.roles.delete(target.name);
      return reply;
    };
    await sweep(w, t0 + 46_000, memos);
    // The tag write was acknowledged, but its post-check lost the principal. Keep that intent uncertain.
    expect(
      entries(w)
        .filter((e) => e.act_hash === a.hash)
        .at(-1),
    ).toMatchObject({ kind: "intent", call: { op: "tag_role" } });
    await sweep(w, t0 + 2 * MIN, w.memos());
    expect(entries(w).filter((e) => e.kind === "step_failed")).toContainEqual(
      expect.objectContaining({
        act_hash: a.hash,
        kind: "step_failed",
        call: expect.objectContaining({ outcome: "TargetIdentityMissing", op: "tag_role" }),
      }),
    );
    // Only the first, already-approved step reached the original role. No boundary write or inverse reached IAM.
    expect(w.fake.calls.filter((c) => !/^(Get|List|Describe)/.test(c.operation)).map((c) => c.operation)).toEqual([
      "TagRole",
    ]);
  });

  it("uses the IAM user ID on the normal standalone quarantine and checks the signed pin again at expiry", async () => {
    const x = await setup("user");
    const { w, t0, memos } = x;
    const a = await makeWarrant(x);
    await fileConsent(x, a, t0 + 31_000);
    await sweep(w, t0 + 35_000, memos);
    await fileSecondConsent(x, a, t0 + 42_000);
    await sweep(w, t0 + 46_000, memos);
    expect(w.fake.users.get("observed-user")?.attached).toEqual([DENY_ALL_ARN]);
    const accept = entries(w).find((e) => e.act_hash === a.hash && e.kind === "accepted");
    const ends = Date.parse(String(accept?.expires_at));
    expect(Number.isFinite(ends)).toBe(true);
    const replacement = w.fake.addUser("observed-user");
    // The substitute's independent policy must stay in place even though the name matches.
    replacement.attached.push(DENY_ALL_ARN);
    expect(replacement.id).not.toBe(x.target.id);
    const after = w.fake.calls.length;
    await sweep(w, ends + 2_000, w.memos());
    expect(w.fake.calls.slice(after).filter((c) => !/^(Get|List|Describe)/.test(c.operation))).toEqual([]);
    expect(replacement.attached).toEqual([DENY_ALL_ARN]);
    await sweep(w, ends + STUCK_AFTER_MS, w.memos());
    expect(entries(w).find((e) => e.act_hash === a.hash && e.kind === "revert_failed")?.call).toMatchObject({
      op: "detach_user_policy",
      outcome: "TargetIdentityChanged",
    });
    expect(w.fake.calls.slice(after).filter((c) => !/^(Get|List|Describe)/.test(c.operation))).toEqual([]);
  });

  it("rechecks the signed role on a cold wake with an open intent", async () => {
    const x = await setup();
    const { w, t0, memos } = x;
    const a = await makeWarrant(x);
    const role = w.fake.roles.get("ci-deployer");
    if (role === undefined) throw new Error("missing canned role");
    await fileConsent(x, a, t0 + 31_000);
    await sweep(w, t0 + 35_000, memos);
    await fileSecondConsent(x, a, t0 + 42_000);
    w.fake.intercept = ({ operation }, run) => {
      if (operation === "AttachRolePolicy") throw new Error("mock transport lost before dispatch");
      return run();
    };
    await sweep(w, t0 + 46_000, memos);
    expect(role.attached).toEqual([]);
    expect(
      entries(w)
        .filter((e) => e.act_hash === a.hash)
        .map((e) => e.kind),
    ).toEqual(["pending_quorum", "accepted", "intent"]);
    w.fake.intercept = (_call, run) => run();
    const replacement = w.fake.addRole(role.name);
    const after = w.fake.calls.length;
    await sweep(w, t0 + 2 * MIN, w.memos());
    await sweep(w, t0 + 4 * MIN, w.memos());
    const action = entries(w).filter((e) => e.act_hash === a.hash);
    expect(action).toContainEqual(
      expect.objectContaining({
        kind: "step_failed",
        call: expect.objectContaining({ outcome: "TargetIdentityChanged" }),
      }),
    );
    expect(action.some((e) => e.kind === "applied")).toBe(false);
    expect(w.fake.calls.slice(after).filter((c) => !/^(Get|List|Describe)/.test(c.operation))).toEqual([]);
    expect(replacement.attached).toEqual([]);
  });

  it("refuses the same bounded option when the fixture's pinned role identity is stale", async () => {
    const { h, w, t0, memos } = await setup();
    const prior = w.fake.roles.get("ci-deployer");
    if (prior === undefined) throw new Error("missing canned role");
    h.deps.defend = {
      facts: (fid) =>
        Promise.resolve(
          fid === ROLE_F.finding_id
            ? {
                ...ROLE_FACTS,
                targets: [{ ...(ROLE_FACTS.targets[0] as Obj), unique_id: prior.id }],
              }
            : null,
        ),
    };
    expect(w.fake.addRole("ci-deployer").id).not.toBe(prior.id);
    const { id } = await oneAction(h, w, memos, t0);
    expect(verifierText(w, defendKeys.planResult(id))).toBeNull();
    const rel = `defend/plans/refused/${id}.json`;
    expect(JSON.parse(verifierText(w, rel) ?? "{}")).toMatchObject({ why: "target_identity_changed", field: "target" });
    await toConsole(h, w, rel);
    expect((await h.get(ALICE, `/defend/p/${id}`)).body).toContain("deleted and recreated");
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
    expect(w.fake.calls.filter((c) => !/^(Get|List|Describe)/.test(c.operation))).toEqual([]);
  });

  it("refuses a valid signature first read after its warrant expired", async () => {
    const x = await setup();
    const { w, t0, memos } = x;
    const a = await makeWarrant(x);
    await fileConsent(x, a, t0 + 31_000);
    await sweep(w, Date.parse(String(a.body.not_after)) + 2_000, memos);
    expect(JSON.parse(verifierText(w, verdictKey(a.hash)) ?? "{}")).toMatchObject({
      verdict: "refused",
      why: "expired",
    });
    expect(entries(w).some((e) => e.act_hash === a.hash && e.kind === "accepted")).toBe(false);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
    expect(w.fake.calls.filter((c) => !/^(Get|List|Describe)/.test(c.operation))).toEqual([]);
  });

  it("keeps the same finding visible and refuses its draft with a signed Watch-only licence", async () => {
    const { w, h, t0 } = await setup();
    const L = new Ledger(w.L.account, w.L.instance);
    L.t = t0 - 2 * DAY;
    L.genesis([w.key], undefined, {
      license: testLicense({ hub: L.account, issued: L.t - DAY, expires: t0 + DAY, features: ["watch"] }),
    });
    if (h.deps.authority === undefined) throw new Error("missing Watch authority fixture");
    h.deps.authority = { ...h.deps.authority, fold: () => Promise.resolve(fold(L.input(), L.now(2 * DAY))) };
    expect(defendOn(await h.deps.authority.fold())).toBe(false);
    const path = `/${ROLE_F.finding_id}`;
    const viewer = await h.get(VIEWER, path);
    expect(viewer.status).toBe(200);
    expect(viewer.body).toContain(ROLE_TITLE);
    expect(viewer.body).not.toContain(`${path}/defend/plan`);
    const routed = await h.post(
      ALICE,
      `${path}/defend/plan`,
      { option: "contain_role.0" },
      planFormId(ROLE_F.finding_id),
    );
    expect(routed.status).toBe(403);
    expect((await h.state.listKeys(consoleKey(h, "console/defend/"))).keys).toEqual([]);
  });
});
it.each([
  ["replacement", "TargetIdentityChanged", "The target identity changed."],
  ["deletion", "TargetIdentityMissing", "The signed identity no longer exists."],
  ["lost reply", "UndoUnverified", "Warden could not verify the restoration."],
] as const)("accepted signed undo reaches one terminal decision after %s", async (fault, outcome, words) => {
  const a = await live(2, 3 * 3600);
  const { w } = a;
  const r = await throughConsole(await console_(), w, a.memos, a, "revert", a.t + 60000);
  const at = a.t + 120000;
  const hash = file(w, r.c14n, a.k1, at);
  await confirmAs(w, a.k2, JSON.parse(r.c14n), hash, at + 10000);
  publishAuthority(w, () =>
    w.L.put("defend.pause", w.key.keeper, { reason: "Test pause." }, { key: w.key, link: "anchor", lm: at + 20000 }),
  );
  if (fault === "replacement") w.fake.addRole("ci-deployer");
  else if (fault === "deletion") w.fake.roles.delete("ci-deployer");
  else
    w.fake.intercept = ({ operation }, run) => {
      if (operation === "DetachRolePolicy") throw new Error("fixture reply unavailable");
      return run();
    };
  for (const off of [60000, 5 * 3600000, 6 * 3600000]) await sweep(w, at + off, w.memos());
  const es = entries(w).filter((e) => e.act_hash === a.hash);
  expect(es.some((e) => e.kind === "revert_accepted")).toBe(true);
  if (fault === "deletion") {
    expect(es.filter((e) => e.kind === "moot")).toMatchObject([{ call: { outcome } }]);
    expect(es.some((e) => e.kind === "revert_failed" || e.kind === "reverted")).toBe(false);
    expect(w.published.some((p) => p.message.includes("Remaining step:"))).toBe(false);
    return;
  }
  if (fault === "replacement") expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
  expect(es.filter((e) => e.kind === "revert_failed")).toMatchObject([{ call: { outcome } }]);
  expect(es.filter((e) => e.kind === "revert_intent")).toHaveLength(1);
  expect(w.published.filter((p) => p.message.includes(words) && p.message.includes("Remaining step:"))).toHaveLength(1);
});
