import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { SEAL_WORDS } from "../authority/kernel/seal.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ALICE, BOB, consoleHarness, type Harness, HIGH, SIGN_HOST, VIEWER } from "../console/__fixtures__/signing.js";
import { SignOutcomes } from "../console/authority/decide.js";
import { confirmFormId, DEFEND_ROUTES, hourOf, pasteFormId, planFormId, signFormId } from "../console/routes/defend.js";
import type { RawResponse } from "../console/server.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import { statePrefix } from "../model/manifest.js";
import type { Key, Ledger } from "../testing/authority-ledger.js";
import { actKey, estate, foldNow, K1, K2 } from "../testing/defend-authority.js";
import * as authority from "../verifier/authority.js";
import { act12, actHash } from "../verifier/challenge.js";
import { pagerMail } from "../verifier/echo.js";
import { type ActContext, judgeAct } from "../verifier/judge/checks.js";
import type { Roster } from "../verifier/judge/quorum.js";
import { parseActRequest } from "../verifier/parse.js";
import {
  actBody,
  keeper,
  passkey,
  request,
  roster,
  signAct,
  type TestKey,
  terminalKey,
} from "../verifier/testing/judge.js";
import type { ContainFacts } from "./contain.js";
import { DRILL_PATH_WORDS, drillPath, drillTally, installDrillLines } from "./drill.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// (step 5, 3.19, 3.20): the drill flow end to end. A keeper drills a plan from the review page; the console drafts the
// same act with `drill: true` and hands it to the signer; the act is filed like any other; it goes through the second
// reading the policy names (the four e-mailed words in the browser, or a terminal signature pasted on the shared
// review) and skips the hold; the verifier passes it and its e-mail says TEST RUN. `/defend` shows one drill per keeper.
// The verifier is played by its own judge and its own mail builder.

type Obj = { readonly [key: string]: Json };

const TITLE = "Instance-role credentials used away from their instance";
const FP = fingerprintFor("V-017a", 1, ["e_00000000000000a1"]);
const F: Finding = { ...HIGH, finding_id: findingIdFor(FP), fingerprint: FP, rule_id: "V-017a", title: TITLE };
const FID = F.finding_id;
const ROLE: Obj = {
  cloud: "aws",
  account: "444455556666",
  region: "global",
  type: "iam.role",
  arn: "arn:aws:iam::444455556666:role/ci-deployer",
  unique_id: "AROAEXAMPLEROLEID0001",
};
const FACTS: ContainFacts = {
  run_id: "01J9ZK3Q8V5W2X7Y4N6M0P1R2S",
  chain_hash: "1".repeat(64),
  checkpoint: "rules",
  finding_id: FID,
  rule_id: "V-017a",
  title: TITLE,
  fingerprint: FP,
  citations: [{ ref: "e/3Fq9xYz2AbCd", ahash: "3".repeat(64) }],
  trail_events: [],
  targets: [ROLE],
};
const CRITICAL = { class: "critical", quorum: 2, terminal_required: false };
const MIN = 60_000;

interface World {
  h: Harness;
  L: Ledger;
  a: Key;
  b: Key | null;
}

async function world(o: { solo?: boolean; terminal?: boolean } = {}): Promise<World> {
  const { L, a, b } = estate(o.solo === true);
  const h = await consoleHarness([F]);
  const fold = () => {
    const s = foldNow(L);
    return o.terminal === true ? { ...s, policy: { ...s.policy, "assurance.second_path": "terminal" } } : s;
  };
  h.deps.authority = {
    fold: () => Promise.resolve(fold()),
    invoke: () => Promise.reject(new Error("no ledger writer here")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : identity.email === BOB && b !== null ? K2 : null),
    outcomes: new SignOutcomes(),
  };
  h.deps.defend = { facts: (fid) => Promise.resolve(fid === FID ? FACTS : null) };
  return { h, L, a, b };
}

const key = (h: Harness, rel: string) => `${statePrefix(h.state.scope)}/${rel}`;
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
async function text(h: Harness, rel: string): Promise<string | null> {
  const bytes = await h.state.getBytes(key(h, rel));
  return bytes === null ? null : Buffer.from(bytes).toString("utf8");
}
async function put(h: Harness, rel: string, value: Json): Promise<void> {
  await h.state.putBytesConditional(key(h, rel), Buffer.from(canon(value), "utf8"), "application/json", {
    ifNoneMatch: true,
  });
}

// The verifier's plan: the vector's binding for each requested item, bound to this request's bytes.
async function planned(w: World, over: Record<string, Json> = CRITICAL): Promise<string> {
  const res = await w.h.post(ALICE, `/${FID}/defend/plan`, { option: "contain_role.0" }, planFormId(FID));
  expect(res.status, res.body).toBe(303);
  const id = /^\/defend\/p\/([0-9A-HJKMNP-TV-Z]{26})$/.exec(String(res.headers.location ?? ""))?.[1] ?? "";
  const req = await text(w.h, `console/defend/plans/${hourOf(w.h.clock.now.getTime())}/${id}.json`);
  if (req === null) throw new Error("no request");
  const base = ((actBody().plan as Obj).items as Obj[])[0] as Obj;
  const plan: Obj = {
    ...(actBody().plan as Obj),
    plan_id: id,
    request_sha256: sha256(req),
    items: ((JSON.parse(req) as Obj).items as Obj[]).map(
      (it): Json => ({
        ...base,
        action: it.action ?? null,
        target: it.target ?? null,
        time_box_s: it.time_box_s ?? null,
      }),
    ),
    ...over,
  };
  await put(w.h, `defend/plans/${id}.json`, plan);
  return id;
}

interface Link {
  body: string;
  return: string;
  intent: string;
  credentials: Obj[];
}

function linkOf(res: RawResponse): Link {
  const m = new RegExp(`href="https://${SIGN_HOST.replace(/\./g, "\\.")}/warrant#([A-Za-z0-9_-]+)"`).exec(res.body);
  if (m === null) throw new Error("no signer link");
  return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8")) as Link;
}

function reply(body: string, w: World): string {
  const signer = actKey(w.a, authority.rosterOf(foldNow(w.L), new Map()));
  return canon({ v: 1, body_c14n: body, sigs: [signAct(signer, body)] });
}

const drillFormId = (id: string) => `defend:drill:${id}`;

/** Review, drill, sign: the drill act filed by the console, as the signer's return posts it. */
async function drilled(w: World, over: Record<string, Json> = CRITICAL): Promise<{ hash: string; body: Obj }> {
  const id = await planned(w, over);
  const res = await w.h.post(ALICE, `/defend/p/${id}/drill`, {}, drillFormId(id));
  expect(res.status, res.body).toBe(200);
  const link = linkOf(res);
  const filed = await w.h.post(ALICE, "/defend/decide", {
    intent: link.intent,
    record: reply(link.body, w),
  });
  expect(filed.status, filed.body).toBe(200);
  return { hash: actHash(link.body), body: JSON.parse(link.body) as Obj };
}

// The verifier's judge over the console's body, signed by real test keys, at two minutes after it was filed.
function judge(body: Obj, signers: readonly TestKey[], r: Roster, confirmations: ActContext["confirmations"] = []) {
  const created = Date.parse(String(body.created));
  const c14n = canon(body);
  return judgeAct({
    stored: request(
      body as Record<string, Json>,
      signers.map((k) => signAct(k, c14n)),
    ),
    last_modified_ms: created + 30_000,
    now: { early: created + 2 * MIN, late: created + 2 * MIN + 2000 },
    env: { instance_id: String(body.instance_id), hub_account_id: String(body.hub_account_id) },
    license: () => ({ state: "valid", features: ["defend"] }),
    enablement: { state: "enabled", classes: ["standard", "critical"], paused: false },
    replay: { verdict_exists: () => false, decided: () => false },
    fold: { state: "healthy", tampered: false },
    roster: r,
    confirmations,
    cancelled: false,
    live_act: null,
  });
}

const confirmOf = (k: TestKey, atMs: number) => ({
  keeper_id: k.keeper,
  credential_id: k.cred.credential_id,
  at_ms: atMs,
});

describe("the dry run button and its act (browser)", () => {
  it("offers an approver a dry run beside the signature, and a viewer neither", async () => {
    const w = await world();
    const id = await planned(w);
    const page = (await w.h.get(ALICE, `/defend/p/${id}`)).body;
    expect(page).toContain(`action="/defend/p/${id}/sign"`);
    expect(page).toContain(`action="/defend/p/${id}/drill"`);
    expect(page).toContain("Test run");
    expect(page).toContain("the four words from the Warden email");
    expect(page).toContain("skips the hold");
    const viewer = (await w.h.get(VIEWER, `/defend/p/${id}`)).body;
    expect(viewer).not.toContain(`action="/defend/p/${id}/drill"`);
  });

  it("drafts the same action with dry run true, hands it to the signer and files it like any action", async () => {
    const w = await world();
    const id = await planned(w);
    const res = await w.h.post(ALICE, `/defend/p/${id}/drill`, {}, drillFormId(id));
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("Sign a test run");
    const link = linkOf(res);
    expect(link.return).toBe("/defend/decide");
    const body = JSON.parse(link.body) as Obj;
    expect(link.body).toBe(canon(body));
    expect(body.drill).toBe(true);
    expect(body.intent).toBe("apply");
    expect((body.plan as Obj).plan_id).toBe(id);
    // The drill is its own act: a real signature intent never drafts a drill, nor a drill intent a real act.
    const sign = await w.h.post(ALICE, `/defend/p/${id}/sign`, {}, signFormId(id));
    expect(JSON.parse(linkOf(sign).body).drill).toBe(false);
    expect((await w.h.post(ALICE, `/defend/p/${id}/drill`, {}, signFormId(id))).status).not.toBe(200);
    const filed = await w.h.post(ALICE, "/defend/decide", {
      intent: link.intent,
      record: reply(link.body, w),
    });
    expect(filed.status, filed.body).toBe(200);
    const hash = actHash(link.body);
    const stored = await text(w.h, `console/defend/acts/${hourOf(Date.parse(String(body.created)))}/${hash}.json`);
    const parsed = parseActRequest(stored ?? "");
    expect(parsed.ok && parsed.value.body.drill).toBe(true);
  });

  it("refuses a dry run to a viewer and to an approver without the intent, writing nothing", async () => {
    const w = await world();
    const id = await planned(w);
    const before = w.h.bucket.objects.size;
    expect((await w.h.post(VIEWER, `/defend/p/${id}/drill`, {}, drillFormId(id))).status).toBe(403);
    expect((await w.h.post(ALICE, `/defend/p/${id}/drill`, {}, planFormId(FID))).status).not.toBe(200);
    expect(w.h.bucket.objects.size).toBe(before);
  });

  it("goes through the e-mail confirmation, says it skips the hold, and the verifier passes it at once", async () => {
    const w = await world({ solo: true });
    const { hash, body } = await drilled(w);
    const page = (await w.h.get(ALICE, `/defend/a/${act12(hash)}`)).body;
    expect(page).toContain("Test run: nothing changes");
    expect(page).not.toContain("this changes your environment");
    expect(page).toContain("The verifier mails the four words to your confirmation address");
    expect(page).toContain(`action="/defend/a/${act12(hash)}/confirm"`);
    expect(page).toContain("skips the hold");
    // The keeper confirms with the mailed words; the confirmation is drafted for this drill act.
    const words = SEAL_WORDS.slice(10, 14).join(" ");
    const conf = await w.h.post(ALICE, `/defend/a/${act12(hash)}/confirm`, { words }, confirmFormId(act12(hash)));
    expect(conf.status, conf.body).toBe(200);
    expect((JSON.parse(linkOf(conf).body) as Obj).act_hash).toBe(hash);
    // The verifier: without the confirmation the drill waits; with it, one keeper's drill passes with no hold.
    const a = passkey(K1);
    const r = roster([keeper(K1, [a])]);
    const created = Date.parse(String(body.created));
    expect(judge(body, [a], r).outcome).toBe("pending_quorum");
    const real = judge({ ...body, drill: false }, [a], r, [confirmOf(a, created + MIN)]);
    expect(real.outcome).toBe("held");
    expect(judge(body, [a], r, [confirmOf(a, created + MIN)]).outcome).toBe("passed");
    // Its e-mail says TEST RUN and never ACTED, and names no box end.
    const mail = pagerMail({ kind: "accepted", body_c14n: canon(body) }, { console_origin: "https://c.example.com" });
    expect(mail.text.split("\n")[0]).toBe("TEST RUN");
    expect(mail.subject).toBe(`Warden TEST RUN ${act12(hash)}`);
    expect(mail.text).not.toContain("ACTED");
    expect(mail.text).not.toContain("Ends by itself");
  });

  it("with two approvers, the second approver's confirmation is the second reading", async () => {
    const w = await world();
    const { body } = await drilled(w);
    const a = passkey(K1);
    const b = passkey(K2);
    const r = roster([keeper(K1, [a]), keeper(K2, [b])]);
    const created = Date.parse(String(body.created));
    expect(judge(body, [a], r).outcome).toBe("pending_quorum");
    expect(judge(body, [a], r, [confirmOf(a, created + MIN)]).outcome).toBe("pending_quorum");
    expect(judge(body, [a], r, [confirmOf(b, created + MIN)]).outcome).toBe("passed");
  });
});

describe("the terminal dry run (second_path: terminal)", () => {
  it("names the terminal on the review, takes the pasted signature, and passes only with it", async () => {
    const w = await world({ terminal: true });
    const id = await planned(w, { ...CRITICAL, terminal_required: true });
    const review = (await w.h.get(ALICE, `/defend/p/${id}`)).body;
    expect(review).toContain(DRILL_PATH_WORDS.terminal);
    const { hash, body } = await drilled(w, { ...CRITICAL, terminal_required: true });
    const shared = (await w.h.get(BOB, `/defend/r/${act12(hash)}`)).body;
    expect(shared).toContain('name="sshsig"');
    if (w.b === null) throw new Error("two approvers");
    // The fold currently enrols only passkeys. Supply a real terminal credential at the roster boundary
    // for this drill, keeping the console's ownership, signature and conditional write checks in the path.
    const state = await w.h.deps.authority?.fold();
    if (!state) throw new Error("no fold");
    const base = authority.rosterOf(state, new Map());
    const a = actKey(w.a, base);
    const t = terminalKey(K2, { credential_id: w.b.credential_id }, `ssh:wardensec-${base.instance_id}`);
    const r = { ...base, keepers: [keeper(K1, [a]), keeper(K2, [t])] };
    const sig = signAct(t, canon(body));
    const sshsig = String(sig.sshsig).trim();
    vi.spyOn(authority, "rosterOf").mockReturnValueOnce(r);
    const ok = await w.h.post(
      BOB,
      `/defend/r/${act12(hash)}/paste`,
      { sshsig, credential: t.cred.credential_id },
      pasteFormId(act12(hash)),
    );
    expect(ok.status, ok.body).toBe(200);
    expect(await text(w.h, `console/defend/sigs/${hash}/${t.cred.credential_id}.json`)).toBe(canon({ ...sig, sshsig }));
    // The verifier: a passkey alone waits; a terminal signature by the second keeper passes the drill.
    expect(judge(body, [a], r).outcome).toBe("pending_quorum");
    expect(judge(body, [a, t], r).outcome).toBe("passed");
    const mail = pagerMail({ kind: "accepted", body_c14n: canon(body) }, { console_origin: "https://c.example.com" });
    expect(mail.text.split("\n")[0]).toBe("TEST RUN");
  });
});

describe("one dry run per approver (the install dry runs)", () => {
  it("A17's dry run step names one dry run per approver through the path the policy names", () => {
    expect(drillPath(undefined)).toBe("mail");
    expect(drillPath("terminal")).toBe("terminal");
    expect(drillPath("anything")).toBe("mail");
    const lines = installDrillLines([K1, K2, K1], "mail");
    expect(lines).toHaveLength(2);
    expect(lines[0]).toContain(K1);
    for (const l of lines) {
      expect(l).toContain(DRILL_PATH_WORDS.mail);
      expect(l).toContain("No hold or changes.");
      expect(l).toContain("TEST RUN");
    }
    expect(installDrillLines([K1], "terminal")[0]).toContain(DRILL_PATH_WORDS.terminal);
    expect(installDrillLines([], "mail")).toEqual([]);
  });

  it("counts an approver's earliest passed dry run, and only for the approvers who signed it", () => {
    const rows = drillTally(
      [K1, K2],
      [
        { act12: "bbbbbbbbbbbb", at_ms: 2000, keepers: [K1] },
        { act12: "aaaaaaaaaaaa", at_ms: 1000, keepers: [K1] },
      ],
    );
    expect(rows).toEqual([
      { keeper_id: K1, drilled: { act12: "aaaaaaaaaaaa", at_ms: 1000 } },
      { keeper_id: K2, drilled: null },
    ]);
  });

  it("/defend shows each approver's dry run from the verifier's drill_passed verdicts, never from a request alone", async () => {
    const w = await world();
    const before = (await w.h.get(ALICE, "/defend")).body;
    expect(before).toContain("Practice runs");
    expect(before).toContain("the four words from the Warden email");
    expect(before.match(/: not yet\./g)).toHaveLength(2);
    // Keepers by name, never by id.
    expect(before).not.toMatch(/\bk_[0-9A-HJKMNP-TV-Z]{26}\b/);
    const { hash } = await drilled(w);
    // Filed but not judged: still not drilled.
    expect((await w.h.get(ALICE, "/defend")).body.match(/: not yet\./g)).toHaveLength(2);
    const at = w.h.clock.now.getTime() + MIN;
    await put(w.h, `defend/verdicts/${hash}.json`, {
      v: 1,
      act_hash: hash,
      verdict: "drill_passed",
      at: new Date(at).toISOString().replace(/\.\d{3}Z$/, "Z"),
    });
    const after = (await w.h.get(ALICE, "/defend")).body;
    expect(after.match(/: not yet\./g)).toHaveLength(1);
    expect(after).toContain(`/defend/a/${act12(hash)}`);
    expect(after).toContain("You: done");
  });

  it("a refused dry run does not count", async () => {
    const w = await world();
    const { hash } = await drilled(w);
    await put(w.h, `defend/verdicts/${hash}.json`, {
      v: 1,
      act_hash: hash,
      verdict: "refused",
      why: "expired",
      at: new Date(w.h.clock.now.getTime() + MIN).toISOString().replace(/\.\d{3}Z$/, "Z"),
    });
    expect((await w.h.get(ALICE, "/defend")).body.match(/: not yet\./g)).toHaveLength(2);
  });

  it("registers the dry run route with its intent", () => {
    expect(DEFEND_ROUTES.some((r) => r.method === "POST" && String(r.pattern).includes("drill"))).toBe(true);
  });
});
