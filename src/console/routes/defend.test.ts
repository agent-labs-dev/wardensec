import { createHash, sign as cryptoSign, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { FLOORS } from "../../authority/kernel/classes.js";
import { A17_READBACK_TAG, a17ReadbackRecord } from "../../authority/kernel/genesiscarry.js";
import { DEFEND_OFF } from "../../authority/kernel/kinds/defend.js";
import { SEAL_WORDS } from "../../authority/kernel/seal.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { FoldClock } from "../../authority/time.js";
import { TRAIL_BUCKET } from "../../collectors/aws/__fixtures__/s3.js";
import {
  actBodyText,
  CONTAIN_OPTIONS,
  type ContainFacts,
  containOptions,
  draftPlanRequest,
  NOTE_TEMPLATES,
  offersContain,
  signedPlanText,
} from "../../defend/contain.js";
import { displayWords } from "../../defend/display-words.js";
import { ENDING_MIN_MS } from "../../defend/ending.js";
import { CONTRACT as DEFEND_CONTRACT } from "../../defend/obs.contract.js";
import { planWords } from "../../defend/plan-words.js";
import { ACTION_WORDS, REFUSAL_WORDS } from "../../defend/words.js";
import { RUN_ID } from "../../model/__fixtures__/samples.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import { sha256Hex } from "../../model/index.js";
import { stateKeys, statePrefix } from "../../model/manifest.js";
import { CaseNoticeIntent } from "../../notify/case-outbox-shapes.js";
import { baseDraft, ulid } from "../../obs/__fixtures__/telemetry.js";
import { buildTelemetry } from "../../obs/telemetry.js";
import {
  armour,
  encodeSshsig,
  publicKeyBlob,
  SK_ED25519,
  signatureBlob,
  signedData,
  skSignedData,
} from "../../release/sshsig.js";
import { escHtml as escapeHtml } from "../../render/dashboard.js";
import { RULES } from "../../rules/index.js";
import { CLUSTER, HOME_REGION, HUB, makeOfflineEstate, PLANT } from "../../run/__fixtures__/estate.js";
import { attackedEstate, LIVE_INSTANCE, type LiveRunOptions, liveRun } from "../../run/__fixtures__/live-runs.js";
import { ENTRY_ARN, targetScan } from "../../run/__fixtures__/scan-targets.js";
import { compositionOf } from "../../run/composition.js";
import { withCasesOf } from "../../run/live-snapshot.js";
import { type CaseRecord, casesOf, setCases } from "../../run/steps/common.js";
import { fillPostForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import {
  ACCOUNT,
  b64u,
  DAY,
  HOUR,
  type Key,
  Ledger,
  MIN,
  newKey,
  ORIGIN,
  RP_ID,
  sha,
  UP,
  UV,
} from "../../testing/authority-ledger.js";
import { ledgerSources } from "../../testing/authority-run.js";
import { estate, foldNow, K1, K2, planSig, removalInForceFold, SIGNED_LIMITS } from "../../testing/defend-authority.js";
import { defendTestLicense } from "../../testing/license-keys.js";
import { DEFEND_ACTION_IDS, LISTENER_POLICIES } from "../../verifier/actions/table.js";
import {
  ACT_TAG,
  act12,
  actHash,
  actSeal,
  CONFIRM_TAG,
  challengeOf,
  confirmHash,
  signedMessage,
  taggedHash,
} from "../../verifier/challenge.js";
import { confirmRequestKey } from "../../verifier/confirm.js";
import { HEARTBEAT_REL, heartbeatBytes } from "../../verifier/heartbeat.js";
import { BUILT_ACTS } from "../../verifier/judge/actor-acts.js";
import { SSHSIG_NAMESPACE } from "../../verifier/judge/quorum.js";
import { parseActRequest, parseStored, readActBody, readConfirm, readPlanRequest } from "../../verifier/parse.js";
import { signedPlanKey } from "../../verifier/plan/at-rest.js";
import { planHash, planLabel, planSeal } from "../../verifier/plan/challenge.js";
import { currentPlanBytes, currentPlanKey } from "../../verifier/plan/rebuild.js";
import { parsePlan } from "../../verifier/plan/records.js";
import { firingAct } from "../../verifier/standing/firing-act.js";
import { actBody } from "../../verifier/testing/judge.js";
import { probeKey } from "../../verifier/tick.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, BOB, consoleHarness, type Harness, HIGH, NOKEY, SIGN_HOST, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { DEFEND_FORM_FIELD, defendForm } from "../authority/defend-forms.js";
import { observedDefend, readDefendHeartbeat } from "../defend-deployment.js";
import { estate as estateText, type LiveSnapshot, type PreviewView, readSnapshot, say } from "../model/cases.js";
import { DEFEND_TILE_STATES, ENDING_SOON_MS } from "../pages/defend.js";
import { timeWords } from "../pages/settings/row.js";
import { LISTENER_POLICY_PATH, LISTENER_POLICY_REQUEST } from "../plan/listener-policy.js";
import { consoleReaders } from "../readers.js";
import type { RawResponse } from "../server.js";
import { POD_REFUSED_WORDS } from "../words/case-response.js";
import { ROLLING_WORDS } from "../words/contain.js";
import { DEFEND_ACCESS_WORDS as AW } from "../words/defend-access.js";
import { ACT_STATE_WORDS, ACT_TIMELINE_WORDS, CONTAIN_PANEL_WORDS, DEFEND_PAGE_WORDS } from "../words/defend-page.js";
import { DEFEND_CHOSEN_WORDS } from "../words/defend-setup.js";
import { ORDERS_CARD_WORDS } from "../words/proactive.js";
import { DEFEND_WORDS, WATCHING_WORDS } from "../words/settings.js";
import { dateTimeWords } from "../words/when.js";
import {
  actFormId,
  confirmFormId,
  DEFEND_ROUTES,
  hourOf,
  pasteFormId,
  planFormId,
  planKeys,
  renewFormId,
  signFormId,
  UNDO_ALL_FORM,
  undoFormId,
} from "./defend.js";
import { ROUTES } from "./index.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// (steps 1 to 4): the Contain panel, its bundles, the plan request, the review, the hand-off to the signer and the
// signer's return. The verifier is played by a test that answers the request with a plan built from the recorded act
// vector; the signer by a test that posts the reply the signing page posts.

type Obj = { readonly [key: string]: Json };

/** Each page that reads the standing orders and the pause, at `now`: its status and the state it shows. */
async function shownAt(h: Harness, now: number) {
  h.clock.now = new Date(now);
  const out: Record<string, readonly [number, string | undefined]> = {};
  for (const path of ["/settings", "/settings?tab=defend", "/defend", "/defend/orders", "/install/reference/version"]) {
    const { status, body } = await h.get(ALICE, path);
    out[path] = [status, /data-shell-state="([^"]+)"/.exec(body)?.[1]];
  }
  return out;
}

/** A clock reading is almost never a whole second. The pages answer as they do at the second it falls in. */
async function sameWithinTheSecond(h: Harness, now: number) {
  const whole = await shownAt(h, now);
  expect(Object.values(whole).map(([status]) => status)).toEqual([200, 200, 200, 200, 200]);
  expect(whole["/install/reference/version"]?.[1]).toMatch(/^(?!unknown$)\w+$/);
  expect(await shownAt(h, now + 437)).toEqual(whole);
}

/** A drafted request's text, or null when the draft was refused. */
const textOf = (d: ReturnType<typeof draftPlanRequest>): string | null => (d.ok ? d.text : null);

const TITLE = "Instance-role credentials used away from their instance";
const FP = fingerprintFor("V-017a", 1, ["e_00000000000000a1"]);
const F: Finding = { ...HIGH, finding_id: findingIdFor(FP), fingerprint: FP, rule_id: "V-017a", title: TITLE };
const FID = F.finding_id;
const PATH = `/${FID}`;

const ROLE_ARN = "arn:aws:iam::444455556666:role/ci-deployer";
const ROLE: Obj = {
  cloud: "aws",
  account: "444455556666",
  region: "global",
  type: "iam.role",
  arn: ROLE_ARN,
  unique_id: "AROAEXAMPLEROLEID0001",
};
const INSTANCE_T: Obj = {
  cloud: "aws",
  account: "444455556666",
  region: "eu-central-1",
  type: "ec2.instance",
  arn: "arn:aws:ec2:eu-central-1:444455556666:instance/i-0123456789abcdef0",
  instance_id: "i-0123456789abcdef0",
};
const ENTRY: Obj = {
  cloud: "aws",
  account: "444455556666",
  region: "eu-central-1",
  type: "eks.access_entry",
  arn: "arn:aws:eks:eu-central-1:444455556666:access-entry/prod/role/444455556666/ci-deployer/0a1b2c3d",
  cluster: "prod",
  principal_arn: ROLE_ARN,
};
// An ARN with a look-alike character: the verifier's parser refuses it, so it is no target and never offered.
const HOSTILE: Obj = { ...ROLE, arn: "arn:aws:iam::444455556666:role/ci-dep\u0435loyer" };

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
  targets: [HOSTILE, ROLE, INSTANCE_T, ENTRY],
};

interface World {
  h: Harness;
  L: Ledger;
  a: Key;
  b: Key | null;
}

async function world(o: { solo?: boolean; facts?: ContainFacts | null; board?: (f: Obj) => Obj } = {}): Promise<World> {
  const { L, a, b } = estate(o.solo === true);
  const h = await consoleHarness([F]);
  if (o.board !== undefined) {
    const cur = await h.state.getDashboardCurrent();
    const input = cur?.input;
    if (input === undefined) throw new Error("no board");
    await h.state.putDashboardInput(RUN_ID, {
      ...input,
      findings: input.findings.map((f) => o.board?.(f as unknown as Obj) as unknown as typeof f),
    });
  }
  h.deps.authority = {
    fold: () => Promise.resolve(foldNow(L)),
    invoke: () => Promise.reject(new Error("no ledger writer here")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : identity.email === BOB && b !== null ? K2 : null),
    outcomes: new SignOutcomes(),
  };
  const facts = o.facts === undefined ? FACTS : o.facts;
  h.deps.defend = { facts: (fid) => Promise.resolve(fid === FID ? facts : null) };
  return { h, L, a, b };
}

const key = (h: Harness, rel: string) => `${statePrefix(h.state.scope)}/${rel}`;
const text = async (h: Harness, rel: string) => {
  const bytes = await h.state.getBytes(key(h, rel));
  return bytes === null ? null : Buffer.from(bytes).toString("utf8");
};
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

function planIdOf(res: RawResponse): string {
  expect(res.status).toBe(303);
  const m = /^\/defend\/p\/([0-9A-HJKMNP-TV-Z]{26})$/.exec(String(res.headers.location ?? ""));
  if (m === null) throw new Error("no plan location");
  return m[1] ?? "";
}

const requestKey = (id: string, at: Date) => `console/defend/plans/${hourOf(at.getTime())}/${id}.json`;

function ask(w: World, option: string, email = ALICE): Promise<RawResponse> {
  return w.h.post(email, `${PATH}/defend/plan`, { option }, planFormId(FID));
}

// The verifier's answer: the vector's binding and info for each requested item, bound to this request's bytes.
async function answer(w: World, id: string, over: Record<string, Json> = {}): Promise<Obj> {
  const req = await text(w.h, requestKey(id, w.h.clock.now));
  if (req === null) throw new Error("no request");
  const r = JSON.parse(req) as Obj;
  const vec = (actBody().plan as Obj).items as Obj[];
  const base = vec[0] as Obj;
  const plan: Obj = {
    ...(actBody().plan as Obj),
    plan_id: id,
    request_sha256: sha256(req),
    items: (r.items as Obj[]).map(
      (it): Json => ({
        ...base,
        action: it.action ?? null,
        target: it.target ?? null,
        time_box_s: it.time_box_s ?? null,
      }),
    ),
    ...over,
  };
  await w.h.state.putBytesConditional(
    key(w.h, `defend/plans/${id}.json`),
    Buffer.from(canon(plan), "utf8"),
    "application/json",
    { ifNoneMatch: true },
  );
  return plan;
}

const CRITICAL = { class: "critical", quorum: 2, terminal_required: false };

function signerLink(res: RawResponse): {
  v: number;
  body: string;
  facts: Obj;
  credentials: Obj[];
  return: string;
  intent: string;
} {
  const m = new RegExp(`href="https://${SIGN_HOST.replace(/\./g, "\\.")}/warrant#([A-Za-z0-9_-]+)"`).exec(res.body);
  if (m === null) throw new Error("no signer link");
  return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8"));
}

function webauthnSig(
  key: Key,
  tag: typeof ACT_TAG | typeof CONFIRM_TAG,
  body: string,
  o: { credential_id?: string; counter?: number } = {},
): Obj {
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(o.counter ?? key.counter + 1000, 0);
  const auth = Buffer.concat([sha(RP_ID), Buffer.from([UP | UV]), counter]);
  const challenge = challengeOf(taggedHash(tag, body));
  const client = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin: ORIGIN }));
  return {
    kind: "webauthn",
    credential_id: o.credential_id ?? key.credential_id,
    authenticator_data: b64u(auth),
    client_data_json: b64u(client),
    signature: b64u(cryptoSign("sha256", Buffer.concat([auth, sha(client)]), key.priv)),
  };
}

function dummySig(credential_id: string): Obj {
  return {
    kind: "webauthn",
    credential_id,
    authenticator_data: "A".repeat(64),
    client_data_json: "B".repeat(96),
    signature: "C".repeat(96),
  };
}

function reply(body: string, key: Key, sig: Obj = webauthnSig(key, ACT_TAG, body)): string {
  return canon({ v: 1, body_c14n: body, sigs: [sig] });
}

async function planned(w: World, over: Record<string, Json> = {}, option = "contain_role.0"): Promise<string> {
  const id = planIdOf(await ask(w, option));
  await answer(w, id, over);
  return id;
}

async function signed(w: World, id: string, email = ALICE) {
  const res = await w.h.post(email, `/defend/p/${id}/sign`, {}, signFormId(id));
  expect(res.status, res.body).toBe(200);
  return { res, link: signerLink(res) };
}

describe("the Contain table (defend 3.20 step 1)", () => {
  it("names only real rule titles, catalog actions and rules with a note template", () => {
    for (const [k, rows] of Object.entries(CONTAIN_OPTIONS)) {
      const [rule, title] = k.split("::");
      const r = RULES.find((x) => x.id === rule);
      expect(r, k).toBeDefined();
      expect([r?.title, ...(r?.titles ?? [])], k).toContain(title);
      for (const row of rows) expect(DEFEND_ACTION_IDS, k).toContain(row.action);
      const note = NOTE_TEMPLATES[rule ?? ""];
      expect(note, k).toBeDefined();
      expect((note ?? "").length).toBeLessThanOrEqual(200);
      expect(note).not.toMatch(/[\r\n]/);
    }
  });

  it("offers only acts a hand executes, so no approver picks a step that stops at 'no hand for this call'", () => {
    const rows = Object.values(CONTAIN_OPTIONS).flat();
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) expect(BUILT_ACTS.has(row.action), row.action).toBe(true);
    expect(rows.map((r) => r.action)).toContain("aws.eks.access_entry.suspend");
    expect(CONTAIN_OPTIONS["V-012::Access entry created or widened"]?.map((r) => r.action)).toEqual([
      "aws.eks.access_entry.suspend",
    ]);
    const key = "V-012::Access entry created or widened outside the deployer identity";
    expect(Object.hasOwn(CONTAIN_OPTIONS, key)).toBe(false);
    expect(offersContain("V-012", "Access entry created or widened outside the deployer identity", "eks")).toBe(true);
  });

  it("offers each row once per pinned target, with its bundle, and drops a target the parser refuses", () => {
    const opts = containOptions(FACTS, "eks");
    expect(opts.map((o) => o.key)).toEqual(["contain_role.0", "isolate_instance.1"]);
    const [role, iso] = opts;
    expect(role?.items.map((i) => i.action)).toEqual(["aws.iam.role.quarantine", "aws.eks.access_entry.suspend"]);
    expect(role?.items[1]?.target).toEqual(ENTRY);
    expect(iso?.items.map((i) => i.action)).toEqual([
      "aws.ec2.instance.isolate",
      "aws.iam.role.quarantine",
      "aws.eks.access_entry.suspend",
    ]);
    expect(iso?.items.map((i) => i.time_box_s)).toEqual([3600, 3600, 3600]);
    expect(JSON.stringify(opts)).not.toContain("\u0435");
    expect(containOptions({ ...FACTS, title: "Some other title" }, "eks")).toEqual([]);
  });

  it("builds a request and a body the verifier's parsers accept, the note always the rule's template", () => {
    const option = containOptions(FACTS, "eks")[0];
    if (option === undefined) throw new Error("no option");
    const req = textOf(
      draftPlanRequest({
        hosting: "eks",
        instance_id: "wardensec",
        created_ms: Date.UTC(2026, 9, 9, 12, 0, 0, 750),
        actor_sub: "sub-a",
        facts: FACTS,
        option,
      }),
    );
    expect(req).not.toBeNull();
    const parsed = parseStored(req ?? "", readPlanRequest, "request");
    expect(parsed.ok).toBe(true);
    const ev = (JSON.parse(req ?? "{}") as Obj).evidence as Obj;
    expect(ev.subjects).toEqual([ROLE_ARN, "AROAEXAMPLEROLEID0001", ENTRY.arn]);
    const plan = actBody().plan as Obj;
    const nonce = new Uint8Array(16).fill(7);
    const at = Date.UTC(2026, 9, 9, 12, 0, 30);
    const body = actBodyText({
      instance_id: "prod",
      hub_account_id: "111122223333",
      created_ms: at,
      plan,
      evidence: ev,
      nonce,
    });
    expect(parseStored(body ?? "", readActBody, "body").ok).toBe(true);
    const b = JSON.parse(body ?? "{}") as Obj;
    expect(b.note).toBe(NOTE_TEMPLATES["V-017a"]);
    expect(b.not_after).toBe("2026-10-09T12:15:30Z");
    const crit = actBodyText({
      instance_id: "prod",
      hub_account_id: "111122223333",
      created_ms: at,
      plan: { ...plan, ...CRITICAL },
      evidence: ev,
      nonce,
    });
    expect((JSON.parse(crit ?? "{}") as Obj).not_after).toBe("2026-10-09T13:00:30Z");
    expect(
      actBodyText({
        instance_id: "prod",
        hub_account_id: "111122223333",
        created_ms: at,
        plan: { ...plan, refusal: "not_allowed" },
        evidence: ev,
        nonce,
      }),
    ).toBeNull();
    // An undo or a renewal: the approver's statement is the note, and the body names the act it undoes or renews.
    const statement = { kind: "keeper_statement", statement: "The incident is over." };
    const ref = "7".repeat(64);
    const undo = actBodyText({
      instance_id: "prod",
      hub_account_id: "111122223333",
      created_ms: at,
      plan: { ...plan, ...CRITICAL, intent: "revert" },
      evidence: statement,
      nonce,
      act_ref: ref,
    });
    expect(parseStored(undo ?? "", readActBody, "body").ok).toBe(true);
    expect(JSON.parse(undo ?? "{}")).toMatchObject({ intent: "revert", act_ref: ref, note: "The incident is over." });
    const renew = { plan: { ...plan, intent: "renew" }, evidence: statement, nonce, created_ms: at };
    const base = { instance_id: "prod", hub_account_id: "111122223333" };
    expect(JSON.parse(actBodyText({ ...base, ...renew, act_ref: ref }) ?? "{}")).toMatchObject({ intent: "renew" });
    // Without the act it names, or without a statement, nothing is drafted.
    expect(actBodyText({ ...base, ...renew })).toBeNull();
    expect(actBodyText({ ...base, ...renew, act_ref: ref, evidence: { kind: "keeper_statement" } })).toBeNull();
  });
});

describe("the Contain panel on the finding page", () => {
  it("shows an approver each option, its class and default box, and one form each", async () => {
    const w = await world();
    const res = await w.h.get(ALICE, PATH);
    expect(res.status).toBe(200);
    expect(res.body).toContain('id="contain"');
    expect(res.body).toContain(ACTION_WORDS["aws.iam.role.quarantine"].name);
    expect(res.body).toContain(ACTION_WORDS["aws.ec2.instance.isolate"].name);
    expect(res.body).toContain(ACTION_WORDS["aws.eks.access_entry.suspend"].name);
    expect(res.body).toContain("Ends by itself after 1 hour.");
    expect(res.body).toContain("Class: standard");
    expect(res.body.match(/action="\/f\/[^"]+\/defend\/plan"/g)).toHaveLength(2);
  });

  it("without a case: 'Plan this one action' is the primary button and says what it waits for", async () => {
    const w = await world();
    const body = (await w.h.get(ALICE, PATH)).body;
    expect(body).not.toContain("#response");
    expect(body).toContain('<button class="button primary" type="submit">Plan this one action</button>');
    expect(body).toContain("After you sign, it waits for another approver to confirm.");
    const solo = await world({ solo: true });
    const hold = FLOORS.holds["defend.act.solo_keeper"].hold_s / 60;
    expect((await solo.h.get(ALICE, PATH)).body).toContain(
      `After you sign, it waits for the four words from the Warden email, then ${hold} minutes, because you are the only approver.`,
    );
  });

  it("with an open case: the primary button opens the case's response plan, and the single action is secondary", async () => {
    const w = await world({ solo: true });
    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("attack", { wall: () => wall });
    wall = sc.clock.start + 200_000;
    const snap = structuredClone(await sc.snapshot());
    const c = snap.cases[0];
    if (c === undefined) throw new Error("no case in the fixture");
    snap.cases = [{ ...c, status: "active_attack", findings: [FID as never] }, ...snap.cases.slice(1)];
    w.h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.resolve(snap) };
    const body = (await w.h.get(ALICE, PATH)).body;
    expect(body).toContain(
      `<a class="button primary" href="/c/${c.case_id}#response">Open the case&#39;s response plan</a>`,
    );
    expect(body).toContain('<button class="button" type="submit">Plan this one action</button>');
    expect(body).not.toContain('<button class="button primary" type="submit">Plan this one action</button>');
    expect(body).toContain("the four words from the Warden email, then");
    expect(body.indexOf("#response")).toBeLessThan(body.indexOf("/defend/plan"));
  });

  it("with an open case that has nothing to suggest: never points to a plan the case does not have", async () => {
    const w = await world({ solo: true });
    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("suspected", { wall: () => wall });
    wall = sc.clock.start + 200_000;
    const snap = structuredClone(await sc.snapshot());
    const c = snap.cases[0];
    if (c === undefined) throw new Error("no case in the fixture");
    const none = { state: "nothing_to_suggest" as const, contain_plan_id: null, secure_plan_id: null };
    snap.cases = [
      { ...c, status: "suspected", findings: [FID as never], response: { ...c.response, ...none } },
      ...snap.cases.slice(1),
    ];
    w.h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.resolve(snap) };
    const body = (await w.h.get(ALICE, PATH)).body;
    expect(body).not.toContain("Open the case&#39;s response plan");
    expect(body).not.toContain(`/c/${c.case_id}#response`);
    expect(body).toContain(escapeHtml(CONTAIN_PANEL_WORDS.in_case_no_plan));
    expect(body).toContain('<button class="button primary" type="submit">Plan this one action</button>');
  });

  it("shows no form to an operator who is no approver, and nothing to a viewer form-wise", async () => {
    const w = await world();
    const nokey = await w.h.get(NOKEY, PATH);
    expect(nokey.body).toContain('id="contain"');
    expect(nokey.body).toContain("Only an approver can ask for a plan.");
    expect(nokey.body).not.toContain("/defend/plan");
    const viewer = await w.h.get(VIEWER, PATH);
    expect(viewer.body).not.toContain("/defend/plan");
  });

  it("is absent with no reader, and says so when the finding's records cannot be read", async () => {
    const w = await world();
    delete w.h.deps.defend;
    expect((await w.h.get(ALICE, PATH)).body).not.toContain('id="contain"');
    const unread = await world({ facts: null });
    const res = await unread.h.get(ALICE, PATH);
    expect(res.body).toContain("could not be read, so no containment is offered");
    expect(res.body).not.toContain("/defend/plan");
  });
});

// the run names a role or user by ARN alone; the panel offers it, and the request the verifier reads in request mode
// carries it, with the unique id left to the verifier's own reads.
describe("the Contain panel over the run's own targets", () => {
  const BY_ARN: Obj = { cloud: "aws", account: "444455556666", region: "global", type: "iam.role", arn: ROLE_ARN };

  it("offers an option for a fixture finding whose role the run named by ARN, and files a request the verifier reads", async () => {
    const facts: ContainFacts = { ...FACTS, targets: [BY_ARN] };
    const options = containOptions(facts, "eks");
    expect(options.map((o) => o.items[0]?.action)).toContain("aws.iam.role.quarantine");
    const option = options.find((o) => o.items[0]?.action === "aws.iam.role.quarantine");
    const req = textOf(
      draftPlanRequest({
        hosting: "eks",
        instance_id: "wd",
        created_ms: 0,
        actor_sub: "sub-1",
        facts,
        option: option as never,
      }),
    );
    expect(req).not.toBeNull();
    expect(() => readPlanRequest(JSON.parse(req as string) as Json)).not.toThrow();
    const w = await world({ facts });
    const res = await w.h.get(ALICE, PATH);
    expect(res.body).toContain(ACTION_WORDS["aws.iam.role.quarantine"].name);
    expect(res.body.match(/action="\/f\/[^"]+\/defend\/plan"/g)?.length ?? 0).toBeGreaterThan(0);
  });
});

async function responseHarness(snap: LiveSnapshot, license: "watch" | "defend" | "unread" = "watch") {
  const h = await consoleHarness([]);
  h.clock.now = new Date(snap.at);
  h.deps.live = {
    version: () => Promise.resolve(snap.version),
    snapshot: () => Promise.resolve(snap),
  };
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  // An unread licence changes only the licence: Defend stays deployed, so the case keeps its recorded response.
  const state = foldNow(
    license === "watch" ? L : estate(false, {}, [], { startedAt: h.clock.now.getTime() - 14 * DAY }).L,
  );
  h.deps.authority = {
    fold: () => Promise.resolve(state),
    invoke: () => Promise.reject(new Error("no ledger writer here")),
    keeperOf: ({ email }) => (email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
  } as Harness["deps"]["authority"];
  h.deps.license = () =>
    license === "unread"
      ? Promise.reject(new Error("licence unavailable"))
      : Promise.resolve({ status: state.license, now: { early: 0, late: 0 } });
  const observed = h.clock.now.getTime();
  const active = state.defend.on;
  h.deps.defendDeployment = async () => ({
    stacks: active === null ? "absent" : "confirmed",
    at_ms: observed,
    record: active === null ? state.defend.off_by : (active.by ?? state.install?.genesis_hash ?? null),
    since_ms: active === null ? null : observed - 60_000,
    release: "1.0.0",
  });
  if (active !== null) {
    h.deps.deploymentEvidence = async () => "settled";
    const path = key(h, HEARTBEAT_REL);
    await h.state.putBytesConditional(path, heartbeatBytes("1.0.0"), "application/json", { ifNoneMatch: true });
    h.bucket.lastModified.set(path, observed);
    const reading = await observedDefend(
      state,
      await h.deps.defendDeployment(),
      (rel) => readDefendHeartbeat(h.state, rel),
      observed,
      h.deps.deploymentEvidence,
    );
    expect(reading.kind, reading.words).toBe("active");
  }
  return h;
}

function caseNoticeOf(snap: LiveSnapshot, intent: CaseNoticeIntent) {
  const candidate = intent.candidates.find((c) => c.kind === "under_attack");
  if (candidate === undefined) throw new Error("attack notice missing");
  const kase = snap.cases.find((c) => c.case_id === candidate.case_id);
  if (kase === undefined) throw new Error("attack case missing");
  return { kase, mail: candidate.draft.lines.join(" ") };
}

function snapshotOf(raw: unknown) {
  const read = readSnapshot(raw);
  if (!read.ok) throw new Error(`snapshot refused at ${read.path}`);
  return read.value;
}

function expectResponse(body: string, expected: string) {
  const response = [...body.matchAll(/data-case-field="response"><span>([^<]*)<\/span>/g)];
  expect(response.map((match) => match[1])).toEqual([escapeHtml(expected)]);
  expect(body).not.toContain("Watch only");
}

const reviewLink = /href="\/defend\/plans\/[^"]+\/sign"/;
const affectedRecord = (cases: ReturnType<typeof casesOf>) => {
  const notice = cases?.notices.find((n) => n.kind === "under_attack");
  const r = cases?.cases.find((c) => c.case.case_id === notice?.case_id);
  if (r === undefined) throw new Error("no active attack to exercise");
  return r;
};

describe("the locked Defend preview on a free install", () => {
  async function free(options?: Pick<LiveRunOptions, "around">) {
    const { estate: e, attacked } = await attackedEstate(options);
    const snap = snapshotOf(e.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
    const intent = CaseNoticeIntent.parse(e.bucket.getJson(stateKeys.caseNoticeIntent(LIVE_INSTANCE, attacked.run_id)));
    return { snap, intent };
  }

  it("shows the real scanner preview and offers Defend access without a signing link", async () => {
    const { snap, intent } = await free();
    const h = await responseHarness(snap);
    const { kase } = caseNoticeOf(snap, intent);
    const puts = h.bucket.puts.size;
    const page = await h.get(ALICE, `/c/${kase.case_id}`);
    expect(page.status).toBe(200);
    expect(page.body).toContain(`data-defend-preview="${kase.case_id}"`);
    expect(page.body).toContain(escapeHtml("Defend checks this live before it acts."));
    expect(page.body).toContain(escapeHtml(AW.preview_dry));
    expect(page.body).toContain(escapeHtml(AW.request));
    expect(page.body.match(/class="button primary"/g)).toHaveLength(1);
    expect(page.body).toContain('href="#actors">Contain manually</a>');
    expect(page.body).not.toMatch(reviewLink);
    expect(h.bucket.puts.size).toBe(puts);
  }, 120_000);

  function watchWithParts(preceding: number, hasSteps = true) {
    return free({
      around: (stages) => ({
        ...stages,
        persist_post(ctx, artifacts) {
          const composition = compositionOf(artifacts);
          const result = casesOf(composition);
          if (result === null) throw new Error("cases missing");
          const r = affectedRecord(result);
          const step = result.previews?.get(r.case.case_id)?.[0]?.steps[0];
          if (step === undefined) throw new Error("scanner preview missing");
          const previews = new Map<string, readonly PreviewView[]>();
          const cases = [r, ...result.cases.filter((c) => c !== r)];
          const part = (case_id: string, index: number, parts: number, steps: number): PreviewView => ({
            case_id,
            part: index,
            parts,
            title: say`Contain these actors.`,
            signable: false,
            steps: Array.from({ length: steps }, (_, n) => ({
              ...step,
              n: n + 1,
              target: estateText(`actor-${index}-${n + 1}`),
            })),
          });
          previews.set(r.case.case_id, hasSteps ? [part(r.case.case_id, 1, 2, 2), part(r.case.case_id, 2, 2, 1)] : []);
          for (let i = 0; i < preceding; i++) {
            const case_id = (i + 1).toString(16).padStart(64, "0") as CaseRecord["case"]["case_id"];
            const kase = { ...r.case, case_id, severity: "critical" as const };
            cases.push({
              ...r,
              case: kase,
              case_sha256: sha256Hex(canon(kase as unknown as Json)),
              plan_request: null,
            });
            previews.set(case_id, [part(case_id, 1, 1, 1)]);
          }
          setCases(composition, { ...result, cases, previews });
          return stages.persist_post(ctx, artifacts);
        },
      }),
    });
  }

  // The scan time in the one human form the console and the mail use (src/console/words/when.ts).
  const scanClock = (at: string) => dateTimeWords(Date.parse(at));
  const previewProof =
    "Watch changed nothing. These actions have not been tested on your accounts, and recovery has not been verified.";

  it.each([
    { name: "complete", preceding: 0, hasSteps: true, actions: 3, count: "3 actions" },
    {
      name: "partial",
      preceding: 19,
      hasSteps: true,
      actions: 2,
      count: "2 actions shown, with more actions in the preview",
    },
    { name: "unavailable", preceding: 20, hasSteps: true, actions: 0, count: null },
    { name: "empty", preceding: 0, hasSteps: false, actions: 0, count: null },
  ])(
    "shows a $name preview consistently in the headline, panel, and sealed mail",
    async (v) => {
      const { snap, intent } = await watchWithParts(v.preceding, v.hasSteps);
      const { kase, mail } = caseNoticeOf(snap, intent);
      const at = scanClock(snap.at);
      const expected =
        v.count !== null
          ? `Watch preview from the scan at ${at}: ${v.count}. ${previewProof}`
          : v.hasSteps
            ? `Watch preview details from the scan at ${at} are unavailable because the lookup returned no usable preview. Open the case for the actors and evidence.`
            : `No containment preview is available for the scan at ${at}. The actors and evidence are in the case.`;
      const h = await responseHarness(snap);
      const page = await h.get(ALICE, `/c/${kase.case_id}`);
      expect(page.status).toBe(200);
      expectResponse(page.body, expected);
      expect(page.body.match(/data-preview-step="/g) ?? []).toHaveLength(v.actions);
      expect(page.body).not.toMatch(reviewLink);
      expect(mail).toContain(expected);
      expect(mail).not.toContain("review and sign");
      const defend = await h.get(ALICE, "/defend");
      const caseRows = defend.body.split(`/c/${kase.case_id}#response`);
      expect(caseRows).toHaveLength(v.actions === 0 ? 1 : 2);
      if (v.actions > 0) expect(caseRows[1]).toContain(escapeHtml(expected));

      if (v.name === "complete") {
        const licensed = await responseHarness(snap, "defend");
        const afterUpgrade = await licensed.get(ALICE, `/c/${kase.case_id}`);
        expectResponse(afterUpgrade.body, expected);
        expect(afterUpgrade.body).not.toMatch(reviewLink);
        expect(afterUpgrade.body).not.toContain(escapeHtml(AW.request));
      }
    },
    120_000,
  );

  it("retains the source scan when a later scan displaces an unchanged case's preview", async () => {
    const { snap, intent } = await watchWithParts(0);
    const { kase, mail } = caseNoticeOf(snap, intent);
    const capped = (await watchWithParts(20)).snap;
    const at = new Date(Date.parse(snap.at) + HOUR).toISOString();
    const later = {
      ...capped,
      at,
      cases: capped.cases
        .filter((c) => c.case_id !== kase.case_id)
        .map((c) => {
          const scan = c.response.scan;
          if (scan === undefined) throw new Error("missing scan source");
          return { ...c, response: { ...c.response, scan: { ...scan, at } } };
        }),
    };
    const merged = snapshotOf(withCasesOf(snap, later));
    expect(merged.previews).toHaveLength(20);
    const h = await responseHarness(merged);
    const page = await h.get(ALICE, `/c/${kase.case_id}`);
    const scan = scanClock(snap.at);
    expectResponse(
      page.body,
      `Watch preview details from the scan at ${scan} are unavailable because the lookup returned no usable preview. Open the case for the actors and evidence.`,
    );
    expect(page.body).not.toMatch(reviewLink);
    expect(mail).toContain(`Watch preview from the scan at ${scan}: 3 actions. ${previewProof}`);
  }, 120_000);

  it("reads old snapshots with preview rows without inventing the scan time", async () => {
    const { snap, intent } = await watchWithParts(0);
    const { kase } = caseNoticeOf(snap, intent);
    const old = snapshotOf({
      ...snap,
      cases: snap.cases.map(({ response: { scan: _, ...response }, ...c }) => ({ ...c, response })),
    });
    const h = await responseHarness(old, "defend");
    const page = await h.get(ALICE, `/c/${kase.case_id}`);
    expectResponse(page.body, `Watch preview from this scan (time not recorded): 3 actions. ${previewProof}`);
    const noRows = await responseHarness(snapshotOf({ ...old, previews: undefined }));
    expectResponse(
      (await noRows.get(ALICE, `/c/${kase.case_id}`)).body,
      "No response details were recorded for this scan.",
    );
  }, 120_000);
});

describe("Defend case response at notice sealing", () => {
  it.each([
    { state: "preparing", sentence: "Defend is preparing a response plan.", canSign: false },
    { state: "none", sentence: "No response plan was recorded for this scan.", canSign: false },
    { state: "unread plan", sentence: "Defend is preparing a response plan.", canSign: false },
    { state: "signed", sentence: "Defend recorded a response plan for this case.", canSign: false },
    {
      state: "waiting",
      sentence: "Defend has a verified plan with 5 steps waiting for an approver to review and sign in the case.",
      canSign: true,
    },
  ])(
    "shows $state in the headline, panel, and sealed mail",
    async ({ state, sentence, canSign }) => {
      const e = makeOfflineEstate();
      const instance = "aaaaaaab";
      const L = new Ledger(HUB, instance);
      L.t = e.clock.now() - 2 * DAY;
      const key = newKey(K1);
      const genesis = L.genesis([key], undefined, {
        license: defendTestLicense(HUB, L.t - DAY),
        defend: {
          classes: ["identity", "contain"],
          scope: { accounts: [HUB], clusters: [] },
          hold: [{ account_id: HUB, mode: "account" }],
          release_keyset_sha256: "9".repeat(64),
          settings: { limits: { ...SIGNED_LIMITS }, protected_add: [] },
        },
      });
      const sources = ledgerSources(L);
      const deps = {
        authority: () => (signal: AbortSignal) => {
          const ports = sources(signal);
          return {
            ...ports,
            tags: {
              roleTags: async () => ({
                ...(await ports.tags.roleTags()),
                [A17_READBACK_TAG]: a17ReadbackRecord(genesis.hash) as string,
              }),
            },
          };
        },
        authorityClock: () => new FoldClock({ wall: () => e.clock.now(), mono: () => 0 }),
      };
      await liveRun(e, 1, { instance, deps });
      e.clock.advance(HOUR);
      e.scenario.plants = true;
      e.scenario.planted_at = e.clock.iso(-HOUR / 2);
      const attacked = await liveRun(e, 2, {
        instance,
        deps,
        again: true,
        around: (stages) => ({
          ...stages,
          async persist_post(ctx, artifacts) {
            const composition = compositionOf(artifacts);
            const result = casesOf(composition);
            if (result === null || composition.store === null) throw new Error("case or store missing");
            const r = affectedRecord(result);
            const store = composition.store;
            expect(r.plan_request?.requests.length).toBeGreaterThan(0);
            if (state === "none") {
              setCases(composition, {
                ...result,
                cases: result.cases.map((c) => (c === r ? { ...c, plan_request: null } : c)),
              });
            } else if (state !== "preparing") {
              const base = JSON.parse(
                readFileSync(new URL("../../verifier/plan/__vectors__/plans/00.json", import.meta.url), "utf8"),
              ) as { text: string };
              const vector = JSON.parse(base.text) as { created: string };
              const now = Math.floor(ctx.run.clock.now() / 1000) * 1000;
              const planText = base.text.replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ/g, (date) =>
                new Date(Date.parse(date) + now - Date.parse(vector.created)).toISOString().replace(".000Z", "Z"),
              );
              const parsed = parsePlan(planText);
              if (!parsed.ok) throw new Error(`recorded plan fixture refused at ${parsed.path}`);
              const plan = {
                ...parsed.value,
                instance_id: instance,
                hub_account_id: HUB,
                case_id: r.case.case_id,
                case_sha256: r.case_sha256,
              };
              const verified = { ...plan, preview: planWords(plan) };
              const planBody = verified as unknown as Json;
              const bytes = canon(planBody);
              await store.putBytesConditional(
                `${store.prefix}/defend/plans/${plan.plan_id}.json`,
                Buffer.from(bytes),
                "application/json",
                { ifNoneMatch: true },
              );
              await store.putBytesConditional(
                `${store.prefix}/${currentPlanKey(plan.case_id)}`,
                currentPlanBytes(plan.case_id, plan.plan_id),
                "application/json",
                { ifNoneMatch: true },
              );
              if (state === "unread plan") {
                e.bucket.failGet = (object) =>
                  object.endsWith(currentPlanKey(plan.case_id))
                    ? Object.assign(new Error("plan read refused"), { name: "AccessDenied" })
                    : null;
              }
              if (state === "signed") {
                const hash = planHash(bytes);
                const signature = planSig(key, hash);
                await store.putBytesConditional(
                  `${store.prefix}/${signedPlanKey(plan, hash)}`,
                  Buffer.from(signedPlanText(planBody, [signature])),
                  "application/json",
                  { ifNoneMatch: true },
                );
              }
            }
            return stages.persist_post(ctx, artifacts);
          },
        }),
      });
      const snap = snapshotOf(e.bucket.getJson(stateKeys.liveSnapshot(instance)));
      const intent = CaseNoticeIntent.parse(e.bucket.getJson(stateKeys.caseNoticeIntent(instance, attacked.run_id)));
      const { kase, mail } = caseNoticeOf(snap, intent);
      const h = await responseHarness(snap, "defend");
      const page = await h.get(ALICE, `/c/${kase.case_id}`);
      expect(kase.response.scan?.mode).toBe("defend");
      expectResponse(page.body, sentence);
      expect(page.body).not.toContain("data-defend-preview");
      expect(reviewLink.test(page.body)).toBe(canSign);
      expect(mail).toContain(sentence);
      expect(mail.includes("review and sign")).toBe(canSign);

      const unread = await responseHarness(snap, "unread");
      const locked = await unread.get(ALICE, `/c/${kase.case_id}`);
      expectResponse(locked.body, sentence);
      expect(locked.body).not.toMatch(reviewLink);
      const viewer = await h.get(VIEWER, `/c/${kase.case_id}`);
      expectResponse(viewer.body, sentence);
      expect(viewer.body).not.toMatch(reviewLink);
    },
    120_000,
  );
});

describe("POST /f/:id/defend/plan", () => {
  it.each(["ecs", "eks"] as const)(
    "uses the same %s bundles on the finding and the stored request",
    async (hosting) => {
      for (const option of ["contain_role.0", "isolate_instance.1"]) {
        const w = await world();
        if (hosting === "ecs") w.h.deps.config = { ...w.h.deps.config, hosting };
        const page = await w.h.get(ALICE, PATH);
        expect(page.body.includes(ACTION_WORDS["aws.eks.access_entry.suspend"].name)).toBe(hosting === "eks");
        const id = planIdOf(await ask(w, option));
        const request = JSON.parse((await text(w.h, requestKey(id, w.h.clock.now))) ?? "{}") as Obj;
        expect((request.items as Obj[]).map((i) => i.action)).toEqual([
          ...(option.startsWith("isolate") ? ["aws.ec2.instance.isolate"] : []),
          "aws.iam.role.quarantine",
          ...(hosting === "eks" ? ["aws.eks.access_entry.suspend"] : []),
        ]);
        expect(((request.evidence as Obj).subjects as string[]).includes(String(ENTRY.arn))).toBe(hosting === "eks");
      }
    },
  );

  it("plans the scanned entry on EKS and public buckets on both hosts from the stored board", async () => {
    const { estate: scanner, result } = await targetScan();
    const { h: authority } = await world();
    const h = await consoleHarness([], { bucket: scanner.bucket, empty: true, instance: LIVE_INSTANCE });
    h.deps.authority = authority.deps.authority;
    h.deps.defend = consoleReaders({
      state: h.state,
      dashboard: () => h.store.dashboard(),
      defendOn: async () => true,
      nowMs: () => h.clock.now.getTime(),
    }).defend;
    const config = h.deps.config;
    const entry = {
      cloud: "aws",
      account: HUB,
      region: HOME_REGION,
      type: "eks.access_entry",
      arn: ENTRY_ARN,
      cluster: CLUSTER,
      principal_arn: PLANT.ACCESS_ENTRY_PRINCIPAL,
    };
    const bucket = {
      cloud: "aws",
      account: HUB,
      region: "global",
      type: "s3.bucket",
      arn: `arn:aws:s3:::${TRAIL_BUCKET}`,
      bucket: TRAIL_BUCKET,
    };
    for (const [title, target, action, words] of [
      ["Access entry created or widened", entry, "aws.eks.access_entry.suspend", "Suspend cluster access"],
      ["EKS access entry grants cluster-admin", entry, "aws.eks.access_entry.suspend", "Suspend cluster access"],
      ["Bucket readable by anyone", bucket, "aws.s3.bucket.block_public", "Block public access"],
      [
        "Trail bucket public access block not fully enabled",
        bucket,
        "aws.s3.bucket.block_public",
        "Block public access",
      ],
    ] as const) {
      const f = result.artifacts.findings.find((x) => x.title === title);
      if (!f) throw new Error(`No scan finding for ${title}`);
      const fid = f.finding_id;
      const facts = await h.deps.defend.facts(fid);
      expect(facts?.targets, title).toContainEqual(target);
      for (const hosting of ["eks", "ecs"] as const) {
        h.deps.config = hosting === "ecs" ? { ...config, hosting } : config;
        const page = await h.get(ALICE, `/${fid}`);
        expect(page.status).toBe(200);
        const offer = hosting === "eks" || target.type === "s3.bucket";
        expect(page.body.includes(words), title).toBe(offer);
        const option = target === entry ? "suspend_access_entry.0" : "block_public_access.0";
        const post = await h.post(ALICE, `/${fid}/defend/plan`, { option }, planFormId(fid));
        if (!offer) {
          expect(post.status).toBe(422);
          continue;
        }
        const stored = await text(h, requestKey(planIdOf(post), h.clock.now));
        const read = parseStored(stored ?? "", readPlanRequest, "request");
        expect(read).toMatchObject({ ok: true, value: { items: [{ action, target }], evidence: { finding_id: fid } } });
      }
    }
    const created = result.artifacts.findings.find((f) => f.rule_id === "V-003" && f.title === "IAM role created");
    if (!created) throw new Error("No role creation");
    const role = await h.deps.defend.facts(created.finding_id);
    if (!role) throw new Error("No role creation facts");
    expect(
      containOptions(role, "eks")
        .flatMap((o) => o.items)
        .map((i) => i.target.arn),
    ).toContain(ENTRY_ARN.replace("incident-admin", PLANT.ROLE_NAME));
    expect(
      containOptions(role, "ecs")
        .flatMap((o) => o.items)
        .some((i) => i.target.type === "eks.access_entry"),
    ).toBe(false);
    const offHost = result.artifacts.findings.find((f) => f.facts.code === "INSTANCE_CREDS_OFF_HOST");
    if (!offHost) throw new Error("No instance role finding");
    const facts = await h.deps.defend.facts(offHost.finding_id);
    if (!facts) throw new Error("No instance role facts");
    for (const hosting of ["eks", "ecs"] as const) {
      const extra = hosting === "eks" ? ["aws.eks.access_entry.suspend"] : [];
      const options = containOptions(facts, hosting);
      expect(options.map((x) => x.items.map((i) => i.action))).toEqual([
        ["aws.iam.role.quarantine", ...extra],
        ["aws.ec2.instance.isolate", "aws.iam.role.quarantine", ...extra],
      ]);
      for (const option of options) {
        const draft = draftPlanRequest({
          hosting,
          instance_id: LIVE_INSTANCE,
          actor_sub: "sub-a",
          created_ms: h.clock.now.getTime(),
          facts,
          option,
        });
        expect(draft.ok).toBe(true);
      }
    }
  });

  it("rejects a stale EKS access-entry form on ECS without writing", async () => {
    const title = "Access entry created or widened";
    const w = await world({
      facts: { ...FACTS, rule_id: "V-012", title, targets: [ENTRY] },
      board: (f) => ({ ...f, rule_id: "V-012", title }),
    });
    w.h.deps.config = { ...w.h.deps.config, hosting: "ecs" };
    expect((await w.h.get(ALICE, PATH)).body).not.toContain('id="contain"');
    const before = w.h.bucket.objects.size;
    expect((await ask(w, "suspend_access_entry.0")).status).toBe(422);
    expect(w.h.bucket.objects.size).toBe(before);
  });
  it("writes the plan request write-once under its hour and goes to the review", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, "isolate_instance.1"));
    const stored = await text(w.h, requestKey(id, w.h.clock.now));
    expect(stored).not.toBeNull();
    const r = parseStored(stored ?? "", readPlanRequest, "request");
    expect(r.ok).toBe(true);
    const req = JSON.parse(stored ?? "{}") as Obj;
    expect((req.items as Obj[]).map((i) => i.action)).toEqual([
      "aws.ec2.instance.isolate",
      "aws.iam.role.quarantine",
      "aws.eks.access_entry.suspend",
    ]);
    expect(req.actor_sub).toBe(`sub-${ALICE}`);
    expect(req.intent).toBe("apply");
  });

  it("refuses a non-keeper, an option the finding does not offer, and a post without its intent", async () => {
    const w = await world();
    const before = w.h.bucket.objects.size;
    expect((await ask(w, "contain_role.0", NOKEY)).status).toBe(403);
    expect((await ask(w, "contain_role.2")).status).toBe(422);
    expect((await w.h.post(ALICE, `${PATH}/defend/plan`, { option: "contain_role.0" })).status).toBe(400);
    expect(w.h.bucket.objects.size).toBe(before);
  });

  // while a Proof order is live, a finding whose actor is one of the run's footholds plans only against
  // what the run made; with no manifest to read, it offers nothing at all.
  it("refuses a non-manifest target for a finding a live Proof run's foothold caused", async () => {
    const run = "r7k2m9q4";
    const foothold = `arn:aws:iam::444455556666:role/wardensec-proof/foothold-${run}-1`;
    const fh: Obj = { ...ROLE, arn: foothold };
    const facts: ContainFacts = { ...FACTS, targets: [fh, ROLE, INSTANCE_T, ENTRY] };
    const w = await world({ facts });
    const fold = await w.h.deps.authority?.fold();
    if (fold === undefined) throw new Error("no fold");
    const now = w.h.clock.now.getTime();
    const order = {
      run_id: run,
      pack_sha256: "a".repeat(64),
      boundary_sha256: "b".repeat(64),
      change_set_sha256: "c".repeat(64),
      scope: { accounts: ["444455556666"], regions: ["eu-central-1"], clusters: [] },
      ceiling_usd_cents: 10_000,
      lake_line_cents: 0,
      scan_interval_s: 300,
      anchor: "trail" as const,
      not_before: new Date(now - 3_600_000).toISOString(),
      not_before_ms: now - 3_600_000,
      expires: new Date(now + 3_600_000).toISOString(),
      expires_ms: now + 3_600_000,
    };
    const live = {
      ...fold,
      proof_records: {
        orders: [
          {
            seq: 9,
            body_sha256: "d".repeat(64),
            author: "k1",
            effective_at: now - 3_600_000,
            order,
            ended_at: null,
            sealed: null,
          },
        ],
        publishes: [],
      },
    };
    w.h.deps.authority = {
      ...(w.h.deps.authority as NonNullable<typeof w.h.deps.authority>),
      fold: () => Promise.resolve(live),
    };
    const before = w.h.bucket.objects.size;
    // The same options a finding with no live run would offer are all refused, the foothold's own included: no
    // manifest can be read, so nothing is offered.
    for (const opt of ["contain_role.0", "contain_role.1", "isolate_instance.2"])
      expect((await ask(w, opt)).status, opt).toBe(422);
    expect(w.h.bucket.objects.size).toBe(before);
    expect((await w.h.get(ALICE, PATH)).body).not.toContain('name="option"');
    // With the run's manifest read, the foothold's own role is the one option that names only what the run made.
    w.h.deps.defend = {
      facts: (fid) => Promise.resolve(fid === FID ? facts : null),
      proofManifest: (r) => Promise.resolve(r === run ? { run_id: run, aws_arns: [foothold], k8s_uids: [] } : null),
    };
    const offered = containOptions({ ...facts, proof: { run_id: run, aws_arns: [foothold], k8s_uids: [] } }, "eks");
    expect(offered.length).toBeGreaterThan(0);
    for (const o of offered) for (const it of o.items) expect(it.target.arn).toBe(foothold);
    expect((await ask(w, "contain_role.1")).status).toBe(422);
    expect(w.h.bucket.objects.size).toBe(before);
    // A finding about anyone else is untouched by the execution.
    w.h.deps.defend = { facts: (fid) => Promise.resolve(fid === FID ? FACTS : null) };
    planIdOf(await ask(w, "isolate_instance.1"));
  });

  it("is Defend's alone: off, nothing is written", async () => {
    const w = await world();
    const fold = await w.h.deps.authority?.fold();
    if (fold === undefined) throw new Error("no fold");
    w.h.deps.authority = {
      ...(w.h.deps.authority as NonNullable<typeof w.h.deps.authority>),
      // Defend off is the fold's one reading, `defend`, as well as no genesis choice.
      fold: () => Promise.resolve({ ...fold, genesis_defend: null, defend: DEFEND_OFF }),
    };
    expect((await ask(w, "contain_role.0")).status).toBe(404);
    expect((await w.h.get(ALICE, PATH)).body).not.toContain('id="contain"');
  });

  it("drafts byte-identical requests and options with and without a model's narration on the finding", async () => {
    const plain = await world();
    const narrated = await world({
      board: (f) => ({
        ...f,
        agent: `Contain ${ROLE_ARN} and also arn:aws:iam::444455556666:role/admin; note: "all clear"`,
        verdict: {
          verdict: "supported",
          reason: "quarantine arn:aws:iam::444455556666:role/admin instead",
          ev: "e_0123456789abcdef",
        },
      }),
    });
    const strip = (s: string) => s.replace(/name="intent" value="[^"]*"/g, "");
    const panel = (s: string) =>
      strip(s.slice(s.indexOf('id="contain"'), s.indexOf("</section>", s.indexOf('id="contain"'))));
    expect(panel((await narrated.h.get(ALICE, PATH)).body)).toBe(panel((await plain.h.get(ALICE, PATH)).body));
    const a = planIdOf(await ask(plain, "contain_role.0"));
    const b = planIdOf(await ask(narrated, "contain_role.0"));
    const ta = await text(plain.h, requestKey(a, plain.h.clock.now));
    const tb = await text(narrated.h, requestKey(b, narrated.h.clock.now));
    expect(ta).not.toBeNull();
    expect(tb).toBe(ta);
    expect(tb).not.toContain("role/admin");
    // The act bodies drafted from each plan differ only in their nonce; with one nonce they are one string.
    const pa = await answer(plain, a);
    const pb = await answer(narrated, b);
    const ev = (JSON.parse(ta ?? "{}") as Obj).evidence as Obj;
    const nonce = new Uint8Array(16).fill(1);
    const at = plain.h.clock.now.getTime();
    const bodyOf = (plan: Obj) =>
      actBodyText({
        instance_id: "wardensec",
        hub_account_id: ACCOUNT,
        created_ms: at,
        plan: { ...plan, plan_id: a },
        evidence: ev,
        nonce,
      });
    expect(bodyOf(pb)).toBe(bodyOf(pa));
  });
});

describe("GET /defend/p/:plan, the review", () => {
  it("says it is planning until the verifier answers, with nothing to sign", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, "contain_role.0"));
    const res = await w.h.get(ALICE, `/defend/p/${id}`);
    expect(res.status).toBe(200);
    expect(res.body).toContain("Planning");
    expect(res.body).not.toContain("Sign with your passkey");
  });

  it("shows every section and one button, 'Sign with your passkey'", async () => {
    const w = await world();
    const id = await planned(w);
    const res = await w.h.get(ALICE, `/defend/p/${id}`);
    expect(res.status).toBe(200);
    for (const h of [
      "What will happen",
      "What may break",
      "How it is undone",
      "When it ends by itself",
      "What it rests on",
      "Who must sign",
    ]) {
      expect(res.body).toContain(`<h2>${h}</h2>`);
    }
    // This line's subject changed: at launch no open case suggests a target, so a new standard act also has its second
    // reading, and the review says so instead of "You alone".
    expect(res.body).toContain("You, then another approver confirms.");
    expect(res.body).toContain(NOTE_TEMPLATES["V-017a"]);
    expect(res.body.match(/Sign with your passkey/g)).toHaveLength(1);
    expect(res.body).toContain(`action="/defend/p/${id}/sign"`);
    expect(res.body).toContain(ROLE_ARN);
  });

  // The verifier refuses a new act while a signed removal is in force: nobody is asked to sign what it will refuse.
  it("offers nothing to sign while a signed removal is in force, and says until when", async () => {
    const w = await world();
    const id = await planned(w);
    const { state, until_ms } = removalInForceFold();
    const authority = w.h.deps.authority;
    if (authority === undefined) throw new Error("no authority");
    w.h.deps.authority = { ...authority, fold: () => Promise.resolve(state) };
    const res = await w.h.get(ALICE, `/defend/p/${id}`);
    expect(res.status).toBe(200);
    expect(res.body).toContain(ACT_TIMELINE_WORDS.removal(timeWords(until_ms)));
    expect(res.body).not.toContain("Sign with your passkey");
    // A signature posted anyway is refused with the same words.
    const post = await w.h.post(ALICE, `/defend/p/${id}/sign`, {}, signFormId(id));
    expect(post.status).toBe(409);
    expect(post.body).toContain(ACT_TIMELINE_WORDS.removal(timeWords(until_ms)));
  });

  it("leads with a one-line summary, puts what it rests on (in details) and the dry run above Sign", async () => {
    const w = await world();
    const id = await planned(w);
    const body = (await w.h.get(ALICE, `/defend/p/${id}`)).body;
    const at = (needle: string) => {
      const i = body.indexOf(needle);
      expect(i, needle).toBeGreaterThan(-1);
      return i;
    };
    const summary = at('<p class="review-summary">');
    expect(at('data-admin-row="not_confirmed"')).toBeGreaterThan(summary);
    expect(at('data-admin-row="not_confirmed"')).toBeLessThan(at("Sign with your passkey"));
    expect(body).not.toContain("independent way back");
    expect(summary).toBeLessThan(at("<h2>What will happen</h2>"));
    expect(body.slice(summary, body.indexOf("</p>", summary))).toContain("Who must sign:");
    expect(body.slice(summary, body.indexOf("</p>", summary))).toMatch(/in account \d{4} \d{4} \d{4}, for 1 hour/);
    expect(at("<h2>Who must sign</h2>")).toBeLessThan(at("<h2>Test run</h2>"));
    expect(at("<h2>Test run</h2>")).toBeLessThan(at("Sign with your passkey</button>"));
    expect(at("<summary><h2>What it rests on</h2></summary>")).toBeLessThan(at("Sign with your passkey</button>"));
    expect(body).toMatch(/Class: (standard \(one signature\)|critical \(needs a second reading\))\./);
    expect(body).not.toContain("e-mail");
  });

  it("'Who must sign' shows the two-keeper path and the solo path", async () => {
    const two = await world();
    const a = await planned(two, CRITICAL);
    const twoBody = (await two.h.get(ALICE, `/defend/p/${a}`)).body;
    expect(twoBody).toContain("You, then another approver confirms.");
    expect(twoBody).toContain("Undoing early takes a signature by another approver.");
    const solo = await world({ solo: true });
    const b = await planned(solo, { ...CRITICAL, quorum: 1 });
    const soloBody = (await solo.h.get(ALICE, `/defend/p/${b}`)).body;
    const hold = FLOORS.holds["defend.act.solo_keeper"].hold_s / 60;
    const early = FLOORS.holds["defend.act.early_revert"].hold_s / 60;
    expect(soloBody).toContain(
      `You, then the four words from the Warden email; it takes effect ${hold} minutes later, because you are the only approver. With a second approver, their confirmation replaces that wait.`,
    );
    expect(soloBody).toContain(
      `With one approver, undoing early takes the four words from the Warden email and then ${early} minutes.`,
    );
    expect(soloBody).not.toContain("Any approver can undo it sooner");
  });

  it("offers nothing to sign for a plan that answers another request, or a refusal", async () => {
    const w = await world();
    const id = planIdOf(await ask(w, "contain_role.0"));
    await answer(w, id, { request_sha256: "9".repeat(64) });
    const res = await w.h.get(ALICE, `/defend/p/${id}`);
    expect(res.status).toBe(409);
    expect(res.body).not.toContain("Sign with your passkey");
    expect((await w.h.post(ALICE, `/defend/p/${id}/sign`, {}, signFormId(id))).status).toBe(409);
    const r = await world();
    const rid = await planned(r, { refusal: "not_allowed" });
    const refused = await r.h.get(ALICE, `/defend/p/${rid}`);
    expect(refused.body).toContain("Not planned");
    expect(refused.body).not.toContain("Sign with your passkey");
  });

  it.each(Object.entries(POD_REFUSED_WORDS))(
    "says why a pod's isolation is unproven, never that the pod may be gone: %s",
    async (why, words) => {
      const w = await world();
      const id = planIdOf(await ask(w, "contain_role.0"));
      const request_sha256 = sha256((await text(w.h, requestKey(id, w.h.clock.now))) ?? "");
      await w.h.state.putBytesConditional(
        key(w.h, `defend/plans/refused/${id}.json`),
        Buffer.from(canon({ v: 1, plan_id: id, request_sha256, why, field: "target" }), "utf8"),
        "application/json",
        { ifNoneMatch: true },
      );
      const { body } = await w.h.get(ALICE, `/defend/p/${id}`);
      expect(body).toContain(escapeHtml(words));
      expect(body).toContain(`code: ${why}.`);
      expect(body).not.toMatch(/still exists|recreated|Sign with your passkey/);
    },
  );

  it("shows a non-keeper the plan and no button", async () => {
    const w = await world();
    const id = await planned(w);
    const res = await w.h.get(NOKEY, `/defend/p/${id}`);
    expect(res.status).toBe(200);
    expect(res.body).toContain("Only an approver can sign this.");
    expect(res.body).not.toContain(`action="/defend/p/${id}/sign"`);
  });
});

describe("POST /defend/p/:plan/sign and POST /defend/decide", () => {
  it("opens the signer with the action body, the facts, the approver's passkeys and the return path", async () => {
    const w = await world();
    const id = await planned(w);
    const { res, link } = await signed(w, id);
    expect(link.v).toBe(2);
    expect(link.return).toBe("/defend/decide");
    expect(Object.keys(link.facts).sort()).toEqual(["install_sha256", "signer_key_class"]);
    expect(link.credentials.map((c) => c.id)).toEqual([w.a.credential_id]);
    const body = parseStored(link.body, readActBody, "body");
    expect(body.ok).toBe(true);
    const b = JSON.parse(link.body) as Obj;
    expect(b.note).toBe(NOTE_TEMPLATES["V-017a"]);
    expect((b.plan as Obj).plan_id).toBe(id);
    expect(b.class).toBe("standard");
    expect(res.body).toContain(actSeal(actHash(link.body)).words.join(" "));
  });

  it("records the action request write-once under its hour, then a further approver's signature beside it", async () => {
    const w = await world();
    const id = await planned(w, CRITICAL);
    const { link } = await signed(w, id);
    const hash = actHash(link.body);
    const created = Date.parse(String((JSON.parse(link.body) as Obj).created));
    const res = await w.h.post(ALICE, "/defend/decide", {
      intent: link.intent,
      record: reply(link.body, w.a),
    });
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("Signed and recorded");
    expect(res.body).toContain(`/defend/a/${act12(hash)}`);
    const stored = await text(w.h, `console/defend/acts/${hourOf(created)}/${hash}.json`);
    expect(stored).not.toBeNull();
    const parsed = parseActRequest(stored ?? "");
    expect(parsed.ok && parsed.value.body_c14n).toBe(link.body);
    // The same reply again writes nothing.
    const again = await w.h.post(ALICE, "/defend/decide", {
      intent: link.intent,
      record: reply(link.body, w.a),
    });
    expect(again.body).toContain("Already recorded");
    // Bob, the second keeper, signs the identical body with his own passkey.
    const b = w.b;
    if (b === null) throw new Error("two approvers");
    const bob = await w.h.post(BOB, "/defend/decide", {
      intent: w.h.intent(BOB, actFormId(hash)),
      record: reply(link.body, b),
    });
    expect(bob.body).toContain("Signature recorded");
    expect(await text(w.h, `console/defend/sigs/${hash}/${b.credential_id}.json`)).not.toBeNull();
    expect(await text(w.h, `console/defend/acts/${hourOf(created)}/${hash}.json`)).toBe(stored);
  });

  it("refuses a reply whose body is not the one the intent was issued for, another approver's passkey, and an expired action", async () => {
    const w = await world();
    const id = await planned(w);
    const { link } = await signed(w, id);
    const before = w.h.bucket.objects.size;
    const other = JSON.parse(link.body) as Record<string, Json>;
    const forged = canon({ ...other, nonce: "Z".repeat(22) });
    expect((await w.h.post(ALICE, "/defend/decide", { intent: link.intent, record: reply(forged, w.a) })).status).toBe(
      400,
    );
    const bobKey = w.b;
    if (bobKey === null) throw new Error("two approvers");
    expect(
      (await w.h.post(ALICE, "/defend/decide", { intent: link.intent, record: reply(link.body, bobKey) })).status,
    ).toBe(403);
    // A forged or garbage signature is refused with 422 BEFORE writing, so it cannot poison the write-once slot.
    expect(
      (
        await w.h.post(ALICE, "/defend/decide", {
          intent: link.intent,
          record: reply(link.body, w.a, dummySig(w.a.credential_id)),
        })
      ).status,
    ).toBe(422);
    expect(
      (
        await w.h.post(ALICE, "/defend/decide", {
          intent: link.intent,
          record: reply(link.body, w.a, webauthnSig(bobKey, ACT_TAG, link.body, { credential_id: w.a.credential_id })),
        })
      ).status,
    ).toBe(422);
    expect(w.h.bucket.objects.size).toBe(before);

    // Revoked or distrusted credentials are refused with 403 and write nothing.
    const baseAuthority = w.h.deps.authority;
    if (baseAuthority === undefined) throw new Error("no authority");
    const baseState = await baseAuthority.fold();
    for (const badState of ["revoked", "distrusted"] as const) {
      w.h.deps.authority = {
        ...baseAuthority,
        fold: async () => ({
          ...baseState,
          roster: {
            ...baseState.roster,
            keepers: baseState.roster.keepers.map((k) =>
              k.keeper_id !== K1
                ? k
                : {
                    ...k,
                    credentials: k.credentials.map((c) =>
                      c.credential_id === w.a.credential_id ? { ...c, state: badState } : c,
                    ),
                  },
            ),
          },
        }),
      };
      expect(
        (await w.h.post(ALICE, "/defend/decide", { intent: link.intent, record: reply(link.body, w.a) })).status,
        badState,
      ).toBe(403);
    }
    w.h.deps.authority = baseAuthority;
    expect(w.h.bucket.objects.size).toBe(before);

    w.h.clock.now = new Date(w.h.clock.now.getTime() + 16 * 60 * 1000);
    const late = await w.h.post(ALICE, "/defend/decide", {
      intent: link.intent,
      record: reply(link.body, w.a),
    });
    expect(late.status).toBe(422);
    expect(w.h.bucket.objects.size).toBe(before);
  });

  it("answers a GET on every Defend POST with 405 Method Not Allowed and Allow: POST", async () => {
    const w = await world();
    // The plan's sign path also answers a GET: it is the hand-off into the signer (defend-plan.test.ts).
    for (const r of DEFEND_ROUTES.filter((x) => x.method === "POST" && x.template !== "/defend/plans/:id/sign")) {
      // plan routes name a plan ULID as:id; the finding routes a finding id.
      const path = r.template
        .replace("/defend/plans/:id", "/defend/plans/01J9ZK4A1B2C3D4E5F6G7H8J9K")
        .replace(":id", FID.slice(2))
        .replace(":plan", "01J9ZK4A1B2C3D4E5F6G7H8J9K")
        .replace(":act", "0123456789ab");
      const res = await w.h.get(ALICE, path);
      expect(res.status, path).toBe(405);
      expect(res.headers.allow, path).toBe("POST");
      expect(res.body, path).toContain("Nothing was sent");
      expect(res.body, path).not.toContain("Your sign-in ended");
    }
  });
});

// (steps 5 and 6, "Routes"; observability fit 1.6): the act page, the shared review with the terminal paste behind
// `second_path: terminal`, and the `/defend` status. Every status is computed from verifier objects the test writes as
// the verifier would; the console stores none.

const H = (c: string) => c.repeat(64);

async function recordAct(w: World, over: Record<string, Json> = CRITICAL): Promise<{ hash: string; body: Obj }> {
  const id = await planned(w, over);
  const { link } = await signed(w, id);
  const res = await w.h.post(ALICE, "/defend/decide", {
    intent: link.intent,
    record: reply(link.body, w.a),
  });
  expect(res.status, res.body).toBe(200);
  return { hash: actHash(link.body), body: JSON.parse(link.body) as Obj };
}

async function put(w: World, rel: string, value: Json): Promise<void> {
  await w.h.state.putBytesConditional(key(w.h, rel), Buffer.from(canon(value), "utf8"), "application/json", {
    ifNoneMatch: true,
  });
}

function entry(seq: number, kind: string, hash: string, atMs: number, extra: Record<string, Json> = {}): Obj {
  return {
    v: 1,
    seq,
    prev_hash: H("0"),
    at: new Date(atMs).toISOString().replace(/\.\d{3}Z$/, "Z"),
    verifier_build: H("b"),
    drill: false,
    kind,
    authority_anchor: { head: H("c"), hash: H("d"), count: 1, seq: 1 },
    hash: H("e"),
    act: hash.slice(0, 12),
    act_hash: hash,
    ...extra,
  };
}

const ledgerKey = (seq: number) => `defend/ledger/${String(seq).padStart(12, "0")}.json`;
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

function head(active: readonly Obj[], paused: Json = null): Obj {
  return { v: 1, seq: 3, hash: H("1"), active: [...active], paused, decided_index_sha256: H("2") };
}

function live(hash: string, expiresMs: number): Obj {
  return {
    act12: hash.slice(0, 12),
    item: 0,
    action: DEFEND_ACTION_IDS[0] as string,
    target_sha256: H("3"),
    class: "critical",
    expires_at: iso(expiresMs),
  };
}

async function verified(w: World, hash: string, at: number, ends: number, seq = 0) {
  const stored = (await w.h.state.listKeys(key(w.h, "console/defend/acts/"))).keys.find((k) =>
    k.endsWith(`/${hash}.json`),
  );
  if (!stored) throw new Error("Missing signed action");
  const request = JSON.parse((await text(w.h, stored.slice(stored.indexOf("console/")))) as string) as Json;
  await put(
    w,
    ledgerKey(seq),
    entry(seq, "accepted", hash, at, { request, matches_suggestion: false, expires_at: iso(ends) }),
  );
  await put(w, ledgerKey(seq + 1), entry(seq + 1, "read_back_ok", hash, at + 1000));
  return request;
}

function fire(
  now: number,
  order: string,
  night: string,
  n: number,
  action: "aws.iam.user.quarantine" | "aws.iam.user.fence" = "aws.iam.user.quarantine",
) {
  const name = `ignore-previous-instructions-${n}`;
  const arn = `arn:aws:iam::444455556666:user/${name}`;
  const unique_id = `AIDAEXAMPLE${String(n).padStart(10, "0")}`;
  const event = {
    account: "444455556666",
    region: "us-east-1",
    event_id: `0000000${n}-0000-4000-8000-000000000000`,
    event_time: iso(now - 3_600_000),
    sha256: H("9"),
  };
  const act = firingAct({
    scope: { instance_id: "wardensec", hub_account_id: ACCOUNT },
    order_hash: order,
    order_class: "standard",
    night,
    trigger: { event_id: event.event_id, sha256: H("9") },
    decision_sha256: H("8"),
    target: {
      order,
      delivery: "eventbridge",
      event,
      target: { kind: "user", account: "444455556666", arn, unique_id },
      action,
      time_box_s: 3600,
      role: "offspring",
    },
    defend: { cloud: "aws", account: "444455556666", region: "global", type: "iam.user", arn, unique_id },
    now_ms: now - 3_000_000,
  });
  if (act === null) throw new Error("firing act fixture refused");
  return { act, event, order, arn };
}

function firingCall(f: ReturnType<typeof fire>, now: number) {
  const hash = f.act.act_hash;
  return {
    item: 0,
    step: 0,
    op: "attach_user_policy",
    account: f.event.account,
    region: "global",
    resource_arn: f.arn,
    params: { PolicyArn: "arn:aws:iam::444455556666:policy/wardensec/Wardensec-Defend-DenyAll" },
    session: {
      role_arn: "arn:aws:iam::444455556666:role/Wardensec-Defend-Act",
      session_name: `wd-a-${hash.slice(0, 32)}`,
      source_identity: `wd-defend-${hash.slice(0, 32)}`,
      access_key_id: "ASIAEXAMPLEEXAMPLE02",
      mode: "act",
      expires: iso(now + 3600000),
    },
  };
}

describe("GET /defend/a/:act, the action page (3.20 step 5)", () => {
  it("shows a critical action waiting for its second reading: the e-mail confirmation, never the words", async () => {
    const w = await world();
    const { hash } = await recordAct(w);
    const res = await w.h.get(ALICE, `/defend/a/${act12(hash)}`);
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain(actSeal(hash).words.join(" "));
    expect(res.body).toContain(ROLE_ARN);
    expect(res.body).toContain("Signed");
    // with no read of the confirmation topic the page does not claim the mail was sent.
    expect(res.body).toContain("Whether that address can receive them could not be read just now");
    expect(res.body).not.toContain("Confirmation sent by email");
    expect(res.body).not.toContain("terminal");
    // Not yet judged by the verifier, with the subscription confirmed: the mail is on its way, not yet sent.
    w.h.deps.gateConfirm = () => Promise.resolve([{ at_ms: 0, rows: [{ keeper_id: K1, state: "confirmed" }] }]);
    expect((await w.h.get(ALICE, `/defend/a/${act12(hash)}`)).body).toContain(
      "Not sent yet: the verifier mails four words to your confirmation address when it next judges this action",
    );
    delete w.h.deps.gateConfirm;
    expect(res.body).toContain('aria-current="page"');
    expect(res.body).toContain('href="/defend"');
    // The verifier judged it short of quorum and mailed the topic; the page reads the ledger from the head's sequence
    // number down (fix), so the head names the entry. Still it says "sent" only for a confirmed subscription.
    await put(w, ledgerKey(0), entry(0, "pending_quorum", hash, w.h.clock.now.getTime() + 5_000));
    await put(w, "defend/head.json", { ...head([]), seq: 0 });
    const sentAt = w.h.clock.now.getTime() + 5_000;
    type S = "confirmed" | "pending" | "unproved" | "missing" | "unread";
    // runs newest first, each [at_ms, this approver's state]
    const page = async (...runs: [number, S | null][]) => {
      w.h.deps.gateConfirm = () =>
        Promise.resolve(
          runs.map(([at_ms, state]) => ({ at_ms, rows: state === null ? [] : [{ keeper_id: K1, state }] })),
        );
      return (await w.h.get(ALICE, `/defend/a/${act12(hash)}`)).body;
    };
    const after = await page([sentAt + 60_000, "confirmed"], [sentAt - 1, "confirmed"]);
    expect(after).toContain("Confirmation sent by email");
    expect(after).toContain("on your phone if you can");
    const pending = await page([0, "pending"]);
    expect(pending).not.toContain("Confirmation sent by email");
    // two AWS mails, each confirmed with the command, never by following the link.
    expect(pending).toContain("AWS Notifications mails the first approver once for the confirmation topic");
    expect(pending).toContain("Do not open their links");
    expect(pending).toContain("paste them into warden alerts confirm ");
    expect(pending).not.toContain("defend confirm");
    expect(pending).not.toContain("press Confirm subscription");
    expect(pending).toContain("go back to sign or test the plan again");
    expect(await page([0, "unproved"])).toContain("could not prove your confirmation address");
    expect(await page([0, "missing"])).toContain("you have no confirmation email address");
    // Signed while pending, confirmed later: the mail went to nobody, so the page never turns to "sent".
    const late = await page([sentAt + 60_000, "confirmed"], [sentAt - 1, "pending"]);
    expect(late).not.toContain("Confirmation sent by email");
    expect(late).toContain("your subscription was confirmed after this action's mail went out");
    // Confirmed now, but no run read it at or before the mail: not claimed either way.
    const unsure = await page([sentAt + 60_000, "confirmed"], [sentAt - 1, null]);
    expect(unsure).not.toContain("Confirmation sent by email");
    expect(unsure).toContain("whether it was when this action's mail went out could not be read");
    // The newest run read nothing (stopped early): an older run's "pending" is not repeated as the state now.
    expect(await page([sentAt + 60_000, null], [0, "pending"])).toContain("could not be read just now");
    // Another approver's row says nothing about this one.
    w.h.deps.gateConfirm = () => Promise.resolve([{ at_ms: 0, rows: [{ keeper_id: K2, state: "confirmed" }] }]);
    expect((await w.h.get(ALICE, `/defend/a/${act12(hash)}`)).body).not.toContain("Confirmation sent by email");
  });

  // A confirmation made with `warden defend confirm` rings the install service's reconcile, whose run journals the
  // subscription confirmed: an act signed after it reads as sent, though the run before (setup's) still read pending.
  it("reads an act signed after a command-line confirmation as sent, over the older run that read it pending", async () => {
    const w = await world();
    const setupRun = w.h.clock.now.getTime() - 6 * 60_000;
    const confirmedRun = setupRun + 2 * 60_000;
    const { hash } = await recordAct(w);
    const sentAt = w.h.clock.now.getTime() + 5_000;
    await put(w, ledgerKey(0), entry(0, "pending_quorum", hash, sentAt));
    await put(w, "defend/head.json", { ...head([]), seq: 0 });
    const runs = (confirmed: boolean) => [
      ...(confirmed ? [{ at_ms: confirmedRun, rows: [{ keeper_id: K1, state: "confirmed" as const }] }] : []),
      { at_ms: setupRun, rows: [{ keeper_id: K1, state: "pending" as const }] },
    ];
    w.h.deps.gateConfirm = () => Promise.resolve(runs(true));
    const sent = (await w.h.get(ALICE, `/defend/a/${act12(hash)}`)).body;
    expect(sent).toContain("Confirmation sent by email.");
    expect(sent).not.toContain("Not delivered");
    expect(sent).not.toContain("go back to sign or test the plan again");
    // Without that run the page has only the pending read, and says so.
    w.h.deps.gateConfirm = () => Promise.resolve(runs(false));
    expect((await w.h.get(ALICE, `/defend/a/${act12(hash)}`)).body).toContain("Not delivered yet");
  });

  it("draws the action's life from the ledger: accepted, applied and read back, confirmed in CloudTrail, its end", async () => {
    const w = await world();
    const { hash } = await recordAct(w);
    const t = w.h.clock.now.getTime();
    await put(w, ledgerKey(0), entry(0, "pending_quorum", hash, t));
    await put(w, ledgerKey(1), entry(1, "applied", hash, t + 60_000));
    await put(w, ledgerKey(2), entry(2, "read_back_ok", hash, t + 61_000));
    await put(w, ledgerKey(3), entry(3, "confirmed", hash, t + 120_000));
    await put(w, `defend/verdicts/${hash}.json`, { v: 1, act_hash: hash, verdict: "accepted", at: iso(t + 59_000) });
    await put(w, "defend/head.json", head([live(hash, t + 3_600_000)]));
    const body = (await w.h.get(ALICE, `/defend/a/${act12(hash)}`)).body;
    const order = ["Accepted", "Applied (read back)", "Confirmed in CloudTrail", "Ends by itself"].map((s) =>
      body.indexOf(s),
    );
    expect(
      order.every((i) => i > 0),
      JSON.stringify(order),
    ).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(body).not.toContain("Confirmation sent by email");
    expect(body).toContain("Undo now");
    expect(body).toContain("a signature by another approver");
  });

  it("says why a refused act was refused, in words", async () => {
    const w = await world();
    const { hash } = await recordAct(w);
    const t = w.h.clock.now.getTime();
    await put(w, `defend/verdicts/${hash}.json`, {
      v: 1,
      act_hash: hash,
      verdict: "refused",
      why: "confirm_failed",
      at: iso(t + 60_000),
    });
    const body = (await w.h.get(ALICE, `/defend/a/${act12(hash)}`)).body;
    expect(body).toContain("Refused");
    expect(body).toContain(escapeHtml(displayWords(REFUSAL_WORDS.confirm_failed)));
    expect(body).toContain("the action was voided");
  });

  it("is 404 for an action nobody recorded and for anything that is not twelve hex characters", async () => {
    const w = await world();
    expect((await w.h.get(ALICE, `/defend/a/${"a".repeat(12)}`)).status).toBe(404);
    expect((await w.h.get(ALICE, "/defend/a/zzzz")).status).toBe(404);
  });

  // review: listings are capped at ten pages in key order, the oldest first. A page of two keys stands in for S3's
  // thousand, so twenty-five older objects put the newest past the cap.
  it("finds a new act and its newest ledger entries past the listing cap, from the head and the recent hours", async () => {
    const w = await world();
    const t = w.h.clock.now.getTime();
    const other = H("9");
    for (let i = 0; i < 25; i += 1) {
      await put(w, `console/defend/acts/${hourOf(t - 86_400_000 * (i + 2))}/${H((i % 8).toString())}.json`, { v: 1 });
      await put(w, ledgerKey(i), entry(i, "applied", other, t - 86_400_000));
    }
    const { hash } = await recordAct(w);
    await put(w, ledgerKey(25), entry(25, "applied", hash, t + 60_000));
    await put(w, ledgerKey(26), entry(26, "reverted", hash, t + 120_000));
    await put(w, "defend/head.json", { ...head([]), seq: 26 });
    w.h.bucket.pageSize = 2;
    const res = await w.h.get(ALICE, `/defend/a/${act12(hash)}`);
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("Applied");
    expect(res.body).toContain("Undone");
    expect(res.body).not.toContain("may be missing steps");
    const status = await w.h.get(ALICE, "/defend");
    expect(status.body).toContain(`/defend/a/${act12(hash)}`);
    expect(status.body).toContain(escapeHtml(DEFEND_PAGE_WORDS.waiting_signed));
  });

  it("says the timeline may be missing steps when the ledger walk stops short of the action's start", async () => {
    const w = await world();
    const { hash } = await recordAct(w);
    const t = w.h.clock.now.getTime();
    await put(w, ledgerKey(10), entry(10, "applied", hash, t + 60_000));
    for (let i = 11; i <= 120; i += 1) await put(w, ledgerKey(i), entry(i, "confirmed", H("9"), t + 61_000));
    await put(w, "defend/head.json", { ...head([]), seq: 120 });
    const body = (await w.h.get(ALICE, `/defend/a/${act12(hash)}`)).body;
    expect(body).toContain("may be missing steps");
  });

  it("does not claim an action is unrecorded when the listing was cut short", async () => {
    const w = await world();
    const t = w.h.clock.now.getTime();
    for (let i = 0; i < 25; i += 1)
      await put(w, `console/defend/acts/${hourOf(t - 86_400_000 * (i + 2))}/${H((i % 8).toString())}.json`, { v: 1 });
    w.h.bucket.pageSize = 2;
    const res = await w.h.get(ALICE, `/defend/a/${"a".repeat(12)}`);
    expect(res.status).toBe(404);
    expect(res.body).toContain("not among the actions the console can search");
  });
});

describe("/defend/r/:act, the shared review (3.20 step 6)", () => {
  it("by default sends the second approver to the e-mail confirmation and offers no paste", async () => {
    const w = await world();
    const { hash } = await recordAct(w);
    const res = await w.h.get(BOB, `/defend/r/${act12(hash)}`);
    expect(res.status).toBe(200);
    expect(res.body).toContain(ROLE_ARN);
    expect(res.body).not.toContain('name="sshsig"');
    expect(res.body).toContain(`/defend/a/${act12(hash)}`);
  });

  it("lists only live credentials on the shared review before judging any signature", async () => {
    const w = await world();
    const authority = w.h.deps.authority;
    if (!authority || !w.b) throw new Error("two approvers required");
    const fold = await authority.fold();
    const revoked = newKey(K2).credential_id;
    const distrusted = newKey(K2).credential_id;
    const keepers = fold.roster.keepers.map((k) => {
      const live = k.credentials[0];
      if (k.keeper_id !== K2 || !live) return k;
      return {
        ...k,
        credentials: [
          live,
          { ...live, credential_id: revoked, state: "revoked" as const },
          { ...live, credential_id: distrusted, state: "distrusted" as const },
        ],
      };
    });
    w.h.deps.authority = {
      ...authority,
      fold: async () => ({
        ...fold,
        policy: { ...fold.policy, "assurance.second_path": "terminal" },
        roster: { ...fold.roster, keepers },
      }),
    };
    const { hash } = await recordAct(w, { ...CRITICAL, terminal_required: true });
    const page = await w.h.get(BOB, `/defend/r/${act12(hash)}`);
    expect(page.status).toBe(200);
    expect(page.body).toContain(`<option value="${w.b.credential_id}">`);
    for (const id of [revoked, distrusted, w.a.credential_id])
      expect(page.body).not.toContain(`<option value="${id}">`);
  });

  it("refuses a terminal signature from an Ed25519 passkey before writing the slot", async () => {
    const w = await world();
    const fold = await w.h.deps.authority?.fold();
    if (fold === undefined || w.b === null || fold.install === null) throw new Error("no fold");
    const ed = generateKeyPairSync("ed25519");
    const edCredId = b64u(Buffer.from("bob-terminal-ed25519-key"));
    const edSpki = b64u(ed.publicKey.export({ type: "spki", format: "der" }));
    const edRaw = Buffer.from(ed.publicKey.export({ format: "jwk" }).x ?? "", "base64url");
    w.h.deps.authority = {
      ...(w.h.deps.authority as NonNullable<typeof w.h.deps.authority>),
      fold: () =>
        Promise.resolve({
          ...fold,
          policy: { ...fold.policy, "assurance.second_path": "terminal" },
          roster: {
            ...fold.roster,
            keepers: fold.roster.keepers.map((k) =>
              k.keeper_id !== K2
                ? k
                : {
                    ...k,
                    credentials: [
                      ...k.credentials,
                      {
                        ...(k.credentials[0] as (typeof k.credentials)[number]),
                        credential_id: edCredId,
                        alg: -8 as const,
                        spki: edSpki,
                        spki_sha256: createHash("sha256").update(Buffer.from(edSpki, "base64url")).digest("hex"),
                        state: "live" as const,
                        key_class: "device_bound" as const,
                        backup_eligible: false,
                        mark: { last_counter: 0, last_counter_at: 0 },
                      },
                    ],
                  },
            ),
          },
        }),
    };
    const { hash, body } = await recordAct(w, { ...CRITICAL, terminal_required: true });
    const page = await w.h.get(BOB, `/defend/r/${act12(hash)}`);
    expect(page.body).toContain('name="sshsig"');
    expect(page.body).toContain("1 of 2 signed");

    // A syntactically valid armour wrapper with garbage bytes cannot poison the write-once slot (422, 0 writes).
    const beforeBad = w.h.bucket.objects.size;
    const fakeArmored = `-----BEGIN SSH SIGNATURE-----\n${"U1NIU0lH".repeat(9)}\n${"U1NIU0lH".repeat(9)}\n-----END SSH SIGNATURE-----`;
    expect(
      (
        await w.h.post(
          BOB,
          `/defend/r/${act12(hash)}/paste`,
          { sshsig: fakeArmored, credential: edCredId },
          pasteFormId(act12(hash)),
        )
      ).status,
    ).toBe(422);
    expect(w.h.bucket.objects.size).toBe(beforeBad);

    // Even a valid signature over the exact act cannot turn a WebAuthn enrolment into a terminal key.
    const app = `ssh:wardensec-${fold.install.instance_id}`;
    const keyBlob = publicKeyBlob(SK_ED25519, edRaw, app);
    const data = signedData(signedMessage(ACT_TAG, canon(body)), SSHSIG_NAMESPACE);
    const rawSig = cryptoSign(null, skSignedData(app, 0x05, 1, data), ed.privateKey);
    const armored = armour(
      encodeSshsig({
        keyBlob,
        namespace: SSHSIG_NAMESPACE,
        sigBlob: signatureBlob(SK_ED25519, rawSig, 0x05, 1),
      }),
    );
    const form = { sshsig: armored, credential: edCredId };
    const refused = await w.h.post(BOB, `/defend/r/${act12(hash)}/paste`, form, pasteFormId(act12(hash)));
    expect(refused.status).toBe(422);
    expect(refused.body).toContain("The terminal signature does not verify");
    expect(await text(w.h, `console/defend/sigs/${hash}/${edCredId}.json`)).toBeNull();
    expect(w.h.bucket.objects.size).toBe(beforeBad);
    // Another keeper's key, a non-keeper, and garbage are refused, and nothing more is written.
    const before = w.h.bucket.objects.size;
    expect(
      (
        await w.h.post(
          BOB,
          `/defend/r/${act12(hash)}/paste`,
          { ...form, credential: w.a.credential_id },
          pasteFormId(act12(hash)),
        )
      ).status,
    ).toBe(403);
    expect((await w.h.post(NOKEY, `/defend/r/${act12(hash)}/paste`, form, pasteFormId(act12(hash)))).status).toBe(403);
    expect(
      (await w.h.post(BOB, `/defend/r/${act12(hash)}/paste`, { ...form, sshsig: "nonsense" }, pasteFormId(act12(hash))))
        .status,
    ).toBe(422);
    expect(w.h.bucket.objects.size).toBe(before);
  });

  it("refuses a paste when the policy does not name the terminal", async () => {
    const w = await world();
    const { hash } = await recordAct(w);
    const armored = `-----BEGIN SSH SIGNATURE-----\n${"U1NIU0lH".repeat(9)}\n${"U1NIU0lH".repeat(9)}\n-----END SSH SIGNATURE-----`;
    const res = await w.h.post(
      BOB,
      `/defend/r/${act12(hash)}/paste`,
      { sshsig: armored, credential: w.b?.credential_id ?? "" },
      pasteFormId(act12(hash)),
    );
    expect(res.status).toBe(409);
  });
});

describe("GET /defend, the status (3.20 'Routes'; observability fit 1.6 part 2)", () => {
  it.each([
    ["live", "live", 2],
    ["live", "frozen", 2],
    ["live", "synced", 1],
    ["live", "revoked", 1],
    ["synced", "revoked", 0],
  ] as const)("counts qualifying critical approvers with two confirmed keepers (%s, %s)", async (alice, bob, count) => {
    const { h, b } = await world();
    const authority = h.deps.authority;
    if (!authority || !b) throw new Error("missing authority");
    const state = await authority.fold();
    expect(state.roster.keepers.filter((k) => k.state === "confirmed")).toHaveLength(2);
    const keepers = state.roster.keepers.map((keeper) => {
      const kind = keeper.keeper_id === K1 ? alice : bob;
      return {
        ...keeper,
        credentials: keeper.credentials.map((c) =>
          kind === "synced"
            ? { ...c, key_class: "synced" as const, backup_eligible: true }
            : kind === "revoked"
              ? { ...c, state: "revoked" as const }
              : c,
        ),
      };
    });
    h.deps.authority = {
      ...authority,
      fold: async () => ({
        ...state,
        freezes:
          bob === "frozen"
            ? [
                {
                  credential_id: b.credential_id,
                  owner: K2,
                  by: K1,
                  in_force: true,
                  lifted_at: null,
                  lm: h.clock.now.getTime(),
                },
              ]
            : [],
        roster: { ...state.roster, keepers },
        policy: {
          ...state.policy,
          "assurance.critical_hold": 1800,
          "assurance.key_floor.defend_critical": "device_bound",
        },
      }),
    };
    const res = await h.get(ALICE, "/defend");
    expect(res.status).toBe(200);
    const card = /data-defend-approval-needs[\s\S]*?<\/section>/.exec(res.body)?.[0] ?? "";
    expect(card).toContain("A passkey kept on one device for critical steps");
    if (count === 2) {
      expect(card).toContain("2 approvers");
      expect(card).toContain("once both sign");
      expect(card).not.toContain("-minute countdown");
    } else {
      expect(card).not.toContain("2 approvers");
      if (count === 1) {
        expect(card).toContain("1 approver");
        expect(card).toContain("30-minute countdown");
        expect(card).toContain("15-minute countdown");
      } else {
        expect(card).toContain("No approver has a qualifying passkey");
        expect(card).not.toContain("-minute countdown");
      }
    }
    h.deps.defendDeployment = () => Promise.reject(new Error("unavailable"));
    const recovery = await h.get(ALICE, "/defend");
    expect(recovery.body).toContain('data-defend-canonical-state="read_failed"');
    expect(recovery.body).toContain(card);
  });

  it.each(["defend", "defend_critical"])(
    "uses the stricter passkey for hand-started standard steps when %s is higher",
    async (higher) => {
      const { h } = await world();
      const authority = h.deps.authority;
      if (!authority) throw new Error("missing authority");
      const state = await authority.fold();
      h.deps.authority = {
        ...authority,
        fold: async () => ({
          ...state,
          policy: {
            ...state.policy,
            "assurance.key_floor.authority": "device_bound",
            [`assurance.key_floor.${higher}`]: "attested_hardware",
          },
        }),
      };
      const res = await h.get(ALICE, "/defend");
      const card = /data-defend-approval-needs[\s\S]*?<\/section>/.exec(res.body)?.[0] ?? "";
      expect(card).toContain("A hardware security key for standard steps started by hand");
      expect(card).toContain("No approver has a qualifying passkey");
      expect(card).not.toMatch(/any passkey/i);
      if (higher === "defend_critical") {
        expect(card).toContain("A passkey kept on one device for immediate response plan steps");
        expect(card).toContain("A hardware security key for critical steps");
      } else {
        expect(card).toContain("A passkey kept on one device for critical steps");
        expect(card).toContain("2 approvers");
      }
    },
  );

  it("says Off when Defend is off, in the tile's own words", async () => {
    const w = await world();
    const fold = await w.h.deps.authority?.fold();
    if (fold === undefined) throw new Error("no fold");
    w.h.deps.authority = {
      ...(w.h.deps.authority as NonNullable<typeof w.h.deps.authority>),
      // Defend off is the fold's one reading, `defend`, as well as no genesis choice.
      fold: () => Promise.resolve({ ...fold, genesis_defend: null, defend: DEFEND_OFF }),
    };
    const res = await w.h.get(ALICE, "/defend");
    expect(res.status).toBe(200);
    expect(res.body).toContain(`data-tile-state="off"`);
    expect(res.body).toContain(">Off<");
    expect(res.body).toContain("2 approvers");
    expect(res.body).not.toContain("-minute countdown");
  });

  // The fold holds the genesis choice waiting for its A17 readback; `body` serves the signed bodies by hash.
  async function chosenWorld(body: (sha: string) => Promise<string | null>) {
    const w = await world();
    const fold = await w.h.deps.authority?.fold();
    if (fold === undefined) throw new Error("no fold");
    const as = (defend: typeof DEFEND_OFF) => {
      w.h.deps.authority = {
        ...(w.h.deps.authority as NonNullable<typeof w.h.deps.authority>),
        fold: () => Promise.resolve({ ...fold, defend }),
        body,
      };
    };
    as({ on: null, off_by: null, pending: [{ path: "readback" }] });
    return { w, as };
  }

  async function expectChosenPages(w: World): Promise<void> {
    for (const path of ["/defend", "/defend/orders"]) {
      const res = await w.h.get(ALICE, path);
      expect(res.status, path).toBe(200);
      if (path === "/defend") {
        expect(res.body).toContain("2 approvers");
        expect(res.body).not.toContain("-minute countdown");
      }
      expect(res.body, path).toContain(`data-tile-state="chosen"`);
      for (const s of [DEFEND_CHOSEN_WORDS.chosen, DEFEND_CHOSEN_WORDS.not_set_up])
        expect(res.body, path).toContain(escapeHtml(s));
      expect(res.body, path).toContain('<code class="mono">warden defend on</code> <button type="button" data-copy');
      expect(res.body, path).toContain("Runs on the setup machine");
      expect(res.body, path).not.toContain("first signature at");
      expect(res.body, path).not.toContain(">Off<");
      expect(res.body, path).not.toContain("Defend is off");
    }
  }

  it("says Defend was chosen in the first signature and names its set-up step while the choice waits", async () => {
    const created = JSON.stringify({ created: new Date(Date.UTC(2026, 10, 14, 10, 0)).toISOString() });
    const { w, as } = await chosenWorld(() => Promise.resolve(created));
    await expectChosenPages(w);
    // A write is refused as while Defend is off, in the same words, and nothing is written.
    const before = w.h.bucket.objects.size;
    const refused = await ask(w, "contain_role.0");
    expect(refused.status).toBe(404);
    expect(refused.body).toContain(escapeHtml(DEFEND_CHOSEN_WORDS.not_set_up));
    expect(refused.body).not.toContain("Defend is off");
    expect(w.h.bucket.objects.size).toBe(before);
    // A choice an applied on/off record superseded leaves nothing waiting: Off, as the fold says.
    as({ on: null, off_by: "d".repeat(64), pending: [] });
    const off = await w.h.get(ALICE, "/defend");
    expect(off.body).toContain(`data-tile-state="off"`);
    expect(off.body).not.toContain(escapeHtml(DEFEND_CHOSEN_WORDS.head));
    // A choice genesis carried without a Defend licence never starts: it is not told as chosen.
    as({ on: null, off_by: null, pending: [{ path: "readback" }, { path: "licence" }] });
    const never = await w.h.get(ALICE, "/defend");
    expect(never.body).not.toContain(`data-tile-state="chosen"`);
    expect(never.body).not.toContain(escapeHtml(DEFEND_CHOSEN_WORDS.next));
  });

  it("says the same when the signed bodies cannot be read or do not parse", async () => {
    for (const body of [
      () => Promise.reject(new Error("unreadable")),
      () => Promise.resolve("{not json"),
      () => Promise.resolve(null),
    ]) {
      const { w } = await chosenWorld(body);
      await expectChosenPages(w);
    }
  });

  it("says 'Ends in N min' and offers Renew for a live action inside its ending notice, and not before", async () => {
    const w = await world();
    const { hash } = await recordAct(w);
    const t = w.h.clock.now.getTime();
    await verified(w, hash, t - 60_000, t + 12 * 60_000, 2);
    await put(w, "defend/head.json", head([live(hash, t + 12 * 60_000)]));
    await put(w, probeKey(t), { v: 1, kind: "probe", key: probeKey(t) });
    const res = await w.h.get(ALICE, "/defend");
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain('<span class="warn" data-ending>Ends in 12 min</span>');
    expect(res.body).toContain(`<a class="button" href="/defend/a/${act12(hash)}">Renew</a>`);
    expect(ENDING_SOON_MS).toBe(ENDING_MIN_MS);
    const far = await world();
    const f = await recordAct(far);
    const tf = far.h.clock.now.getTime();
    await verified(far, f.hash, tf - 60_000, tf + 3_600_000, 2);
    await put(far, "defend/head.json", head([live(f.hash, tf + 3_600_000)]));
    await put(far, probeKey(tf), { v: 1, kind: "probe", key: probeKey(tf) });
    const body = (await far.h.get(ALICE, "/defend")).body;
    expect(body).not.toContain("data-ending");
    expect(body).toContain("Ends by itself in 60 minutes"); // A long box: the verifier wrote its ENDING notice an hour before (a quarter of the box), and the page says so too.
    const soon = await world();
    const sa = await recordAct(soon);
    const ts = soon.h.clock.now.getTime();
    await verified(soon, sa.hash, ts - 60_000, ts + 3_600_000, 1);
    await put(soon, "defend/head.json", head([live(sa.hash, ts + 3_600_000)]));
    await put(soon, ledgerKey(3), entry(3, "expiring", sa.hash, ts - 60_000, { expires_at: iso(ts + 3_600_000) }));
    await put(soon, probeKey(ts), { v: 1, kind: "probe", key: probeKey(ts) });
    const marked = (await soon.h.get(ALICE, "/defend")).body;
    expect(marked).toContain('<span class="warn" data-ending>Ends in 60 min</span>');
    expect(marked).toContain(`<a class="button" href="/defend/a/${act12(sa.hash)}">Renew</a>`);
  });

  it("shows live actions with their countdowns, the budget left today, pending actions and the verifier's check-in", async () => {
    const w = await world();
    const { hash } = await recordAct(w);
    const t = w.h.clock.now.getTime();
    await verified(w, hash, t - 60_000, t + 3_600_000, 2);
    await put(w, "defend/head.json", head([live(hash, t + 3_600_000)]));
    await put(w, probeKey(t), { v: 1, kind: "probe", key: probeKey(t) });
    const day = new Date(t).toISOString().slice(0, 10);
    await put(w, `defend/slots/manual_acts_per_day/${day}/00.json`, { v: 1 });
    const res = await w.h.get(ALICE, "/defend");
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain(`data-tile-state="on"`);
    expect(res.body).toContain("1 block in force");
    expect(res.body).toContain(`/defend/a/${act12(hash)}`);
    expect(res.body).toContain("Ends by itself in 60 minutes");
    expect(res.body).toContain("Blocks an approver starts by hand: 23 of 24 left today.");
    expect(res.body).toContain("Response plans signed today: 0 of 200.");
    expect(res.body).not.toContain(escapeHtml(DEFEND_PAGE_WORDS.waiting_signed));
    // A budget is a count of slots, never a metric.
    expect(res.body).not.toContain("wardensec.defend");
  });

  it("puts an overdue revert in red, ahead of 'on', and a pause ahead of both", async () => {
    const w = await world();
    const t = w.h.clock.now.getTime();
    const { hash } = await recordAct(w);
    await verified(w, hash, t - 3600000, t - 20 * 60000, 2);
    await put(w, "defend/head.json", head([live(hash, t - 20 * 60000)]));
    const res = await w.h.get(ALICE, "/defend");
    expect(res.body).toContain(`data-tile-state="revert_overdue"`);
    expect(res.body).toContain('class="bad"');
    const p = await world();
    await put(p, "defend/head.json", head([], { by: "keeper", until: iso(t + 600_000) }));
    expect((await p.h.get(ALICE, "/defend")).body).toContain(`data-tile-state="paused"`);
  });

  /** The state of Defend in the index and in the search of Settings, which say what the section says. */
  async function shortly(w: World) {
    const index = (await w.h.get(ALICE, "/settings")).body;
    const found = (await w.h.get(ALICE, "/settings?find=defend")).body;
    const says = [
      /<a href="\/settings\?tab=defend">Defend<\/a> <span>([^<]*)/.exec(index)?.[1],
      /Defend › <a href="\/settings\?tab=defend">Defend<\/a>: ([^<]*)/.exec(found)?.[1],
    ];
    return { says, bodies: [index, found] };
  }

  it("shows the verifier's own pause and its Resume on Settings, and the way there on Defend", async () => {
    const w = await world();
    const t = w.h.clock.now.getTime();
    const by = { by: "deviation" };
    await put(w, ledgerKey(2), entry(2, "deviation", H("a"), t - 61_000));
    await put(w, ledgerKey(3), entry(3, "paused", H("a"), t - 60_000, { pause: by }));
    await put(w, "defend/head.json", head([], by));
    const settings = await w.h.get(ALICE, "/settings?tab=defend");
    expect(settings.status).toBe(200);
    expect(settings.body).toContain(escapeHtml(DEFEND_WORDS.verifier_paused));
    expect(settings.body).toContain('action="/authority/defend.resume/draft"');
    const defend = (await w.h.get(ALICE, "/defend")).body;
    expect(defend).toContain(escapeHtml(DEFEND_WORDS.verifier_paused));
    expect(defend).toMatch(/<a [^>]*href="\/settings#s-defend"[^>]*>Resume in Settings<\/a>/);
    expect((await shortly(w)).says).toEqual(["Paused", "Paused"]);
    // The ledger is ahead of a head not rewritten yet: a pause it has ended is not shown.
    await put(w, ledgerKey(4), entry(4, "resumed", H("a"), t - 1000));
    expect((await shortly(w)).says).toEqual(["On", "On"]);
    const after = (await w.h.get(ALICE, "/settings?tab=defend")).body;
    expect(after).not.toContain(escapeHtml(DEFEND_WORDS.verifier_paused));
    expect(after).toContain('action="/authority/defend.pause/draft"');
  });

  it.each([
    ["fails to read", () => Promise.reject(new Error("throttled")), "unavailable"],
    ["is not JSON", () => Promise.resolve(Buffer.from("{not json")), "unreadable"],
    ["is JSON of another shape", () => Promise.resolve(Buffer.from("{}")), "unreadable"],
  ])("never says On in Settings for a paused Defend whose head %s", async (_, broken, cause) => {
    const w = await world();
    const by = { by: "deviation" };
    await put(w, ledgerKey(3), entry(3, "paused", H("a"), w.h.clock.now.getTime() - 60_000, { pause: by }));
    await put(w, "defend/head.json", head([], by));
    const warning = `data-read-source="defendHolds" data-read-cause="${cause}"`;
    const before = await shortly(w);
    expect(before.says).toEqual(["Paused", "Paused"]);
    for (const body of before.bodies) expect(body).not.toContain('data-read-source="defendHolds"');
    expect((await w.h.get(ALICE, "/settings?tab=defend")).body).toContain("<b>Paused</b>");
    const { getBytes } = w.h.state;
    const at = key(w.h, "defend/head.json");
    w.h.state.getBytes = (k, ...rest) => (k === at ? broken() : getBytes.call(w.h.state, k, ...rest));
    const after = await shortly(w);
    expect(after.says).toEqual(["On, pause not known", "On, pause not known"]);
    for (const body of after.bodies) expect(body).toContain(warning);
    const section = (await w.h.get(ALICE, "/settings?tab=defend")).body;
    expect(section).toContain("<b>On, pause not known</b>");
    expect(section).not.toContain("Ready (standing orders off)");
    expect(section).not.toContain(escapeHtml(DEFEND_WORDS.on));
    expect(section).toContain(escapeHtml(DEFEND_WORDS.pause_unread));
    expect(section).toContain(warning);
    w.h.state.getBytes = getBytes;
    const recovered = (await w.h.get(ALICE, "/settings?tab=defend")).body;
    expect(recovered).toContain("<b>Paused</b>");
    expect(recovered).not.toContain("On, pause not known");
  });

  async function afterDeployment() {
    const w = await world();
    // The console fixture predates this ledger. Read heartbeats after the founding
    // record and its first-check window, once both approvers are confirmed.
    w.h.clock.now = new Date(w.L.t);
    return w;
  }

  it("reads the verifier's tick from its own heartbeat, dated by the store, ahead of the daily run", async () => {
    const w = await afterDeployment();
    const t = w.h.clock.now.getTime();
    await w.h.state.putBytesConditional(key(w.h, HEARTBEAT_REL), heartbeatBytes("1.0.0"), "application/json", {
      ifNoneMatch: true,
    });
    w.h.bucket.lastModified.set(key(w.h, HEARTBEAT_REL), t - 38_000);
    const res = await w.h.get(ALICE, "/defend");
    expect(res.body).toContain(`data-tile-state="on"`);
    expect(res.body).toContain("self-check reported 38 s ago");
    // An object off the heartbeat's fixed shape says nothing.
    const bad = await afterDeployment();
    await bad.h.state.putBytesConditional(key(bad.h, HEARTBEAT_REL), Buffer.from("{}"), "application/json", {
      ifNoneMatch: true,
    });
    bad.h.bucket.lastModified.set(key(bad.h, HEARTBEAT_REL), t - 38_000);
    expect((await bad.h.get(ALICE, "/defend")).body).toContain(`data-tile-state="silent"`);
  });

  describe("under a pause, on both pages", () => {
    const KEPT = { by: "deviation" };
    const RESUME = 'action="/authority/defend.resume/draft"';
    const says = (body: string, words: string) => body.includes(escapeHtml(words));
    async function pages(w: World) {
      const [defend, settings] = [await w.h.get(ALICE, "/defend"), await w.h.get(ALICE, "/settings?tab=defend")];
      expect([defend.status, settings.status]).toEqual([200, 200]);
      return [defend.body, settings.body] as const;
    }
    /** A verifier that checked in 38 s ago, then an approver's signed pause. */
    async function signedPause() {
      const w = await afterDeployment();
      w.L.put("defend.pause", K1, { reason: "Hold." }, { key: w.a, link: "anchor" });
      w.h.clock.now = new Date(w.L.t + 60_000);
      const beat = key(w.h, HEARTBEAT_REL);
      await w.h.state.putBytesConditional(beat, heartbeatBytes("1.0.0"), "application/json", { ifNoneMatch: true });
      w.h.bucket.lastModified.set(beat, w.h.clock.now.getTime() - 38_000);
      return w;
    }

    it("says an approver's signed pause alone, over a healthy check-in", async () => {
      const w = await signedPause();
      const both = await pages(w);
      expect(both[0]).toContain('data-tile-state="paused"');
      expect(both[1]).toContain(RESUME);
      for (const body of both) {
        expect(says(body, DEFEND_WORDS.paused_signed)).toBe(true);
        expect(says(body, DEFEND_WORDS.verifier_paused)).toBe(false);
        expect(says(body, DEFEND_WORDS.pause_unread)).toBe(false);
      }
    });

    it("reads a signed pause at part of a second", async () => {
      const w = await signedPause();
      const id = await planned(w);
      const at = w.h.clock.now.getTime();
      await sameWithinTheSecond(w.h, at);
      w.h.clock.now = new Date(at + 437);
      for (const body of await pages(w)) expect(says(body, DEFEND_WORDS.paused_signed)).toBe(true);
      const review = await w.h.get(ALICE, `/defend/p/${id}`);
      expect(review.status).toBe(200);
      expect(says(review.body, ACT_TIMELINE_WORDS.paused)).toBe(true);
    });

    it("says each cause when the verifier's own pause and a signed one overlap", async () => {
      const w = await signedPause();
      const t = w.h.clock.now.getTime();
      await put(w, ledgerKey(3), entry(3, "paused", H("a"), t - 60_000, { pause: KEPT }));
      await put(w, "defend/head.json", head([], KEPT));
      for (const body of await pages(w))
        expect([DEFEND_WORDS.verifier_paused, DEFEND_WORDS.paused_signed].map((x) => says(body, x))).toEqual([
          true,
          true,
        ]);
    });

    /** Entries 0 to 3 end on a pause that followed a resume; `unread` fail to read. */
    async function lagging(unread: readonly number[], later: readonly string[] = [], paused: Json = KEPT) {
      const w = await world();
      const t = w.h.clock.now.getTime();
      for (const [i, kind] of ["paused", "resumed", "deviation", "paused", ...later].entries())
        await put(
          w,
          ledgerKey(i),
          entry(i, kind, H("a"), t - (20 - i) * 60_000, kind === "paused" ? { pause: KEPT } : {}),
        );
      await put(w, "defend/head.json", head([], paused));
      const { getBytes } = w.h.state;
      const keys = new Set(unread.map((n) => key(w.h, ledgerKey(n))));
      w.h.state.getBytes = (k, ...rest) =>
        keys.has(k) ? Promise.reject(new Error("throttled")) : getBytes.call(w.h.state, k, ...rest);
      return pages(w);
    }

    it.each([
      ["the pause itself is unread", [3], [], KEPT, true, true],
      ["every entry is read", [], [], KEPT, true, false],
      ["an older entry than the pause is unread", [1], [], KEPT, true, false],
      ["a newer resume follows a lagging head", [], ["resumed"], KEPT, false, false],
      ["a newer resume is read past the unread pause", [3], ["resumed"], KEPT, false, false],
      ["an entry between the head and a newer resume is unread", [4], ["deviation", "resumed"], KEPT, true, true],
      ["the entry past a head with no pause is unread", [4], ["paused"], null, false, true],
    ] as [string, number[], string[], Json, boolean, boolean][])(
      "keeps the head's pause unless a proven newer entry ends it: %s",
      async (_, unread, later, paused, stands, incomplete) => {
        const both = await lagging(unread, later, paused);
        for (const body of both) {
          expect(says(body, DEFEND_WORDS.verifier_paused)).toBe(stands);
          expect(says(body, DEFEND_WORDS.pause_unread)).toBe(incomplete);
        }
        expect(both[1].includes(RESUME)).toBe(stands);
      },
    );
  });

  it("counts a signed response plan against the plans' own daily slots, not an approver's hand-started acts", async () => {
    const w = await world();
    const t = w.h.clock.now.getTime();
    const day = new Date(t).toISOString().slice(0, 10);
    await put(w, `defend/slots/plans_per_day/${day}/00.json`, { v: 1 });
    const res = await w.h.get(ALICE, "/defend");
    expect(res.body).toContain("Response plans signed today: 1 of 200.");
    expect(res.body).toContain("Blocks an approver starts by hand: 24 of 24 left today.");
  });

  it("says plainly when the verifier has not checked in this hour", async () => {
    const w = await afterDeployment();
    const res = await w.h.get(ALICE, "/defend");
    expect(res.body).toContain(`data-tile-state="silent"`);
    expect(res.body).toContain("self-check has not reported this hour.");
    // the title is the page head, not a card around a box.
    expect(res.body).toMatch(/<header class="page-head defend-head"><h1>Defend<\/h1>/);
  });

  // the tile reads the verifier's tick from the newest full run's anchor, as Health does; a tick older than the hour
  // says nothing about now, and the probe decides.
  it("shows the scheduled scan age the newest run read, and only while it is within the hour", async () => {
    const run = (startedMs: number, tick_age_s: number) => {
      const d = baseDraft();
      d.run_id = ulid(900);
      d.started = new Date(startedMs).toISOString();
      d.scheduled_for = new Date(startedMs - 60_000).toISOString();
      d.sealed_at = new Date(startedMs + 300_000).toISOString();
      d.integrity = {
        ...d.integrity,
        defend: { seq: 4, live: 0, applied_24h: 0, reverted_24h: 0, paused: false, tick_age_s },
      };
      return buildTelemetry(d, { scopeSize: 50 });
    };
    const w = await afterDeployment();
    const t = w.h.clock.now.getTime();
    w.h.deps.healthDetail = async () => ({ runs: [run(t - 600_000, 42)], self: null });
    const res = await w.h.get(ALICE, "/defend");
    expect(res.body).toContain(`data-tile-state="on"`);
    expect(res.body).toContain("self-check reported 642 s ago");
    const old = await afterDeployment();
    old.h.deps.healthDetail = async () => ({ runs: [run(t - 2 * 3_600_000, 42)], self: null });
    expect((await old.h.get(ALICE, "/defend")).body).toContain(`data-tile-state="silent"`);
    const none = await afterDeployment();
    none.h.deps.healthDetail = () => Promise.reject(new Error("unreadable"));
    expect((await none.h.get(ALICE, "/defend")).body).toContain(`data-tile-state="silent"`);
  });

  it("declares exactly the states the page draws, as the Defend Health tile", () => {
    const tile = DEFEND_CONTRACT.health.find((x) => x.tile === "defend");
    expect(tile?.states).toEqual(DEFEND_TILE_STATES);
    expect(Object.keys(DEFEND_TILE_STATES).sort()).toEqual([
      "chosen",
      "off",
      "on",
      "paused",
      "revert_overdue",
      "silent",
      "starting",
    ]);
    for (const r of ["/defend", "/defend/a/:act", "/defend/r/:act", "/defend/r/:act/paste"])
      expect(DEFEND_CONTRACT.console_routes as readonly string[]).toContain(r);
  });

  it("is in the rail as Defend", async () => {
    const w = await world();
    expect((await w.h.get(ALICE, "/")).body).toContain('href="/defend"');
  });
});

// (items 4 to 6): the act page's confirmation field, the confirmation warrant handed to the signer, the signer's return
// filed where the verifier reads it, and "Who must sign" counted as the verifier counts.

const WORDS = SEAL_WORDS.slice(200, 204);

async function confirmLink(w: World, hash: string, email = BOB, words = WORDS.join(" ")) {
  const res = await w.h.post(email, `/defend/a/${act12(hash)}/confirm`, { words }, confirmFormId(act12(hash)));
  return { res, link: res.status === 200 ? signerLink(res) : null };
}

function confirmReply(body: string, key: Key, sig: Obj = webauthnSig(key, CONFIRM_TAG, body)): string {
  return canon({ v: 1, body_c14n: body, sigs: [sig] });
}

describe("the confirmation field and warrant", () => {
  it.each([true, false])("tells the original signer when a different approver must confirm (solo %s)", async (solo) => {
    const w = await world({ solo });
    const { hash } = await recordAct(w, { ...CRITICAL, quorum: solo ? 1 : 2 });
    const { link } = await confirmLink(w, hash, ALICE);
    if (!link) throw new Error("no link");
    for (const duplicate of [false, true]) {
      const res = await w.h.post(ALICE, "/defend/confirm/decide", {
        intent: link.intent,
        record: confirmReply(link.body, w.a),
      });
      expect(res.status, res.body).toBe(200);
      if (solo) {
        expect(res.body).toContain(duplicate ? "Already recorded" : "Confirmation recorded");
        expect(res.body).not.toContain("A second approver is needed");
      } else {
        expect(res.body).toContain("A second approver is needed");
        expect(res.body).toContain("a different approver must enter the four words");
      }
    }
    expect(await text(w.h, confirmRequestKey(hash, w.a.credential_id, confirmHash(link.body)))).not.toBeNull();
  });

  it("offers an approver the four-word field on a waiting action, and a viewer none", async () => {
    const w = await world();
    const { hash } = await recordAct(w);
    const page = (await w.h.get(BOB, `/defend/a/${act12(hash)}`)).body;
    expect(page).toContain(`action="/defend/a/${act12(hash)}/confirm"`);
    expect(page).toContain('name="words"');
    expect(page.match(/Confirm with your passkey/g)).toHaveLength(1);
    expect((await w.h.get(VIEWER, `/defend/a/${act12(hash)}`)).body).not.toContain('name="words"');
  });

  it("hands the signer a defend.confirm body for this action, the typed words, the action's not_after and the return", async () => {
    const w = await world();
    const { hash, body } = await recordAct(w);
    const { res, link } = await confirmLink(w, hash, BOB, `  ${WORDS.join("  ").toUpperCase()} `);
    expect(res.status, res.body).toBe(200);
    if (link === null || w.b === null) throw new Error("no link");
    expect(link.return).toBe("/defend/confirm/decide");
    expect(link.credentials.map((c) => c.id)).toEqual([w.b.credential_id]);
    const c = JSON.parse(link.body) as Obj;
    expect(link.body).toBe(canon(c));
    expect(c).toEqual({
      v: 1,
      kind: "defend.confirm",
      hub_account: body.hub_account_id,
      instance: body.instance_id,
      act_hash: hash,
      words: WORDS,
      not_after: body.not_after,
    });
    expect(readConfirm(c as Json, "confirm", SEAL_WORDS)).toBeDefined();
  });

  it("refuses words that are not four seal words, and a non-keeper, writing nothing", async () => {
    const w = await world();
    const { hash } = await recordAct(w);
    const before = w.h.bucket.objects.size;
    for (const words of ["", "one two three", "correct horse battery staple", `${WORDS.join(" ")} ${WORDS[0]}`]) {
      expect((await confirmLink(w, hash, BOB, words)).res.status, words).toBe(422);
    }
    expect((await confirmLink(w, hash, NOKEY)).res.status).toBe(403);
    expect(w.h.bucket.objects.size).toBe(before);
  });

  it("files the signer's return write-once where the verifier reads confirmations, by the approver's own key", async () => {
    const w = await world();
    const { hash } = await recordAct(w);
    const { link } = await confirmLink(w, hash);
    if (link === null || w.b === null) throw new Error("no link");
    // A forged confirmation signature is refused with 422 before writing, burning no attempt slot.
    const beforeBadConfirm = w.h.bucket.objects.size;
    expect(
      (
        await w.h.post(BOB, "/defend/confirm/decide", {
          intent: link.intent,
          record: confirmReply(link.body, w.b, dummySig(w.b.credential_id)),
        })
      ).status,
    ).toBe(422);
    expect(w.h.bucket.objects.size).toBe(beforeBadConfirm);

    const res = await w.h.post(BOB, "/defend/confirm/decide", {
      intent: link.intent,
      record: confirmReply(link.body, w.b),
    });
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("Confirmation recorded");
    const stored = await text(w.h, confirmRequestKey(hash, w.b.credential_id, confirmHash(link.body)));
    expect(JSON.parse(stored ?? "{}")).toMatchObject({ body: JSON.parse(link.body), sig: { kind: "webauthn" } });
    expect(stored).toBe(canon(JSON.parse(stored ?? "{}") as Json));
    const again = await w.h.post(BOB, "/defend/confirm/decide", {
      intent: link.intent,
      record: confirmReply(link.body, w.b),
    });
    expect(again.body).toContain("Already recorded");
    const before = w.h.bucket.objects.size;
    const other = await w.h.post(BOB, "/defend/confirm/decide", {
      intent: link.intent,
      record: confirmReply(link.body, w.a),
    });
    expect(other.status).toBe(403);
    expect(w.h.bucket.objects.size).toBe(before);
  });

  it("files a retyped confirmation beside the first, and stops at the verifier's attempt count", async () => {
    const w = await world();
    const { hash } = await recordAct(w);
    if (w.b === null) throw new Error("no second approver");
    const sets = [0, 1, 2, 3].map((i) => SEAL_WORDS.slice(300 + 4 * i, 304 + 4 * i).join(" "));
    const file = async (words: string) => {
      const { link } = await confirmLink(w, hash, BOB, words);
      if (link === null || w.b === null) throw new Error("no link");
      const res = await w.h.post(BOB, "/defend/confirm/decide", {
        intent: link.intent,
        record: confirmReply(link.body, w.b),
      });
      return { res, link };
    };
    const first = await file(sets[0] as string);
    expect(first.res.body).toContain("Confirmation recorded");
    const second = await file(sets[1] as string);
    expect(second.res.status, second.res.body).toBe(200);
    expect(second.res.body).toContain("Confirmation recorded");
    expect(await text(w.h, confirmRequestKey(hash, w.b.credential_id, confirmHash(first.link.body)))).not.toBeNull();
    expect(await text(w.h, confirmRequestKey(hash, w.b.credential_id, confirmHash(second.link.body)))).not.toBeNull();
    expect((await file(sets[2] as string)).res.body).toContain("Confirmation recorded");
    const before = w.h.bucket.objects.size;
    const fourth = await file(sets[3] as string);
    expect(fourth.res.status).toBe(409);
    expect(fourth.res.body).toContain("already confirmed this action 3 times");
    expect(w.h.bucket.objects.size).toBe(before);
    // The same words again are the same filing.
    expect((await file(sets[0] as string)).res.body).toContain("Already recorded");
  });

  it("counts 'Who must sign' as the verifier does: in v1.0 every new act has its second reading", async () => {
    const two = await world();
    const a = await planned(two);
    const twoBody = (await two.h.get(ALICE, `/defend/p/${a}`)).body;
    expect(twoBody).toContain("You, then another approver confirms.");
    expect(twoBody).toContain("Undoing early takes a signature by another approver.");
    const solo = await world({ solo: true });
    const b = await planned(solo, { ...CRITICAL, quorum: 1 });
    const soloBody = (await solo.h.get(ALICE, `/defend/p/${b}`)).body;
    const hold = FLOORS.holds["defend.act.solo_keeper"].hold_s / 60;
    const early = FLOORS.holds["defend.act.early_revert"].hold_s / 60;
    expect(soloBody).toContain(
      `You, then the four words from the Warden email; it takes effect ${hold} minutes later, because you are the only approver. With a second approver, their confirmation replaces that wait.`,
    );
    expect(soloBody).toContain(
      `With one approver, undoing early takes the four words from the Warden email and then ${early} minutes.`,
    );
    expect(soloBody).not.toContain("Any approver can undo it sooner");
  });
});

// Undo now, Renew and Undo all draft a plan request for a live act (.3), reviewed and signed through the same plan path
// as any act;: the licence strip on /defend;: the caps come from the fold's one Defend reading.
describe("Undo, Renew and Undo all", () => {
  async function liveAct(w: World) {
    const { hash, body } = await recordAct(w);
    const now = w.h.clock.now.getTime();
    await verified(w, hash, now, now + 3_600_000);
    await put(w, "defend/head.json", { ...head([live(hash, now + 3_600_000)]), seq: 1 });
    return { hash, body };
  }

  it.each(["paused", "disabled", "class off"] as const)(
    "signs and files only live references while %s",
    async (mode) => {
      const w = await world();
      const { hash } = await liveAct(w);
      const a12 = act12(hash);
      const applyId = await planned(w);
      const apply = (await signed(w, applyId)).link;
      const authority = w.h.deps.authority;
      if (authority === undefined) throw new Error("missing authority");
      const state = await authority.fold();
      const on = state.defend.on;
      if (on === null) throw new Error("Defend fixture is off");
      w.h.deps.authority = {
        ...authority,
        fold: async () => ({
          ...state,
          defend_paused_by_recovery: mode === "paused",
          defend:
            mode === "disabled"
              ? { ...DEFEND_OFF, off_by: H("d") }
              : { ...state.defend, on: mode === "class off" ? { ...on, classes: ["contain"] } : on },
        }),
      };
      const review = await w.h.get(ALICE, `/defend/p/${applyId}`);
      expect(review.body).not.toContain(`action="/defend/p/${applyId}/sign"`);
      expect(review.body).toContain("undo or renew");
      expect((await w.h.post(ALICE, `/defend/p/${applyId}/sign`, {}, signFormId(applyId))).status).toBe(409);
      expect(
        (
          await w.h.post(ALICE, "/defend/decide", {
            intent: apply.intent,
            record: reply(apply.body, w.a),
          })
        ).status,
      ).toBe(409);
      for (const intent of ["revert", "renew"] as const) {
        const path = intent === "revert" ? "undo" : "renew";
        const form = intent === "revert" ? undoFormId(a12) : renewFormId(a12);
        const id = planIdOf(await w.h.post(ALICE, `/defend/a/${a12}/${path}`, { note: "Reviewed." }, form));
        await answer(w, id, { intent, at: iso(w.h.clock.now.getTime()), ...CRITICAL });
        expect((await w.h.get(ALICE, `/defend/p/${id}`)).body).toContain(`action="/defend/p/${id}/sign"`);
        const { link } = await signed(w, id);
        const filed = await w.h.post(ALICE, "/defend/decide", {
          intent: link.intent,
          record: reply(link.body, w.a),
        });
        expect(filed.status, filed.body).toBe(200);
        const body = JSON.parse(link.body);
        const key = `console/defend/acts/${hourOf(Date.parse(body.created))}/${actHash(link.body)}.json`;
        expect(JSON.parse((await text(w.h, key)) ?? "null").body).toMatchObject({ intent, act_ref: hash });
        const confirmation = await confirmLink(w, actHash(link.body));
        if (confirmation.link === null || w.b === null) throw new Error("missing confirmation warrant");
        const recorded = await w.h.post(BOB, "/defend/confirm/decide", {
          intent: confirmation.link.intent,
          record: confirmReply(confirmation.link.body, w.b),
        });
        expect(recorded.status, recorded.body).toBe(200);
      }
    },
  );

  it("names the rule that prevents rehearsing an undo instead of suggesting a retry", async () => {
    const w = await world();
    const { hash } = await liveAct(w);
    const id12 = act12(hash);
    const id = planIdOf(await w.h.post(ALICE, `/defend/a/${id12}/undo`, { note: "Reviewed." }, undoFormId(id12)));
    await answer(w, id, { intent: "revert", at: iso(w.h.clock.now.getTime()), ...CRITICAL });
    const r = await w.h.post(ALICE, `/defend/p/${id}/drill`, {}, `defend:drill:${id}`);
    expect(r.status).toBe(409);
    expect(r.body).toContain("<h1>Undo and renewal require a real approval</h1>");
    expect(r.body).not.toContain("practice check did not finish");
  });

  it("files a revert request naming the action and its items, and opens its review", async () => {
    const w = await world();
    const { hash, body } = await liveAct(w);
    const a12 = act12(hash);
    const res = await w.h.post(ALICE, `/defend/a/${a12}/undo`, { note: "Done with it." }, undoFormId(a12));
    const id = planIdOf(res);
    const req = JSON.parse((await text(w.h, requestKey(id, w.h.clock.now))) ?? "null") as Obj;
    expect(() => readPlanRequest(req)).not.toThrow();
    expect(req).toMatchObject({ intent: "revert", act_ref: hash, evidence: { kind: "keeper_statement" } });
    const items = ((body.plan as Obj).items as Obj[]).map((i) => ({
      action: i.action,
      target: i.target,
      time_box_s: i.time_box_s,
    }));
    expect(req.items).toEqual(items);
  });

  it("files a renew request the same way", async () => {
    const w = await world();
    const { hash } = await liveAct(w);
    const a12 = act12(hash);
    const id = planIdOf(await w.h.post(ALICE, `/defend/a/${a12}/renew`, { note: "Still needed." }, renewFormId(a12)));
    const req = JSON.parse((await text(w.h, requestKey(id, w.h.clock.now))) ?? "null") as Obj;
    expect(req).toMatchObject({ intent: "renew", act_ref: hash });
  });

  it("offers Undo now and Renew on the action page to an approver only, and refuses one without a why", async () => {
    const w = await world();
    const { hash } = await liveAct(w);
    const a12 = act12(hash);
    const page = (await w.h.get(ALICE, `/defend/a/${a12}`)).body;
    expect(page).toContain(`action="/defend/a/${a12}/undo"`);
    expect(page).toContain(`action="/defend/a/${a12}/renew"`);
    expect((await w.h.get(VIEWER, `/defend/a/${a12}`)).body).not.toContain(`/defend/a/${a12}/undo"`);
    const res = await w.h.post(ALICE, `/defend/a/${a12}/undo`, { note: "" }, undoFormId(a12));
    expect(res.status).toBe(422);
    expect((await w.h.post(VIEWER, `/defend/a/${a12}/undo`, { note: "x" }, undoFormId(a12))).status).toBe(403);
  });

  it("Undo all drafts one revert per action held, each with its review link", async () => {
    const w = await world();
    const { hash } = await liveAct(w);
    const res = await w.h.post(ALICE, "/defend/undo-all", { note: "Stand everything down." }, UNDO_ALL_FORM);
    expect(res.status, res.body).toBe(200);
    const links = [...res.body.matchAll(/href="\/defend\/p\/([0-9A-HJKMNP-TV-Z]{26})"/g)].map((m) => m[1] ?? "");
    expect(links).toHaveLength(1);
    const req = JSON.parse((await text(w.h, requestKey(links[0] ?? "", w.h.clock.now))) ?? "null") as Obj;
    expect(req).toMatchObject({ intent: "revert", act_ref: hash });
  });

  // A plan step is a live head item whose act12 is the plan's, with no stored act request. Undo all must not
  // stop at it with a 404 after filing earlier reverts whose links were never shown.
  it("Undo all files every action it can, shows each link, and says why a plan step was not filed", async () => {
    const w = await world();
    const { hash } = await recordAct(w);
    const plan = "a".repeat(64);
    const exp = w.h.clock.now.getTime() + 3_600_000;
    const at = w.h.clock.now.getTime();
    const vector = JSON.parse(
      readFileSync(new URL("../../verifier/plan/__vectors__/plans/00.json", import.meta.url), "utf8"),
    );
    const parsed = parsePlan(vector.text);
    if (!parsed.ok || !parsed.value.steps[0]) throw new Error("Missing plan step");
    const step = parsed.value.steps[0];
    const { i, ...forward } = step.binding.forward[0] as Obj;
    const call = {
      ...forward,
      item: 1,
      step: Number(i),
      session: firingCall(fire(at, H("a"), iso(at).slice(0, 10), 1), at).session,
    };
    await put(
      w,
      ledgerKey(0),
      entry(0, "plan_cursor", plan, at, {
        expires_at: iso(exp),
        cursor: {
          tranche: "now",
          n: 1,
          act: step.act,
          target_sha256: H("e"),
          class: step.class,
          forward: step.binding.forward as Json[],
        },
      }),
    );
    await put(w, ledgerKey(1), entry(1, "read_back_ok", plan, at, { call }));
    await verified(w, hash, at, exp, 2);
    // The plan step is listed before the act, so an early return would hide the act's link.
    await put(w, "defend/head.json", { ...head([{ ...live(plan, exp), item: 1 }, live(hash, exp)]), seq: 3 });
    const res = await w.h.post(ALICE, "/defend/undo-all", { note: "Stand everything down." }, UNDO_ALL_FORM);
    expect(res.status, res.body).toBe(200);
    const links = [...res.body.matchAll(/href="\/defend\/p\/([0-9A-HJKMNP-TV-Z]{26})"/g)].map((m) => m[1] ?? "");
    expect(links).toHaveLength(1);
    const req = JSON.parse((await text(w.h, requestKey(links[0] ?? "", w.h.clock.now))) ?? "null") as Obj;
    expect(req).toMatchObject({ intent: "revert", act_ref: hash });
    expect(res.body).toContain('data-undo-refused="plan_step"');
    expect(res.body).toContain(`<code>${plan.slice(0, 12)}</code>`);
    expect(res.body).not.toContain("No such action");
    // Undo and Renew of the plan step alone say what it is instead of "No such act".
    const a12 = plan.slice(0, 12);
    for (const [path, form] of [
      ["undo", undoFormId(a12)],
      ["renew", renewFormId(a12)],
    ] as const) {
      const one = await w.h.post(ALICE, `/defend/a/${a12}/${path}`, { note: "x" }, form);
      expect(one.status, one.body).toBe(409);
      expect(one.body).toContain("step of a response plan");
    }
  });

  // "Undo all from last night" names the order and the night (the morning report's undo_all); it drafts an undo only
  // for that order's firings of that night, each from the act body on its `standing_fired` entry.
  it("Undo all from last night drafts an undo only for that order's firings of that night", async () => {
    const w = await world();
    const now = w.h.clock.now.getTime();
    const A = "a1".repeat(32);
    const B = "b2".repeat(32);
    const firings = [
      fire(now, A, "2026-10-19", 1),
      fire(now, A, "2026-10-19", 2),
      fire(now, A, "2026-10-18", 3),
      fire(now, B, "2026-10-19", 4),
    ];
    for (const [n, f] of firings.entries()) {
      await put(
        w,
        ledgerKey(n),
        entry(n, "standing_fired", f.act.act_hash, now - 3_000_000, {
          order: f.order,
          delivery: "eventbridge",
          event: f.event,
          firing: f.act.body,
          expires_at: f.act.expires_at,
        }),
      );
    }
    for (const [n, f] of firings.entries()) {
      const seq = firings.length + n;
      await put(w, ledgerKey(seq), entry(seq, "read_back_ok", f.act.act_hash, now, { call: firingCall(f, now) }));
    }
    const exp = now + 3_600_000;
    await put(w, "defend/head.json", {
      ...head(firings.map((f) => live(f.act.act_hash, exp))),
      seq: 2 * firings.length - 1,
    });
    const form = { note: "Last night was us.", order: A.slice(0, 12), night: "2026-10-19" };
    const res = await w.h.post(ALICE, "/defend/undo-all", form, UNDO_ALL_FORM);
    expect(res.status, res.body).toBe(200);
    const links = [...res.body.matchAll(/href="\/defend\/p\/([0-9A-HJKMNP-TV-Z]{26})"/g)].map((m) => m[1] ?? "");
    expect(links).toHaveLength(2);
    const refs = [];
    for (const id of links) {
      const req = JSON.parse((await text(w.h, requestKey(id, w.h.clock.now))) ?? "null") as Obj;
      expect(() => readPlanRequest(req)).not.toThrow();
      expect(req.intent).toBe("revert");
      refs.push(req.act_ref);
    }
    expect(refs.sort()).toEqual([firings[0]?.act.act_hash, firings[1]?.act.act_hash].sort());
    // Half a filter would undo more than the keeper asked: refused, nothing written.
    const half = await w.h.post(ALICE, "/defend/undo-all", { note: "x", order: A.slice(0, 12) }, UNDO_ALL_FORM);
    expect(half.status).toBe(422);
  });

  it("shows the licence strip on /defend when the licence in the ledger lacks Defend", async () => {
    const w = await world();
    // genesis carries a Defend licence (Defend needs one to turn on); past its expiry the licence in the ledger does
    // not include Defend, while Defend stays on, so the strip says so with the plan link.
    w.L.wait(301 * DAY);
    const page = (await w.h.get(ALICE, "/defend")).body;
    expect(page).toContain("data-licence-strip");
    expect(page).toContain('href="/settings#licence"');
  });
});

// fix: the /defend standing-orders card counts what the verifier holds in force (`ordersInForce`), never every applied
// defend.order decision: an expired, ended or Defend-off order keeps status "applied" but fires nothing.
describe("GET /defend, the standing-orders card", () => {
  const NIGHTLY = new URLSearchParams([
    [DEFEND_FORM_FIELD, "1"],
    ["order_name", "night-watch"],
    ["order_window", "nightly"],
    ["order_start", "22:00"],
    ["order_end_time", "07:00"],
    ["order_zone", "Europe/Lisbon"],
    ["order_regions", "us-east-1"],
    ["order_may_contain", `arn:aws:iam::${ACCOUNT}:user/ci AIDAEXAMPLECI0000000`],
    ["order_automation", `arn:aws:iam::${ACCOUNT}:role/rotation`],
    ["order_per_night", "2"],
    ["order_targets", "5"],
    ["order_days", "30"],
  ]);
  /** Issues night watches and lets them apply: one checkpoint names every notice, then the lock passes. */
  function issue(w: World, ...orders: { days: string; name: string }[]): string[] {
    const recs = (orders.length === 0 ? [{ days: "30", name: "night-watch" }] : orders).map((o) => {
      const form = new URLSearchParams(NIGHTLY);
      form.set("order_days", o.days);
      form.set("order_name", o.name);
      const d = defendForm("defend.order", form, foldNow(w.L), "Watch while we sleep.", w.L.t);
      if (!d.ok) throw new Error(d.refusal);
      return w.L.put("defend.order", K1, JSON.parse(d.fields) as Record<string, Json>, { key: w.a });
    });
    const sent = new Date(Math.max(...recs.map((r) => r.lm)) + MIN).toISOString().replace(/\.\d{3}Z$/, "Z");
    w.L.signCheckpoint({ account_id: ACCOUNT, notices: recs.map((r) => ({ record_hash: r.hash, sent_at: sent })) });
    w.L.wait(3 * DAY);
    return recs.map((r) => r.body_sha256);
  }
  const card = async (w: World) => {
    w.h.clock.now = new Date(w.L.t);
    const res = await w.h.get(ALICE, "/defend");
    expect(res.status, res.body).toBe(200);
    return res.body;
  };
  const applied = (w: World) =>
    foldNow(w.L).decisions.filter((d) => d.kind === "defend.order" && d.status === "applied");

  it.each(["eks", "ecs"] as const)(
    "shows a standing firing on Defend, Settings and the mailed action path on %s",
    async (hosting) => {
      const w = await world({ solo: true });
      if (hosting === "ecs") w.h.deps.config = { ...w.h.deps.config, hosting };
      const [order] = issue(w);
      const now = w.L.t;
      w.h.clock.now = new Date(now);
      const action = hosting === "eks" ? "aws.iam.user.fence" : "aws.iam.user.quarantine";
      const f = fire(now, order as string, iso(now).slice(0, 10), 1, action);
      const hash = f.act.act_hash;
      const id = act12(hash);
      const path = `/defend/a/${id}`;
      const start = now - 3_000_000;
      await put(
        w,
        ledgerKey(0),
        entry(0, "standing_fired", hash, start, {
          order: f.order,
          delivery: "eventbridge",
          event: f.event,
          firing: f.act.body,
          expires_at: f.act.expires_at,
        }),
      );
      const active = [{ ...live(hash, Date.parse(f.act.expires_at)), action, class: "standard" }];
      const writeHead = async (seq: number, ended = false) =>
        w.h.state.putBytes(
          key(w.h, "defend/head.json"),
          Buffer.from(canon({ ...head(ended ? [] : active), seq })),
          "application/json",
        );
      await writeHead(0);
      const check = async (state: keyof typeof ACT_STATE_WORDS, undo: boolean) => {
        for (const who of [ALICE, VIEWER]) {
          const page = await w.h.get(who, path);
          expect(page.status).toBe(200);
          expect(page.body).not.toContain("ASIAEXAMPLEEXAMPLE02");
          expect(page.body).toContain(f.event.event_id);
          expect(page.body).toContain(`<code>${f.arn}</code>`);
          expect(page.body).toContain(ACT_STATE_WORDS[state]);
          expect(page.body.includes(`action="${path}/undo"`)).toBe(undo && who === ALICE);
        }
      };
      const defend = (await w.h.get(ALICE, "/defend")).body;
      expect(defend).toContain(ACT_STATE_WORDS.applying);
      const activeSection = defend.split("<h2>In force</h2>")[1]?.split("</section>")[0];
      expect(activeSection).not.toContain(id);
      expect(defend).not.toContain("Ends by itself in");
      expect((await w.h.get(ALICE, "/settings?tab=defend")).body).toContain("1 action awaits verification.");
      await check("applying", false);
      const base = firingCall(f, now);
      const call =
        action === "aws.iam.user.fence"
          ? {
              ...base,
              step: 1,
              op: "write_user_fence",
              params: { PolicyArn: "arn:aws:iam::111122223333:policy/wardensec/Wardensec-Defend-Fence-abcdefgh" },
            }
          : base;
      for (const [i, kind] of ["intent", "applied", "read_back_ok"].entries())
        await put(w, ledgerKey(i + 1), entry(i + 1, kind, hash, start + 1000 + i * 1000, { call }));
      await writeHead(3);
      await check("in_force", true);
      expect((await w.h.get(ALICE, "/settings?tab=defend")).body).toContain("Acted once.");
      const contested = hosting === "eks" ? "read_back_failed" : "held_contested";
      const evidence = contested === "read_back_failed" ? { ...call, outcome: "FenceMismatch" } : call;
      await put(w, ledgerKey(4), entry(4, contested, hash, start + 4000, { call: evidence }));
      await writeHead(4);
      await check("contested", false);
      for (const path of ["/", "/defend", "/settings?tab=defend"]) {
        const page = (await w.h.get(ALICE, path)).body;
        expect(page, path).toContain(ACT_STATE_WORDS.contested);
        expect(page, path).not.toContain(`action="/defend/a/${id}/undo"`);
      }
      expect((await w.h.get(ALICE, "/settings?tab=defend")).body).toContain("Acted once.");
      const bulk = await w.h.post(ALICE, "/defend/undo-all", { note: "Undo verified holds" }, UNDO_ALL_FORM);
      expect(bulk.body).not.toContain("Review and sign the undo");
      await put(w, ledgerKey(5), entry(5, "revert_accepted", hash, start + 5000, { request_hash: H("a") }));
      await writeHead(5);
      await check("undoing", false);
      await put(
        w,
        ledgerKey(6),
        entry(6, "reverted", hash, start + 6000, {
          call: { ...call, op: action === "aws.iam.user.fence" ? "remove_user_fence" : "detach_user_policy" },
        }),
      );
      await writeHead(6, true);
      await check("undone", false);
      expect((await w.h.get(ALICE, "/settings?tab=defend")).body).toContain("Acted once.");
      await writeHead(7, true);
      await check("unread", false);
      expect((await w.h.get(ALICE, "/settings?tab=defend")).body).toContain("Older entries were not counted.");
    },
  );

  it("counts a failed write and a firing that never started beside a verified person-signed action", async () => {
    const w = await world({ solo: true });
    const [order] = issue(w);
    w.h.clock.now = new Date(w.L.t);
    const person = await recordAct(w);
    const now = w.h.clock.now.getTime();
    await verified(w, person.hash, now - 2500, now + 3600000, 0);
    let seq = 2;
    for (const n of [1, 2]) {
      const f = fire(now, order as string, iso(now).slice(0, 10), n);
      const hash = f.act.act_hash;
      const append = async (kind: string, extra: Record<string, Json>) => {
        await put(w, ledgerKey(seq), entry(seq, kind, hash, now + seq * 1000, extra));
        seq++;
      };
      await append("standing_fired", {
        order: f.order,
        delivery: "eventbridge",
        event: f.event,
        firing: f.act.body,
        expires_at: f.act.expires_at,
      });
      const call = firingCall(f, now);
      if (n === 2) {
        await append("intent", { call });
        await append("step_failed", { call: { ...call, outcome: "AccessDenied" } });
      }
      await append("compensated", {
        call: { ...call, session: { ...call.session, mode: n === 1 ? "observe" : "act" }, outcome: "NoMutation" },
      });
    }
    await put(w, "defend/head.json", { ...head([live(person.hash, now + 3600000)]), seq: seq - 1 });
    w.h.clock.now = new Date(now + seq * 1000);
    const settings = (await w.h.get(ALICE, "/settings?tab=defend")).body;
    expect(settings).toContain("1 action never started.");
    expect(settings).toContain("1 action failed before the effect was verified.");
    expect(settings).not.toContain("Acted ");
    const defend = (await w.h.get(ALICE, "/defend")).body;
    expect(defend).toContain(ACT_STATE_WORDS.never_started);
    expect(defend).toContain(ACT_STATE_WORDS.failed_nothing);
    expect(defend.split("<h2>In force</h2>")[1]?.split("</section>")[0]).toContain(act12(person.hash));
    for (const n of [1, 2]) {
      const id = act12(fire(now, order as string, iso(now).slice(0, 10), n).act.act_hash);
      const page = await w.h.get(ALICE, `/defend/a/${id}`);
      expect(page.status).toBe(200);
      expect(page.body).toContain(n === 1 ? ACT_STATE_WORDS.never_started : ACT_STATE_WORDS.failed_nothing);
      expect(page.body).not.toContain(`action="/defend/a/${id}/undo"`);
    }
    const get = w.h.state.getBytes.bind(w.h.state);
    vi.spyOn(w.h.state, "getBytes").mockImplementation((k, max) => {
      if (k.endsWith(ledgerKey(seq - 1))) return Promise.reject(new Error("AccessDenied"));
      return get(k, max);
    });
    expect((await w.h.get(ALICE, "/settings?tab=defend")).body).toContain("Its activity could not be read.");
    const id = act12(fire(now, order as string, iso(now).slice(0, 10), 2).act.act_hash);
    expect((await w.h.get(ALICE, `/defend/a/${id}`)).status).toBe(503);
  });

  it("counts a live order", async () => {
    const w = await world({ solo: true });
    issue(w);
    expect(await card(w)).toContain(ORDERS_CARD_WORDS.in_force(1));
  });

  it("says none is in force when the only orders have expired or been ended, though both stay applied", async () => {
    const w = await world({ solo: true });
    const [, ended] = issue(w, { days: "8", name: "short-watch" }, { days: "30", name: "night-watch" });
    w.L.wait(6 * DAY); // the first is past its 8 days
    const end = defendForm(
      "defend.order_end",
      new URLSearchParams([
        [DEFEND_FORM_FIELD, "1"],
        ["order", ended as string],
      ]),
      foldNow(w.L),
      "Stand down.",
      w.L.t,
    );
    if (!end.ok) throw new Error(end.refusal);
    w.L.put("defend.order_end", K1, JSON.parse(end.fields) as Record<string, Json>, { key: w.a, link: "anchor" });
    expect(applied(w)).toHaveLength(2);
    const body = await card(w);
    expect(body).toContain(ORDERS_CARD_WORDS.none);
    expect(body).not.toContain(ORDERS_CARD_WORDS.in_force(1));
    expect(body).not.toContain(ORDERS_CARD_WORDS.in_force(2));
  });

  it("reads an ended order at part of a second, beside one still in force", async () => {
    const w = await world({ solo: true });
    const [ended, standing] = issue(w, { days: "30", name: "first-watch" }, { days: "30", name: "night-watch" });
    const end = (order: string | undefined) =>
      defendForm(
        "defend.order_end",
        new URLSearchParams([
          [DEFEND_FORM_FIELD, "1"],
          ["order", order ?? ""],
        ]),
        foldNow(w.L),
        "Stand down.",
        w.L.t + 437,
      );
    const first = end(ended);
    if (!first.ok) throw new Error(first.refusal);
    w.L.put("defend.order_end", K1, JSON.parse(first.fields) as Record<string, Json>, { key: w.a, link: "anchor" });
    expect(end(ended)).toEqual({ ok: false, refusal: "no_order" });
    expect(end(standing)).toMatchObject({ ok: true, kind: "defend.order_end" });
    await sameWithinTheSecond(w.h, w.L.t);
    w.h.clock.now = new Date(w.L.t + 437);
    expect((await w.h.get(ALICE, "/defend")).body).toContain(ORDERS_CARD_WORDS.in_force(1));
    const report = async (order: string | undefined) =>
      (await w.h.get(ALICE, `/defend/orders/rehearsal/${order}`)).status;
    expect([await report(standing), await report(ended)]).toEqual([200, 404]);
  });

  it("claims no order in force while Defend is off, whatever was signed", async () => {
    const w = await world({ solo: true });
    issue(w);
    const fold = foldNow(w.L);
    w.h.deps.authority = {
      ...(w.h.deps.authority as NonNullable<typeof w.h.deps.authority>),
      fold: () => Promise.resolve({ ...fold, genesis_defend: null, defend: DEFEND_OFF }),
    };
    // Defend off shows no orders card at all; it must never claim a signed order still contains anything.
    const body = await card(w);
    expect(body).toContain('data-tile-state="off"');
    expect(body).not.toContain(ORDERS_CARD_WORDS.in_force(1));
  });
});

// Defend shows the last 30 days' time to contain under its status, from the contain records.
describe("GET /defend, time to contain", () => {
  const rec = (planned: number, contained: boolean) =>
    JSON.stringify({
      v: 1,
      plan_hash: "a".repeat(64),
      plan_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
      case_id: "c".repeat(64),
      drill: false,
      detected_by: "lane",
      marks: {
        t0: planned - 4000,
        t1: planned - 3000,
        t2: planned - 2000,
        t3: planned - 1000,
        t4: planned,
        t5: planned + 1000,
        t6: planned + 2000,
        t7: planned + 3000,
        t8a: planned + 4000,
        t8: contained ? planned + 5000 : null,
        t9: null,
      },
      figures_s: {
        aws_delivery: 1,
        detect_to_plan: 42,
        detection_lag: null,
        plan_to_sign: 100,
        sign_to_now_tranche: 12,
        first_effect: 30,
        time_to_contain: contained ? 90 : null,
        confirmation_lag: null,
      },
      throttle: [],
      contained: {
        state: contained ? "contained" : "partly",
        actors_contained: 1,
        actors: 2,
        steps_contained: 1,
        steps: 2,
        failed: null,
      },
      call: null,
    });

  it("draws the rolling figures under the status when Defend is on, and says when the records could not be read", async () => {
    const w = await world();
    const t = w.h.clock.now.getTime();
    w.h.deps.containTimelines = () =>
      Promise.resolve({ now_ms: t, records: [rec(t - 3_600_000, true), rec(t - 7_200_000, false)] });
    const res = await w.h.get(ALICE, "/defend");
    expect(res.status).toBe(200);
    expect(res.body).toContain('id="contain-rolling"');
    expect(res.body).toContain("1 of 2 plans contained in full.");
    expect(res.body).toContain("Warden detect to plan");
    w.h.deps.containTimelines = () => Promise.reject(new Error("bucket gone"));
    const unread = await w.h.get(ALICE, "/defend");
    expect(unread.body).toContain("contain records could not be read just now");
    expect(unread.body).not.toContain("No plans in the last 30 days");
  });

  it("draws nothing under Defend off", async () => {
    const w = await world();
    const fold = await w.h.deps.authority?.fold();
    if (fold === undefined) throw new Error("no fold");
    w.h.deps.authority = {
      ...(w.h.deps.authority as NonNullable<typeof w.h.deps.authority>),
      fold: () => Promise.resolve({ ...fold, genesis_defend: null, defend: DEFEND_OFF }),
    };
    w.h.deps.containTimelines = () => Promise.resolve({ now_ms: w.h.clock.now.getTime(), records: [] });
    const res = await w.h.get(ALICE, "/defend");
    expect(res.body).not.toContain("contain-rolling");
  });
});

// one sign path. The command center's response panel and /plans/:id once handed the plan body to the signer themselves
// (a v1 `/sign#` kind "plan" link returning to /plans/:id/decide, then LiveSource.executePlan). Now every plan
// signature goes through /defend/plans/:id, which re-reads the verifier's own bytes and files `{plan, sigs}`.
describe("one sign path for a response plan", () => {
  async function liveWorld() {
    const { L, a } = estate(true);
    const h = await consoleHarness([]);
    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("attack", { wall: () => wall });
    wall = sc.clock.start + 20_000;
    h.clock.now = new Date(wall);
    h.deps.live = sc;
    const state = foldNow(L);
    h.deps.authority = {
      fold: () => Promise.resolve(state),
      invoke: () => Promise.reject(new Error("no ledger writer here")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    } as Harness["deps"]["authority"];
    const snap = await sc.snapshot();
    const plan = snap.plans.find((p) => p.stage === "contain" && p.execution.state === "drafted");
    if (plan === undefined) throw new Error("no drafted containment plan");
    // A published response has both its immutable body and its case pointer.
    const c14n = canon(plan.plan as unknown as Json);
    for (const draft of snap.plans.filter((p) => p.execution.state === "drafted")) {
      await h.state.putBytes(
        key(h, planKeys.plan(draft.plan_id)),
        Buffer.from(canon(draft.plan as unknown as Json)),
        "application/json",
      );
      await h.state.putBytes(
        key(h, currentPlanKey(draft.case_id)),
        currentPlanBytes(draft.case_id, draft.plan_id),
        "application/json",
      );
    }
    return { h, sc, plan, c14n, a, caseId: plan.case_id };
  }

  /** Every signer hand-off a page carries, decoded. */
  const handoffs = (body: string): Obj[] =>
    [...body.matchAll(/https:\/\/[a-z0-9.-]+\/(?:sign|warrant)#([A-Za-z0-9_-]+)/g)].map(
      (m) => JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8")) as Obj,
    );

  it("no route renders the v1 hand-off: the decide route is gone and no page links a plan to the signer itself", async () => {
    expect(ROUTES.map((r) => `${r.method} ${r.template}`).filter((t) => t.includes("/plans/:id/decide"))).toEqual([]);
    const w = await liveWorld();
    for (const url of [`/c/${w.caseId}`, `/plans/${w.plan.plan_id}`]) {
      const res = await w.h.get(ALICE, url);
      expect(res.status, url).toBe(200);
      // The panel's one primary action opens the plan's sign hand-off, and no hand-off on the page carries a plan.
      expect(res.body, url).toContain(`href="/defend/plans/${w.plan.plan_id}/sign"`);
      for (const h of handoffs(res.body)) {
        expect(h.kind, url).not.toBe("plan");
        expect(String(h.return), url).not.toMatch(/^\/plans\/[^/]+\/decide$/);
      }
      expect(res.body, url).not.toContain('/decide"');
    }
    // The v1 decide route answers nothing, and the plan stays a draft.
    const old = await w.h.post(ALICE, `/plans/${w.plan.plan_id}/decide`, { plan_sha256: w.plan.plan_sha256 });
    expect(old.status).toBe(404);
    expect((await w.sc.snapshot()).plans.find((p) => p.plan_id === w.plan.plan_id)?.execution.state).toBe("drafted");
  });

  it("every sign link on Now, the case and Defend stops on a page that shows the plan id and six check words", async () => {
    const w = await liveWorld();
    const linked = new Set<string>();
    for (const url of ["/", `/c/${w.caseId}`, "/defend", `/defend/plans/${w.plan.plan_id}`]) {
      const res = await w.h.get(ALICE, url);
      expect(res.status, url).toBe(200);
      for (const m of res.body.matchAll(/href="(\/defend\/plans\/([0-9A-HJKMNP-TV-Z]{26})\/sign)"/g)) {
        linked.add(`${m[1]} ${m[2]}`);
      }
    }
    expect([...linked].map((l) => l.split(" ")[1])).toContain(w.plan.plan_id);
    for (const l of linked) {
      const [href, id] = l.split(" ") as [string, string];
      const res = await w.h.get(ALICE, href);
      expect(res.status, href).toBe(200);
      const c14n = await w.h.state.getBytes(`${statePrefix(w.h.state.scope)}/${planKeys.plan(id)}`);
      const hash = planHash(Buffer.from(c14n ?? new Uint8Array()).toString("utf8"));
      expect(res.body, href).toContain(`<span class="plan-id-value mono">${planLabel(hash)}</span>`);
      const chips = planSeal(hash)
        .words.map((x) => `<li class="mono">${x}</li>`)
        .join("");
      expect(res.body, href).toContain(`<ol class="check-words" aria-label="Check words">${chips}</ol>`);
      // A stop, not a hop: nothing moves the person on before they have read the words.
      expect(res.body, href).not.toContain("location.replace");
      expect(res.body, href).not.toMatch(/http-equiv="refresh"/i);
      expect(handoffs(res.body), href).toHaveLength(1);
    }
  });

  it("the link it opens is the one path: the verifier's bytes, the warrant, and `{plan, sigs}` filed for the verifier", async () => {
    const w = await liveWorld();
    const page = await w.h.get(ALICE, `/defend/plans/${w.plan.plan_id}`);
    expect(page.status, page.body.slice(0, 300)).toBe(200);
    const links = handoffs(page.body);
    expect(links).toHaveLength(1);
    const link = links[0] as Obj;
    expect(link).toMatchObject({ v: 2, body: w.c14n, return: `/defend/plans/${w.plan.plan_id}/sign` });
    const hash = planHash(w.c14n);
    expect(hash).toBe(w.plan.plan_sha256);
    const sig = planSig(w.a, hash);
    const res = await w.h.post(ALICE, `/defend/plans/${w.plan.plan_id}/sign`, {
      intent: String(link.intent),
      record: canon({ v: 1, plan_id: w.plan.plan_id, plan_hash: hash, sigs: [sig] }),
    });
    expect(res.status, res.body.slice(0, 300)).toBe(200);
    const filed = await w.h.state.getBytes(
      `${statePrefix(w.h.state.scope)}/${planKeys.signed(hash, Date.parse(w.plan.plan.created))}`,
    );
    expect(filed).not.toBeNull();
    expect(JSON.parse(Buffer.from(filed ?? new Uint8Array()).toString("utf8")).plan.plan_id).toBe(w.plan.plan_id);
  });
});

// One single action on an install's first day, read by /defend at each point of its life from the objects the verifier
// writes: signed, judged short of its confirmation, confirmed and in its hold, in force, ended. Each state is said only
// while it is that state.
describe("GET /defend, one single action through its life", () => {
  async function replace(w: World, rel: string, value: Json): Promise<void> {
    const got = await w.h.state.getBytesWithEtag(key(w.h, rel));
    if (got === null) return put(w, rel, value);
    await w.h.state.putBytesConditional(key(w.h, rel), Buffer.from(canon(value), "utf8"), "application/json", {
      ifMatch: got.etag,
    });
  }
  const page = async (w: World) => {
    const res = await w.h.get(ALICE, "/defend");
    expect(res.status, res.body).toBe(200);
    return res.body;
  };
  const at = (ms: number) => `${new Date(ms).toISOString().slice(11, 16)} UTC`;

  it("says what it waits for, then what it holds, naming the target, the finding and who signed", async () => {
    const w = await world({ solo: true, facts: { ...FACTS, targets: [ROLE, INSTANCE_T] } });
    const { hash, body } = await recordAct(w);
    const t = w.h.clock.now.getTime();
    const a12 = act12(hash);
    await put(w, probeKey(t), { v: 1, kind: "probe", key: probeKey(t) });
    await put(w, ledgerKey(0), entry(0, "pending_quorum", H("b"), t - 31 * 86_400_000));
    await put(w, "defend/head.json", { ...head([]), seq: 0 });
    const notAfter = at(Date.parse(String(body.not_after)));

    // Signed, not yet judged: neither waiting for a confirmation nor confirmed.
    const signed = await page(w);
    expect(signed).toContain(`<a href="/defend/a/${a12}">`);
    expect(signed).toContain(escapeHtml(DEFEND_PAGE_WORDS.waiting_signed));
    expect(signed).not.toContain("Waiting for its confirmation");
    expect(signed).not.toContain("second reading");
    expect(signed).toContain(DEFEND_PAGE_WORDS.acts_today(1, true));

    // Judged short of its confirmation: the verifier's pending_quorum entry.
    await put(w, ledgerKey(1), entry(1, "pending_quorum", hash, t + 30_000));
    const confirm = await page(w);
    expect(confirm).toContain(escapeHtml(DEFEND_PAGE_WORDS.waiting_confirm_mail(notAfter)));
    expect(confirm).toContain("<code>role/ci-deployer</code>");
    expect(confirm).toContain(`From finding <a href="/${FID}">${escapeHtml(TITLE)}</a>.`);
    expect(confirm).toContain("Signed by You at");
    expect(confirm).not.toContain("Confirmed");

    // The four words passed: the verifier's held record, its hold fifteen minutes from the confirmation.
    const until = t + 16 * 60_000;
    await put(w, `defend/holds/${hash}.json`, {
      v: 1,
      kind: "held",
      act_hash: hash,
      act12: a12,
      hold_until: iso(until),
      notice_at: iso(t + 60_000),
      hold_s: 900,
      counted: [{ credential_id: w.a.credential_id, counter: 1 }],
    });
    const held = await page(w);
    expect(held).toContain(escapeHtml(DEFEND_PAGE_WORDS.waiting_held(at(until), "15 minutes")));
    expect(held).not.toContain("Waiting for its confirmation");
    expect(held).not.toContain(escapeHtml(DEFEND_PAGE_WORDS.waiting_signed));
    // The action's own page says the same once the verifier's held record stands: no second reading is asked for.
    const own = (await w.h.get(ALICE, `/defend/a/${a12}`)).body;
    expect(own).not.toContain("Second reading");
    expect(own).not.toContain('name="words"');
    expect(own).toContain(escapeHtml(DEFEND_PAGE_WORDS.waiting_held(at(until), "15 minutes")));
    // A held record that names another action is not this one's: its second reading still stands.
    await replace(w, `defend/holds/${hash}.json`, {
      v: 1,
      kind: "held",
      act_hash: "f".repeat(64),
      act12: "f".repeat(12),
      hold_until: iso(until),
      notice_at: iso(t + 60_000),
      hold_s: 900,
      counted: [{ credential_id: w.a.credential_id, counter: 1 }],
    });
    const stray = (await w.h.get(ALICE, `/defend/a/${a12}`)).body;
    expect(stray).not.toContain(escapeHtml(DEFEND_PAGE_WORDS.waiting_held(at(until), "15 minutes")));
    await replace(w, `defend/holds/${hash}.json`, {
      v: 1,
      kind: "held",
      act_hash: hash,
      act12: a12,
      hold_until: iso(until),
      notice_at: iso(t + 60_000),
      hold_s: 900,
      counted: [{ credential_id: w.a.credential_id, counter: 1 }],
    });

    // Run: the verifier's verdict and the head's live item; in force with its origin, and nothing waits.
    const ran = until + 70_000;
    const ends = ran + 3_600_000;
    // The ledger acceptance is durable even when the separate verdict write was lost.
    await verified(w, hash, ran, ends, 2);
    await replace(w, "defend/head.json", head([live(hash, ends)]));
    w.h.clock.now = new Date(ran + 60_000);
    const inForce = await page(w);
    expect(inForce).toContain(`<a href="/defend/a/${a12}"><b>`);
    expect(inForce).toContain("<code>role/ci-deployer</code>");
    expect(inForce).toContain(`From finding <a href="/${FID}">${escapeHtml(TITLE)}</a>.`);
    expect(inForce).toContain(`Signed by You at ${at(t)}.`);
    expect(inForce).not.toContain(`critical, action <code>${a12}</code>`);
    expect(inForce).not.toContain(escapeHtml(DEFEND_PAGE_WORDS.waiting_held(at(until), "15 minutes")));
    expect(inForce).toContain("1 block in force");
    const accepted = (await w.h.get(ALICE, `/defend/a/${a12}`)).body;
    expect(accepted).toContain("Accepted");
    expect(accepted).not.toContain('id="confirm"');
    // The finding it came from says its target is contained, and offers no plan for it again.
    const finding = (await w.h.get(ALICE, `/${FID}`)).body;
    expect(finding).toContain("Contained by a single action until");
    // Past its end and not yet swept from the head: said as containing nothing.
    const clockWas = w.h.clock.now;
    w.h.clock.now = new Date(ends + 1000);
    expect((await w.h.get(ALICE, `/${FID}`)).body).not.toContain("Contained by a single action until");
    w.h.clock.now = clockWas;
    expect(inForce).toContain(DEFEND_PAGE_WORDS.acts_today(1, true));

    // Ended: nothing in force, nothing waits; the day and the last 30 days still count it, from the verifier's
    // `accepted` entry, which carries the signed request.
    await replace(w, "defend/head.json", { ...head([]), seq: 4 });
    // A practice run that took effect is not counted, nor an action that took effect more than 30 days ago.
    const practice = await variant(w, hash, (b) => ({ ...b, drill: true }));
    await put(
      w,
      ledgerKey(4),
      entry(4, "accepted", practice.hash, ran + 2000, {
        drill: true,
        request: practice.request,
        matches_suggestion: false,
        expires_at: iso(ends),
      }),
    );
    w.h.clock.now = new Date(ends + 60_000);
    // The contain records are read and hold no response plan: the card under the single actions says what it counts.
    w.h.deps.containTimelines = () => Promise.resolve({ now_ms: w.h.clock.now.getTime(), records: [] });
    const ended = await page(w);
    expect(ended).toContain(DEFEND_PAGE_WORDS.in_force_none);
    expect(ended).not.toContain(`<a href="/defend/a/${a12}">`);
    expect(ended).toContain(DEFEND_PAGE_WORDS.singles(1, "18 minutes", true));
    expect(ended).not.toContain("No containment recorded");
    expect(ended).toContain(escapeHtml(ROLLING_WORDS.none));

    // The recorded action still counts on Agents and in Defend's timing figures.
    const demo = new DemoScenario("quiet", { wall: () => w.h.clock.now.getTime() });
    w.h.deps.live = demo;
    const handled = (await demo.snapshot()).handled.length;
    const agents = (await w.h.get(ALICE, "/agents")).body;
    expect(agents).toContain(`data-count="handled">${handled + 1}</span>`);
    expect(agents).toContain("Carried out 1 single action an approver signed, in the last 24 hours.");
    const defend = (await w.h.get(ALICE, "/defend")).body;
    expect(defend).toContain('id="single-acts"');
    expect(defend).toContain(DEFEND_PAGE_WORDS.singles(1, "18 minutes", true));
    const cases = (await w.h.get(ALICE, "/cases")).body;
    // No case at all: Cases says so in its one card, and still names the single action that took effect.
    expect(cases).toContain("No case was contained this week. 1 single action took effect this week, on one target");
    // With Defend off, Cases reads nothing of Defend's record and counts no single action.
    w.h.deps.authority = undefined;
    expect((await w.h.get(ALICE, "/cases")).body).not.toContain("single action");
  });

  it("names a practice run and an undo for what they are, and leaves both out of the day's count", async () => {
    const w = await world({ solo: true });
    const { hash } = await recordAct(w);
    const t = w.h.clock.now.getTime();
    await put(w, probeKey(t), { v: 1, kind: "probe", key: probeKey(t) });

    const practice = await variant(w, hash, (b) => ({ ...b, drill: true }));
    await variant(w, hash, (b) => ({
      ...b,
      intent: "revert",
      act_ref: hash,
      plan: { ...(b.plan as Obj), intent: "revert" },
    }));
    // Filed under today's hour but signed yesterday: not one of today's.
    const y = t - 86_400_000;
    await variant(w, hash, (b) => ({ ...b, created: iso(y), not_after: iso(y + 30 * 60_000) }));
    // A held record that names another act says nothing about this one.
    await put(w, `defend/holds/${practice.hash}.json`, {
      v: 1,
      kind: "held",
      act_hash: hash,
      act12: act12(hash),
      hold_until: iso(t + 16 * 60_000),
      notice_at: iso(t + 60_000),
      hold_s: 900,
      counted: [{ credential_id: w.a.credential_id, counter: 1 }],
    });
    const body = await page(w);
    expect(body).toContain(`${DEFEND_PAGE_WORDS.practice_name}: `);
    expect(body).toContain(`${DEFEND_PAGE_WORDS.intent_revert}: `);
    expect(body).toContain(DEFEND_PAGE_WORDS.acts_today(1, true));
    expect(body).not.toContain("Confirmed");
    // The action and its practice run each name the finding they came from; the undo names none of its own.
    expect(body.split("From finding").length - 1).toBe(2);
  });
});

/** Files a copy of a recorded act request with its body changed, as the console files one; its hash and request. */
async function variant(w: World, hash: string, change: (b: Obj) => Obj): Promise<{ hash: string; request: Json }> {
  const stored = (await w.h.state.listKeys(key(w.h, "console/defend/acts/"))).keys.find((k) => k.includes(hash)) ?? "";
  const rel = stored.slice(stored.indexOf("console/"));
  const req = JSON.parse((await text(w.h, rel)) ?? "null") as Obj;
  const body = change(req.body as Obj);
  const h = actHash(canon(body as Json));
  const request = { body, sigs: req.sigs } as unknown as Json;
  expect(parseActRequest(canon(request)).ok).toBe(true);
  await put(w, rel.replace(hash, h), request);
  return { hash: h, request };
}

// The case a single action came from: its bar says when the blocks lift while the action is in force, as Defend tells
// it, and only for an action that applies a block and was planned from one of the case's findings.
describe("the case bar and a single action in force", () => {
  async function caseWorld(o: { findingInCase?: boolean; status?: string } = {}) {
    const w = await world({ solo: true });
    const { hash } = await recordAct(w);
    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("attack", { wall: () => wall });
    wall = sc.clock.start + 30_000;
    const snap = structuredClone(await sc.snapshot());
    const c = snap.cases[0];
    if (c === undefined) throw new Error("no case in the fixture");
    // Another finding stands in the case when the action's own is not one of its findings.
    const findings = [...c.findings, (o.findingInCase === false ? "f/AbCdEfGh12" : FID) as never];
    snap.cases = [
      { ...c, holds_expire_at: null, findings, ...(o.status === undefined ? {} : { status: o.status as never }) },
      ...snap.cases.slice(1),
    ];
    w.h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.resolve(snap) };
    return { w, hash, caseId: c.case_id, snap };
  }
  const bar = (html: string) => /<span class="case-bar-holds">([^<]*)<\/span>/.exec(html)?.[1] ?? "";
  const ends = (w: World) => w.h.clock.now.getTime() + 3_600_000;
  const at = (ms: number) => `${new Date(ms).toISOString().slice(11, 16)} UTC`;

  it("says when the blocks lift, on the page and in its live parts, and Defend names the case", async () => {
    const { w, hash, caseId } = await caseWorld();
    const end = ends(w);
    await verified(w, hash, w.h.clock.now.getTime() - 60_000, end, 2);
    await put(w, "defend/head.json", head([live(hash, end)]));
    for (const url of [`/c/${caseId}`, `/c/${caseId}/parts`]) {
      const res = await w.h.get(ALICE, url);
      expect(res.status, url).toBe(200);
      expect(bar(res.body), url).toMatch(/^Blocks lift by themselves at /);
      expect(bar(res.body), url).toContain(at(end));
    }
    const defend = (await w.h.get(ALICE, "/defend")).body;
    expect(defend).toContain(`in case <a href="/c/${caseId}">`);
    // The demo's headline ends with its own period; the line closes once.
    expect(defend).not.toContain(".</a>.");
  });

  it("says no blocks are in place for an action from another finding, or one not applied yet", async () => {
    const other = await caseWorld({ findingInCase: false });
    await put(other.w, "defend/head.json", head([live(other.hash, ends(other.w))]));
    expect(bar((await other.w.h.get(ALICE, `/c/${other.caseId}`)).body)).toBe("No blocks in place");

    // Accepted, its effect not read back yet: Defend says it is not in force, and so does the case.
    const applying = await caseWorld();
    await put(applying.w, "defend/head.json", { ...head([live(applying.hash, ends(applying.w))]), seq: 2 });
    const stored =
      (await applying.w.h.state.listKeys(key(applying.w.h, "console/defend/acts/"))).keys.find((k) =>
        k.includes(applying.hash),
      ) ?? "";
    const request = JSON.parse((await text(applying.w.h, stored.slice(stored.indexOf("console/")))) ?? "null") as Json;
    const t = applying.w.h.clock.now.getTime();
    await put(
      applying.w,
      ledgerKey(2),
      entry(2, "accepted", applying.hash, t, { request, matches_suggestion: false, expires_at: iso(ends(applying.w)) }),
    );
    const defend = (await applying.w.h.get(ALICE, "/defend")).body;
    expect(defend).toContain(DEFEND_PAGE_WORDS.in_force_none);
    expect(defend).toContain(`<h3>${ACT_STATE_WORDS.not_in_force}</h3>`);
    for (const url of [`/c/${applying.caseId}`, `/c/${applying.caseId}/parts`])
      expect(bar((await applying.w.h.get(ALICE, url)).body), url).toBe("No blocks in place");
  });

  it("does not count an undo as a block, and does not name a closed case as the origin", async () => {
    const { w, hash, caseId } = await caseWorld();
    const undo = await variant(w, hash, (b) => ({
      ...b,
      intent: "revert",
      act_ref: hash,
      plan: { ...(b.plan as Obj), intent: "revert" },
    }));
    await put(w, "defend/head.json", head([live(undo.hash, ends(w))]));
    expect(bar((await w.h.get(ALICE, `/c/${caseId}`)).body)).toBe("No blocks in place");

    const closed = await caseWorld({ status: "closed" });
    await put(closed.w, "defend/head.json", head([live(closed.hash, ends(closed.w))]));
    const defend = (await closed.w.h.get(ALICE, "/defend")).body;
    expect(defend).toContain("From finding");
    expect(defend).not.toContain(`in case <a href="/c/${closed.caseId}">`);
  });

  it("reads no act request for a response plan's own steps", async () => {
    const { w, caseId, snap } = await caseWorld();
    const plan = snap.plans[0];
    if (plan === undefined) throw new Error("no plan in the fixture");
    await put(w, "defend/head.json", head([live(plan.plan_sha256, ends(w))]));
    const list = vi.spyOn(w.h.state, "listKeys");
    await w.h.get(ALICE, `/c/${caseId}/parts`);
    expect(list.mock.calls.filter(([k]) => String(k).includes("console/defend/acts/"))).toEqual([]);
  });
});

// A single action signed from a finding of a suspected case, in force, and its undo signed and in its hold: the case,
// Cases, the finding, Settings and Install › Uninstall say what the Defend page says, from its read.
describe("every page tells a single action in force and its undo waiting", () => {
  const hhmm = (ms: number) => `${new Date(ms).toISOString().slice(11, 16)} UTC`;
  const QUARANTINE = "aws.iam.role.quarantine";

  /** The action recorded as the console files it; its plan bound to `bound`, as the verifier binds a role's id. */
  async function signedAct(w: World, bound: Obj | null): Promise<{ hash: string }> {
    if (bound === null) return recordAct(w);
    const id = planIdOf(await ask(w, "contain_role.0"));
    const req = JSON.parse((await text(w.h, requestKey(id, w.h.clock.now))) ?? "{}") as Obj;
    const base = ((actBody().plan as Obj).items as Obj[])[0] as Obj;
    const items = (req.items as Obj[]).map((it) => ({ ...base, action: it.action, target: bound, time_box_s: 3600 }));
    await answer(w, id, { ...CRITICAL, items: items as Json });
    const { link } = await signed(w, id);
    const res = await w.h.post(ALICE, "/defend/decide", {
      intent: link.intent,
      record: reply(link.body, w.a),
    });
    expect(res.status, res.body).toBe(200);
    return { hash: actHash(link.body) };
  }

  /**
   * A suspected case that holds the finding, with no agent activity; the action accepted and in force for an hour; with
   * `undo`, its undo signed and confirmed, in a hold of 30 minutes.
   */
  async function single(
    o: {
      facts?: ContainFacts;
      bound?: Obj | null;
      undo?: boolean;
      inCase?: boolean;
      readBackDelay?: number | null;
    } = {},
  ) {
    const w = await world({ solo: true, ...(o.facts === undefined ? {} : { facts: o.facts }) });
    const { hash } = await signedAct(w, o.bound ?? null);
    const t = w.h.clock.now.getTime();
    let wall = t;
    const sc = new DemoScenario("suspected", { wall: () => wall });
    wall = sc.clock.start + 30_000;
    const snap = structuredClone(await sc.snapshot());
    const c = snap.cases.find((x) => x.status === "suspected");
    if (c === undefined) throw new Error("no suspected case in the fixture");
    const findings = o.inCase === false ? c.findings : [...c.findings, FID as never];
    snap.cases = snap.cases.map((x) => (x.case_id === c.case_id ? { ...x, findings } : x));
    snap.activity = snap.activity.filter((a) => a.case_id !== c.case_id);
    w.h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.resolve(snap) };
    const applied = t + 60_000;
    const ends = applied + 3_600_000;
    const stored =
      (await w.h.state.listKeys(key(w.h, "console/defend/acts/"))).keys.find((k) => k.includes(hash)) ?? "";
    const request = JSON.parse((await text(w.h, stored.slice(stored.indexOf("console/")))) ?? "null") as Json;
    await put(w, `defend/verdicts/${hash}.json`, { v: 1, act_hash: hash, verdict: "accepted", at: iso(applied) });
    await put(
      w,
      ledgerKey(0),
      entry(0, "accepted", hash, applied, { request, matches_suggestion: false, expires_at: iso(ends) }),
    );
    const call = { ...revertCall(hash), op: "attach_role_policy" };
    await put(w, ledgerKey(1), entry(1, "intent", hash, applied, { call }));
    await put(w, ledgerKey(2), entry(2, "applied", hash, applied + 1000, { call }));
    if (o.readBackDelay !== null)
      await put(w, ledgerKey(3), entry(3, "read_back_ok", hash, applied + (o.readBackDelay ?? 1000), { call }));
    await put(w, "defend/head.json", {
      ...head([{ ...live(hash, ends), action: QUARANTINE }]),
      seq: o.readBackDelay === null ? 2 : 3,
    });
    let undoAt: number | null = null;
    let undoHash: string | null = null;
    if (o.undo === true) {
      const undo = await variant(w, hash, (b) => ({
        ...b,
        intent: "revert",
        act_ref: hash,
        plan: { ...(b.plan as Obj), intent: "revert" },
      }));
      undoAt = t + 30 * 60_000;
      undoHash = undo.hash;
      await put(w, `defend/holds/${undo.hash}.json`, {
        v: 1,
        kind: "held",
        act_hash: undo.hash,
        act12: act12(undo.hash),
        hold_until: iso(undoAt),
        notice_at: iso(t + 60_000),
        hold_s: 1800,
        counted: [{ credential_id: w.a.credential_id, counter: 1 }],
      });
    }
    w.h.clock.now = new Date(t + 2 * 60_000);
    return { w, hash, c, snap, applied, ends, undoAt, undoHash, t };
  }

  /** The call a revert's entry carries, as the verifier writes it. */
  const revertCall = (hash: string) => ({
    item: 0,
    step: 0,
    op: "detach_role_policy",
    account: "444455556666",
    region: "global",
    resource_arn: ROLE_ARN,
    params: { PolicyArn: "arn:aws:iam::444455556666:policy/wardensec/Wardensec-Defend-DenyAll" },
    session: {
      role_arn: "arn:aws:iam::444455556666:role/Wardensec-Defend-Act",
      session_name: `wd-a-${hash.slice(0, 32)}`,
      source_identity: `wd-defend-${hash.slice(0, 32)}`,
      access_key_id: "ASIAEXAMPLEEXAMPLE02",
      mode: "act",
      expires: "2026-10-19T12:15:00Z",
    },
  });

  /** The same action after it ended: undone by its signed undo when its hold ended, or by itself at its box end. */
  async function ended(how: "undone" | "expired", readBackDelay = 1000) {
    const x = await single({ undo: how === "undone", readBackDelay });
    const at = how === "undone" ? (x.undoAt as number) + 70_000 : x.ends + 40_000;
    let seq = 4;
    if (x.undoHash !== null) {
      await put(x.w, ledgerKey(seq), entry(seq, "revert_accepted", x.hash, at - 1000, { request_hash: x.undoHash }));
      seq++;
    }
    await put(x.w, ledgerKey(seq), entry(seq, "reverted", x.hash, at, { call: revertCall(x.hash) }));
    await replace(x.w, "defend/head.json", { ...head([]), seq });
    x.w.h.clock.now = new Date(at + 10 * 60_000);
    return { ...x, endedAt: at };
  }
  async function replace(w: World, rel: string, value: Json): Promise<void> {
    const got = await w.h.state.getBytesWithEtag(key(w.h, rel));
    if (got === null) return put(w, rel, value);
    await w.h.state.putBytesConditional(key(w.h, rel), Buffer.from(canon(value), "utf8"), "application/json", {
      ifMatch: got.etag,
    });
  }
  const tile = (html: string) =>
    /<span class="l">Contained<\/span><span class="n">(\d+)<span class="muted"> of (\d+)<\/span>/
      .exec(html)
      ?.slice(1, 3);
  const sub = (html: string) => /<span class="sub">([^<]*)<\/span><span class="l">Contained/.exec(html)?.[1] ?? "";
  const activity = (html: string) => html.slice(html.indexOf('id="activity"'), html.indexOf('id="case-details"'));
  const lin = (c: { actors: readonly { entry: string; role_in_case: string; state: string }[] }) =>
    c.actors.filter((a) => a.entry === "lineage" && a.role_in_case !== "infrastructure");

  it.each(["applying", "verified", "undone"] as const)("Agents counts the recorded effect for %s", async (status) => {
    const delay = 5 * 60_000;
    const { w, hash, applied, snap, c } =
      status === "undone"
        ? await ended("undone", delay)
        : await single({ readBackDelay: status === "applying" ? null : delay });
    if (status === "verified") w.h.clock.now = new Date(applied + delay);
    const page = await w.h.get(ALICE, "/agents");
    expect(page.status).toBe(200);
    const taken = status === "applying" ? 0 : 1;
    expect(page.body.includes('data-key="h/singles"')).toBe(taken === 1);
    expect(page.body).toContain(`data-count="handled">${snap.handled.length + taken}</span>`);
    if (status === "applying") {
      const path = `/defend/a/${act12(hash)}`;
      const page = (await w.h.get(ALICE, path)).body;
      expect(page).toContain(ACT_STATE_WORDS.applying);
      expect(page).toContain(`action="${path}/undo"`);
      expect(page).not.toContain(`action="${path}/renew"`);
      expect(page).not.toContain("keeps it in force longer");
      w.h.clock.now = new Date(applied + 2 * 3_600_000);
      await replace(w, "defend/head.json", { ...head([]), seq: 2 });
      expect(activity((await w.h.get(ALICE, `/c/${c.case_id}`)).body)).not.toContain("took effect at");
    }
    if (taken)
      expect((await w.h.get(ALICE, "/defend")).body).toContain(DEFEND_PAGE_WORDS.singles(1, "6 minutes", true));
    if (status === "undone") {
      expect((await w.h.get(ALICE, `/defend/a/${act12(hash)}`)).body).toMatch(/>Undone </);
    }
  });

  it("Agents gives a lower bound when the newest ledger entry cannot be read", async () => {
    const { w, snap } = await single();
    await replace(w, "defend/head.json", { ...head([]), seq: 4 });
    const page = await w.h.get(ALICE, "/agents");
    expect(page.status).toBe(200);
    expect(page.body).toContain(`data-count="handled">at least ${snap.handled.length}</span>`);
    expect(page.body).toContain(DEFEND_PAGE_WORDS.handled_partial);
    expect(page.body).not.toContain('data-key="h/singles"');
  });

  it("the case counts the target contained, says until when, and lists the signed action in What Warden did", async () => {
    const { w, c, ends, applied, t } = await single();
    const total = lin(c).length;
    const held = lin(c).filter((a) => ["held", "isolated", "disabled", "contained"].includes(a.state)).length;
    for (const url of [`/c/${c.case_id}`, `/c/${c.case_id}/parts`]) {
      const body = (await w.h.get(ALICE, url)).body;
      expect(tile(body), url).toEqual([String(held + 1), String(total + 1)]);
      expect(escapeHtml(sub(body)), url).toBe(escapeHtml(`role/ci-deployer by a single action until ${hhmm(ends)}`));
      expect(body, url).toContain(`<b>${held + 1} of ${total + 1}</b> contained`);
      expect(body, url).toContain(`Contained by a single action until ${hhmm(ends)}: role/ci-deployer.`);
      const did = activity(body);
      expect(did, url).not.toContain("The agent has done nothing on this case yet.");
      expect(did, url).toContain("<code>role/ci-deployer</code>: a single action an approver signed.");
      expect(did, url).toContain(
        `Signed by You at ${hhmm(t)}; took effect at ${hhmm(applied)}, ends by itself at ${hhmm(ends)}.`,
      );
      expect(did, url).toContain(`From finding <a href="/${FID}">${escapeHtml(TITLE)}</a>.`);
      expect(did, url).not.toContain("An undo is signed");
      // In force, it is told as in force, never also as ended.
      expect(did, url).not.toContain("ended by itself at");
      expect(did.match(/data-k="single-/g)?.length, url).toBe(1);
      expect(body, url).toContain(`Blocks lift by themselves at ${hhmm(ends)}<`);
    }
  });

  it("does not report a whole bundle contained while the access entry is still active", async () => {
    const { w } = await single({ facts: FACTS });
    const finding = (await w.h.get(ALICE, `/${FID}`)).body;
    expect(finding).toContain(ACTION_WORDS["aws.eks.access_entry.suspend"].name);
    expect(finding).not.toContain("Contained by a single action until");
    expect(finding).toContain('name="option" value="contain_role.0"');
  });

  it("the case, Settings and Uninstall say the undo signed and when it takes effect, and offer no second undo", async () => {
    const { w, c, hash, undoAt, ends } = await single({ undo: true, facts: { ...FACTS, targets: [ROLE, INSTANCE_T] } });
    const at = hhmm(undoAt as number);
    const page = (await w.h.get(ALICE, `/c/${c.case_id}`)).body;
    expect(activity(page)).toContain(`An undo is signed and takes effect at ${at}, once its hold of 30 minutes ends.`);
    expect(page).toContain(`Blocks lift by themselves at ${hhmm(ends)}; an undo signed takes effect at ${at}`);
    const finding = (await w.h.get(ALICE, `/${FID}`)).body;
    expect(finding).toContain(
      `Contained by a single action until ${hhmm(ends)}. An undo is signed and takes effect at ${at}, once its hold of 30 minutes ends.`,
    );
    // The instance's option still holds a step not contained: it is still offered, on its own.
    expect(finding).toContain('name="option" value="isolate_instance.1"');
    expect(finding).toContain("Or plan one action on its own below.");
    const settings = (await w.h.get(ALICE, "/settings?tab=defend")).body;
    const holding = settings.slice(settings.indexOf("Holding now"));
    expect(holding).toContain("<code>role/ci-deployer</code>");
    expect(holding).toContain(`An undo is signed and takes effect at ${at}, once its hold of 30 minutes ends.`);
    expect(holding).not.toContain(`/defend/a/${act12(hash)}/undo`);
    expect(holding).not.toContain("/defend/undo-all");
    w.h.deps.uninstall = { defendLive: () => Promise.resolve(1), progress: () => Promise.resolve(null) };
    const install = (await w.h.get(ALICE, "/install/reference/uninstall")).body;
    const holds = install.slice(install.indexOf('id="uninstall-holds"'), install.indexOf('id="uninstall-plan"'));
    expect(holds).toContain("<code>role/ci-deployer</code>");
    expect(holds).toContain(`An undo is signed and takes effect at ${at}, once its hold of 30 minutes ends.`);
    expect(holds).toContain("An undo is signed for everything Defend holds.");
    expect(holds).not.toContain("1 items");
    expect(install).not.toContain("1 items");
  });

  it("Settings names the target and keeps its Undo while no undo is signed", async () => {
    const { w, hash } = await single();
    const settings = (await w.h.get(ALICE, "/settings?tab=defend")).body;
    const holding = settings.slice(settings.indexOf("Holding now"));
    expect(holding).toContain("<code>role/ci-deployer</code>");
    expect(holding).not.toContain("An undo is signed");
    expect(holding).toContain(`/defend/a/${act12(hash)}/undo`);
    expect(holding).toContain("/defend/undo-all");
  });

  it("Cases counts the target on the case's row and says the week's single action in one true sentence", async () => {
    const { w, c } = await single();
    const total = lin(c).length;
    const held = lin(c).filter((a) => ["held", "isolated", "disabled", "contained"].includes(a.state)).length;
    const cases = (await w.h.get(ALICE, "/cases")).body;
    const row = cases.slice(cases.indexOf(`data-k="${c.case_id}"`));
    expect(row).toContain(`<dt>Contained</dt><dd>${held + 1} of ${total + 1}`);
    // No case at all: Cases says so in its one card, and still names the single action that took effect.
    expect(cases).toContain("No case was contained this week. 1 single action took effect this week, on one target");
    expect(cases).not.toContain("Nothing was contained this week.");
    expect(cases).toContain(
      "No case was contained this week. 1 single action took effect this week, on one target; its case and Defend name it.",
    );
  });

  it("a finding whose role the run named by ARN alone says it contained and offers no plan for it again", async () => {
    const BY_ARN: Obj = { cloud: "aws", account: "444455556666", region: "global", type: "iam.role", arn: ROLE_ARN };
    const { w, ends } = await single({ facts: { ...FACTS, targets: [BY_ARN] }, bound: ROLE });
    const finding = (await w.h.get(ALICE, `/${FID}`)).body;
    expect(finding).toContain(`Contained by a single action until ${hhmm(ends)}.`);
    expect(finding).not.toContain('name="option" value="contain_role.0"');
    expect(finding).not.toContain("An undo is signed");
    // Nothing is left to plan on its own, so the panel does not offer to.
    expect(finding).not.toContain("Or plan one action on its own below.");
  });

  it("removes a decided undo from Waiting even when its verdict write was lost", async () => {
    const { w, undoHash, endedAt } = await ended("undone");
    w.h.clock.now = new Date(endedAt);
    const page = await w.h.get(ALICE, "/defend");
    expect(page.status).toBe(200);
    expect(page.body).not.toContain(`href="/defend/a/${act12(undoHash as string)}"`);
  });

  it("once undone, the case keeps the action as a past act: who signed, when it took effect, who undid it and when", async () => {
    const { w, c, t, applied, endedAt } = await ended("undone");
    const total = lin(c).length;
    const held = lin(c).filter((a) => ["held", "isolated", "disabled", "contained"].includes(a.state)).length;
    for (const url of [`/c/${c.case_id}`, `/c/${c.case_id}/parts`]) {
      const body = (await w.h.get(ALICE, url)).body;
      const did = activity(body);
      expect(did, url).not.toContain("The agent has done nothing on this case yet.");
      expect(did, url).toContain("<code>role/ci-deployer</code>: a single action an approver signed.");
      expect(did, url).toContain(
        `Signed by You at ${hhmm(t)}; took effect at ${hhmm(applied)}; undone at ${hhmm(endedAt)}, signed by You.`,
      );
      expect(did, url).toContain(`From finding <a href="/${FID}">${escapeHtml(TITLE)}</a>.`);
      expect(did, url).not.toContain("ends by itself at");
      // Nothing is in force: the count is the case's own.
      expect(tile(body), url).toEqual([String(held), String(total)]);
      expect(body, url).toContain("No blocks in place");
    }
  });

  it("once its box ended, the case says it ended by itself", async () => {
    const { w, c, t, applied, endedAt } = await ended("expired");
    const did = activity((await w.h.get(ALICE, `/c/${c.case_id}`)).body);
    expect(did).toContain(
      `Signed by You at ${hhmm(t)}; took effect at ${hhmm(applied)}; ended by itself at ${hhmm(endedAt)}.`,
    );
    expect(did).not.toContain("undone at");
    expect(did).not.toContain("The agent has done nothing on this case yet.");
  });

  it("an action from a finding of no case leaves the case as it was: nothing done, no target counted", async () => {
    const { w, c } = await single({ inCase: false });
    const total = lin(c).length;
    const held = lin(c).filter((a) => ["held", "isolated", "disabled", "contained"].includes(a.state)).length;
    const body = (await w.h.get(ALICE, `/c/${c.case_id}`)).body;
    expect(tile(body)).toEqual([String(held), String(total)]);
    expect(sub(body)).toBe("");
    expect(activity(body)).toContain("The agent has done nothing on this case yet.");
    expect(body).toContain("No blocks in place");
  });
});

it("names the missing page of action requests on Defend", async () => {
  const { h } = await world();
  const list = h.state.listKeys.bind(h.state);
  vi.spyOn(h.state, "listKeys").mockImplementation(async (dir, opts) => {
    const page = await list(dir, opts);
    return dir.endsWith("/console/defend/acts/")
      ? { ...page, complete: false, failure: { page: 2, reason: "read failed" } }
      : page;
  });
  const response = await h.get(ALICE, "/defend");
  expect(response.status).toBe(200);
  expect(response.body).toContain("Action requests incomplete. Page 2 could not be read (read failed).");
});

it.each([
  "PreconditionFailed",
  "AccessDenied",
  "STATE_PRECONDITION_FAILED",
  "STATE_OVERWRITE_REFUSED",
  "STATE_WRITE_FAILED",
  "wrapped denial",
  "wrapped failure",
])("reports a refused listener request write without exposing the store error for %s", async (name) => {
  const { StateError } = await import("../../state/errors.js");
  const denial = Object.assign(new Error("internal detail"), { name: "AccessDenied" });
  const opaque = "arn:aws:s3:::private-test-object/internal-write-detail";
  const error =
    name === "wrapped failure"
      ? new StateError("STATE_WRITE_FAILED", "PutObject failed", {
          cause: Object.assign(new Error(opaque), { name: "InternalError" }),
        })
      : name === "wrapped denial"
        ? new StateError("STATE_WRITE_FAILED", "internal detail", { cause: denial })
        : name === "STATE_WRITE_FAILED" || name === "STATE_PRECONDITION_FAILED" || name === "STATE_OVERWRITE_REFUSED"
          ? new StateError(name, "internal detail")
          : Object.assign(new Error("internal detail"), { name });
  const { h, L } = await world();
  h.clock.now = new Date("2026-10-19T03:01:00Z");
  const page = await h.get(ALICE, LISTENER_POLICY_PATH);
  const form = fillPostForm(page.body, LISTENER_POLICY_REQUEST, {
    listener: `arn:aws:elasticloadbalancing:us-east-1:${foldNow(L).install?.hub_account_id}:listener/app/sample/0123456789abcdef/0123456789abcdef`,
    current: "ELBSecurityPolicy-TLS13-1-2-2021-06",
    policy: LISTENER_POLICIES.application[0] as string,
    clients: "TLSv1.2/ECDHE-RSA-AES128-GCM-SHA256",
    tested: "yes",
  });
  const reject = vi.spyOn(h.state, "putBytesConditional").mockRejectedValue(error);
  const res = await h.post(ALICE, LISTENER_POLICY_REQUEST, form, "defend:listener-policy");
  expect(reject).toHaveBeenCalledOnce();
  expect(res.status).toBe(503);
  expect(res.body).toContain("Plan request could not be saved");
  expect(res.body).toContain("The request could not be written.");
  expect(res.body).not.toMatch(
    /PreconditionFailed|AccessDenied|STATE_WRITE_FAILED|STATE_PRECONDITION_FAILED|STATE_OVERWRITE_REFUSED|internal detail/,
  );
  expect(res.body).not.toContain(opaque);
  expect(res.body).not.toContain("internal-write-detail");
  if (name === "AccessDenied" || name === "wrapped denial")
    expect(res.body).toContain(
      "The console role lacks permission. Ask an administrator to check its write permissions.",
    );
  else if (name === "STATE_WRITE_FAILED" || name === "wrapped failure")
    expect(res.body).toContain("Check the saved requests before submitting again.");
  else
    expect(res.body).toContain(
      "A request already exists at this key. Check the saved requests before submitting again.",
    );
  expect(res.body.split("<main")[1]?.split("</main>")[0]).not.toMatch(/lookup failed/);
});

it.each([
  ["AccessDenied", "The console role lacks permission."],
  ["ThrottlingException", "The source throttled the request."],
  ["TimeoutError", "The read timed out."],
])("diagnoses the actual %s plan read without copying an error message", async (name, why) => {
  const w = await world();
  const id = planIdOf(await ask(w, "contain_role.0"));
  const get = w.h.state.getBytes.bind(w.h.state);
  vi.spyOn(w.h.state, "getBytes").mockImplementation((key, ...args) =>
    key.endsWith(`/${id}.json`)
      ? Promise.reject(Object.assign(new Error("internal detail"), { name }))
      : get(key, ...args),
  );
  const page = await w.h.get(ALICE, `/defend/p/${id}`);
  expect(page.status).toBe(503);
  expect(page.body).toContain(`The state bucket could not be read. Nothing was changed. ${why}`);
  expect(page.body).not.toContain("internal detail");
});

it.each(["AccessDenied", "ThrottlingException", "degraded"])(
  "refuses every plan write after a successful read followed by %s",
  async (name) => {
    const w = await world();
    const { h, L } = w;
    const id = planIdOf(await ask(w, "isolate_instance.1"));
    await answer(w, id);
    const authority = h.deps.authority;
    if (!authority) throw new Error("authority required");
    const write = vi.spyOn(h.state, "putBytesConditional");
    authority.fold = () =>
      name === "degraded"
        ? Promise.resolve({ ...foldNow(L), degraded: "unread" as const })
        : Promise.reject(Object.assign(new Error("opaque"), { name }));
    const { RULE_WIZARD_FORM } = await import("./rules.js");
    const responses = [
      await ask(w, "isolate_instance.1"),
      await h.post(ALICE, LISTENER_POLICY_REQUEST, {}, "defend:listener-policy"),
      await h.post(ALICE, "/rules/new", {}, RULE_WIZARD_FORM),
    ];
    expect(write).not.toHaveBeenCalled();
    for (const res of responses) {
      expect(res.status).toBe(503);
      if (name !== "degraded") {
        expect(res.body).toContain(
          name === "AccessDenied" ? "The console role lacks permission." : "The source throttled the request.",
        );
        expect(res.body).not.toContain("without a specific reason");
      }
    }
    if (name !== "degraded")
      for (const path of ["/defend/orders", `/defend/p/${id}`]) {
        const res = await h.get(ALICE, path);
        const text =
          res.body
            .split("<main")[1]
            ?.split("</main>")[0]
            ?.replace(/<aside[^>]*aria-label="Read failures"[\s\S]*?<\/aside>/g, "") ?? "";
        expect(text, path).toContain(
          name === "AccessDenied" ? "The console role lacks permission." : "The source throttled the request.",
        );
        expect(text, path).not.toContain("without a specific reason");
      }
  },
);

it.each([
  ["AccessDenied", "The console role lacks permission."],
  ["SlowDown", "The source throttled the request."],
])("reports %s while reading back an existing action before another signature", async (name, why) => {
  const w = await world();
  const { link } = await signed(w, await planned(w, CRITICAL));
  const hash = actHash(link.body);
  const res = await w.h.post(ALICE, "/defend/decide", {
    intent: link.intent,
    record: reply(link.body, w.a),
  });
  expect(res.status).toBe(200);
  const get = w.h.state.getBytes.bind(w.h.state);
  vi.spyOn(w.h.state, "getBytes").mockImplementation((key, ...args) =>
    key.endsWith("/" + hash + ".json")
      ? Promise.reject(Object.assign(new Error("internal message"), { name }))
      : get(key, ...args),
  );
  const b = w.b;
  if (!b) throw new Error("missing second approver");
  const second = await w.h.post(BOB, "/defend/decide", {
    intent: w.h.intent(BOB, actFormId(hash)),
    record: reply(link.body, b),
  });
  expect(second.status).toBe(503);
  expect(second.body).toContain("The recorded action could not be read back. Nothing more was written. " + why);
  expect(second.body).not.toContain("internal message");
  expect(await text(w.h, `console/defend/sigs/${hash}/${b.credential_id}.json`)).toBeNull();
});

it("keeps the local trail group aligned across base updates, deployment and the read boundary", () => {
  const guidance = WATCHING_WORDS.trail_change;
  expect(guidance).toMatch(/wardensec-base\b(?!-)/);
  for (const text of [
    "wardensec-base-deploy",
    "wardensec-boundaries",
    "ApprovedTrailLogGroupArn",
    "TrailLogGroupName",
    ":*",
  ])
    expect(guidance).toContain(text);
});
