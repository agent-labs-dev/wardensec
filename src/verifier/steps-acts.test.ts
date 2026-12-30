import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import * as classes from "../authority/kernel/classes.js";
import { formatUtcSeconds, fromLastModified } from "../authority/kernel/clock.js";
import { fold } from "../authority/kernel/fold.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ACT_MAIL_WORDS, UPGRADE_GAP_WORDS } from "../defend/words.js";
import { s3Error } from "../testing/__fixtures__/awslite-bucket.js";
import { MIN } from "../testing/authority-ledger.js";
import { ADOPTED_KERNEL, actKey, body } from "../testing/defend-authority.js";
import { confirmMac, DENY_ALL_ARN, INSTALL_ID, STATE_BUCKET } from "../testing/verifier-world.js";
import * as authority from "./authority.js";
import { defendAuthority } from "./authority.js";
import { actHash, cancelHash, confirmHash } from "./challenge.js";
import { confirmRequestKey, confirmWords } from "./confirm.js";
import { withKeeperSigs } from "./filings.js";
import { cancelKey, keeperActSlotKeys } from "./hold.js";
import { HELD_GRACE_S } from "./judge/quorum.js";
import { verifierWake } from "./main.js";
import { ACTS_PREFIX, requestHours } from "./steps-acts.js";
import { DefendStore } from "./store.js";
import { pauseAs, pauseLedger, signResume } from "./testing/__fixtures__/pause.js";
import { VerifierWorld } from "./testing/__fixtures__/world.js";
import { keeper, passkey, signAct, terminalKey, roster as testRoster } from "./testing/judge.js";
import { answeredApply, answerOf, fileRequest, refusalOf, signsAnswer } from "./testing/requests.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// One keeper's signed role quarantine on the fake estate, through the
// verifier's own entry and its own ports: the request, the CONFIRM mail, the confirmation, the solo hold and its HOLD
// notice, the execution through the IAM hand, and the revert at the box's end. The same act with the keeper's cancel
// during the hold never executes.

type Obj = Record<string, Json>;
const ROOT = `wardensec/${INSTALL_ID}/`;

/** The world, its keeper's signed quarantine filed one minute after it was signed, and the act's hash. */
function signed(
  shape: (b: Obj) => Obj = (b) => b,
  w = new VerifierWorld({ held: "account" }),
  at = w.L.t + 2 * MIN,
  cls: "standard" | "critical" = "critical",
  answer: (w: VerifierWorld, b: Obj) => Obj = answeredApply,
) {
  // One keeper contains a role: a critical act, so its confirmation and its hold fit inside its life.
  const b = answer(w, shape(body(at, { cls })));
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
  const key = `${requestHours(filed)[0]}${hash}.json`;
  w.state.clock = () => filed;
  w.state.put(`${ROOT}${key}`, canon({ body: b, sigs: [signAct(k, c14n)] }));
  w.state.clock = null;
  return { w, b, hash, k, filed, roster: view.roster };
}

const objectOf = (w: VerifierWorld, key: string): Obj | undefined => {
  const o = w.state.objects.find((x) => x.key === `${ROOT}${key}`);
  return o === undefined ? undefined : (JSON.parse(o.body.toString("utf8")) as Obj);
};
const entriesOf = (w: VerifierWorld): Obj[] =>
  w.state.objects
    .filter((o) => o.key.startsWith(`${ROOT}defend/ledger/`))
    .sort((a, b) => (a.key < b.key ? -1 : 1))
    .map((o) => JSON.parse(o.body.toString("utf8")) as Obj);
const writes = (w: VerifierWorld) => w.fake.calls.filter((c) => !/^(Get|List)/.test(c.operation));

/** Runs one sweep at `ms`, every effecting step built (standing orders and plans are the other slices'). */
async function sweepAt(w: VerifierWorld, ms: number, memos: ReturnType<VerifierWorld["memos"]>) {
  w.at = ms;
  w.state.clock = () => ms;
  const r = await verifierWake(
    w.wiring({ standing_orders: () => Promise.resolve("ok"), plan_requests: () => Promise.resolve("ok") }, memos),
  );
  w.state.clock = null;
  return r;
}

/** One sweep at `ms` that also answers the console's plan requests (step 11), as production runs it. */
async function answeredAt(w: VerifierWorld, ms: number, memos: ReturnType<VerifierWorld["memos"]>) {
  w.at = ms;
  w.state.clock = () => ms;
  await verifierWake(w.wiring({ standing_orders: () => Promise.resolve("ok") }, memos));
  w.state.clock = null;
}

/** The console files an undo or renew of `hash` at `ms`; the verifier answers it in the next sweep. The signing shape. */
async function requested(
  w: VerifierWorld,
  memos: ReturnType<VerifierWorld["memos"]>,
  b: Obj,
  hash: string,
  intent: "revert" | "renew",
  ms: number,
) {
  const id = fileRequest(w, ms, intent, hash, (b.plan as Obj).items as Json[], String(b.instance_id));
  await answeredAt(w, ms + 20_000, memos);
  const answer = answerOf(w, id);
  if (answer === null) throw new Error(`no answer: ${JSON.stringify(refusalOf(w, id))}`);
  return signsAnswer(answer, hash);
}

function ledgerKinds(w: VerifierWorld): string[] {
  return w.state.objects
    .filter((o) => o.key.startsWith(`${ROOT}defend/ledger/`))
    .sort((a, b) => (a.key < b.key ? -1 : 1))
    .map((o) => {
      const e = JSON.parse(o.body.toString("utf8")) as Obj;
      const call = e.call as Obj | undefined;
      return call === undefined ? String(e.kind) : `${String(e.kind)}:${String(call.op)}`;
    });
}

const subjects = (w: VerifierWorld) =>
  w.published.map((p) => {
    const topic = p.topic.split(":").pop();
    const label = topic === "wardensec-defend-confirm" ? p.message.split("\n")[0] : p.subject.split(" ")[1];
    return `${topic} ${label}`;
  });

/** The keeper types the mailed words: the console files the signed confirmation under the act's directory. */
async function confirm(
  w: VerifierWorld,
  hash: string,
  k: ReturnType<typeof signed>["k"],
  b: Obj,
  ms: number,
  typed?: readonly string[],
) {
  const words = typed ?? [...(await confirmWords({ generateMac: (m) => Promise.resolve(confirmMac(m)) }, hash))];
  const cbody: Obj = {
    v: 1,
    kind: "defend.confirm",
    hub_account: String(b.hub_account_id),
    instance: String(b.instance_id),
    act_hash: hash,
    words,
    not_after: String(b.not_after),
  };
  const c14n = canon(cbody);
  w.state.clock = () => ms;
  w.state.put(
    `${ROOT}${confirmRequestKey(hash, k.cred.credential_id, confirmHash(c14n))}`,
    canon({ body: cbody, sig: signAct(k, c14n, { tag: "WDDC" }) }),
  );
  w.state.clock = null;
}

/** The same sweep run by a verifier whose own release is not the adopted one. */
async function gapAt(w: VerifierWorld, ms: number, memos: ReturnType<VerifierWorld["memos"]>) {
  w.at = ms;
  w.state.clock = () => ms;
  const wiring = w.wiring(
    { standing_orders: () => Promise.resolve("ok"), plan_requests: () => Promise.resolve("ok") },
    memos,
  );
  const r = await verifierWake({ ...wiring, env: () => ({ ...w.env, WD_RELEASE: "v9.9.9" }) });
  w.state.clock = null;
  return r;
}

describe("between a release's adoption and its stack step", () => {
  /** A confirmed solo quarantine, held out and applied by the adopted verifier. */
  async function applied() {
    const { w, b, hash, k, filed } = signed();
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, memos);
    const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
    await sweepAt(w, until + 2 * MIN, memos);
    expect(attached(w)).toEqual([DENY_ALL_ARN]);
    const accepted = entriesOf(w).find((e) => e.kind === "accepted");
    return { w, b, hash, memos, until, expires: Date.parse(String(accepted?.expires_at)), accepted };
  }

  it("confirms a live act and undoes it at its box's end, under the build that applied it", async () => {
    const { w, memos, expires, accepted } = await applied();
    const from = entriesOf(w).length;
    await gapAt(w, expires - 10 * MIN, memos);
    const r = await gapAt(w, expires + MIN, memos);
    // The authority still says this verifier is not the adopted one, and the live hold ends all the same.
    expect(r.result).toMatchObject({ outcomes: { reverts: "ok", confirmations: "ok" } });
    expect(attached(w)).toEqual([]);
    const later = entriesOf(w).slice(from);
    expect(later.map((e) => e.kind)).toEqual(expect.arrayContaining(["confirmed", "revert_intent", "reverted"]));
    expect(new Set(later.map((e) => e.verifier_build))).toEqual(new Set([accepted?.verifier_build]));
  });

  it("still checks a live hold, and leaves putting it back to the adopted verifier", async () => {
    const { w, hash, memos, until } = await applied();
    await w.actor("arn:aws:iam::444455556666:role/Intruder").detachRolePolicy("ci-deployer", DENY_ALL_ARN);
    const r = await gapAt(w, until + 5 * MIN, memos);
    expect(r.result).toMatchObject({ outcomes: { hold_check: "ok" } });
    expect(attached(w)).toEqual([]);
    // The undone hold pages once, however long the gap lasts.
    const pages = () => w.published.filter((m) => m.message.includes(UPGRADE_GAP_WORDS.hold_undone));
    expect(pages().map((m) => m.subject)).toEqual([`Warden ALERT ${hash.slice(0, 12)}`]);
    await gapAt(w, until + 5 * MIN + 30_000, memos);
    expect(pages()).toHaveLength(1);
    await sweepAt(w, until + 6 * MIN, memos);
    expect(attached(w)).toEqual([DENY_ALL_ARN]);
  });

  it("renews a live act on a signature the verifier answered before the adoption", async () => {
    const { w, b, hash, memos, until } = await applied();
    const ren = signed(await requested(w, memos, b, hash, "renew", until + 2 * MIN), w, until + 3 * MIN);
    await gapAt(w, ren.filed + MIN, memos);
    expect(entriesOf(w).filter((e) => e.kind === "renewed")).toHaveLength(1);
    expect(entriesOf(w).filter((e) => e.kind === "refused")).toEqual([]);
  });

  it("undoes a live act on a signed early undo, after the hold a solo undo waits", async () => {
    const { w, b, hash, memos, until } = await applied();
    const rev = signed(await requested(w, memos, b, hash, "revert", until + 2 * MIN), w, until + 3 * MIN);
    await confirm(w, rev.hash, rev.k, rev.b, rev.filed + MIN);
    await gapAt(w, rev.filed + 2 * MIN, memos);
    const revUntil = Date.parse(String(objectOf(w, `defend/holds/${rev.hash}.json`)?.hold_until));
    expect(revUntil).toBeGreaterThanOrEqual(rev.filed + 30 * MIN);
    expect(attached(w)).toEqual([DENY_ALL_ARN]);
    await gapAt(w, revUntil + 2 * MIN, memos);
    expect(attached(w)).toEqual([]);
  });

  it("answers a keeper's new undo in the gap, under the build the act was taken with, and runs it once signed", async () => {
    const { w, b, hash, memos, until, accepted } = await applied();
    const ask = until + 3 * MIN;
    const id = fileRequest(w, ask, "revert", hash, (b.plan as Obj).items as Json[], String(b.instance_id));
    w.at = ask + 20_000;
    w.state.clock = () => w.at;
    const wiring = w.wiring({ standing_orders: () => Promise.resolve("ok") }, memos);
    await verifierWake({ ...wiring, env: () => ({ ...w.env, WD_RELEASE: "v9.9.9" }) });
    w.state.clock = null;
    const answer = answerOf(w, id);
    if (answer === null) throw new Error(`no answer: ${JSON.stringify(refusalOf(w, id))}`);
    expect(answer).toMatchObject({ intent: "revert", verifier_build: accepted?.verifier_build });
    const rev = signed(signsAnswer(answer, hash), w, ask + MIN);
    await confirm(w, rev.hash, rev.k, rev.b, rev.filed + MIN);
    await gapAt(w, rev.filed + 2 * MIN, memos);
    const revUntil = Date.parse(String(objectOf(w, `defend/holds/${rev.hash}.json`)?.hold_until));
    await gapAt(w, revUntil + 2 * MIN, memos);
    expect(attached(w)).toEqual([]);
  });

  it("leaves an accepted act that made no call to the adopted verifier", async () => {
    const { w, b, hash, k, filed } = signed();
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, memos);
    const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
    // Accepted, and its act session refused before the first call.
    w.stsWorks = false;
    await sweepAt(w, until + 2 * MIN, memos);
    w.stsWorks = true;
    expect(ledgerKinds(w).at(-1)).toBe("accepted");
    await gapAt(w, until + 3 * MIN, memos);
    expect(ledgerKinds(w).at(-1)).toBe("accepted");
    expect(writes(w)).toEqual([]);
    await sweepAt(w, until + 4 * MIN, memos);
    expect(attached(w)).toEqual([DENY_ALL_ARN]);
  });

  it("leaves the item of a begun act that made no call to the adopted verifier", async () => {
    const world = new VerifierWorld({ held: "account" });
    const ops = world.fake.addRole("ops-runner");
    const { w, b, hash, k, filed } = signed((x) => {
      const plan = x.plan as Obj;
      const [item] = plan.items as Obj[];
      const second = JSON.parse(
        JSON.stringify(item).replaceAll("ci-deployer", "ops-runner").replaceAll("AROAEXAMPLEROLEID0001", ops.id),
      );
      return { ...x, plan: { ...plan, items: [item as Obj, second] } };
    }, world);
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, memos);
    const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
    // The first item is contained; no session opens after its call, so the second makes none.
    w.fake.intercept = ({ operation }, run) => {
      if (operation === "AttachRolePolicy") w.stsWorks = false;
      return run();
    };
    await sweepAt(w, until + 2 * MIN, memos);
    w.fake.intercept = (_req, run) => run();
    w.stsWorks = true;
    expect(attached(w)).toEqual([DENY_ALL_ARN]);
    await gapAt(w, until + 3 * MIN, memos);
    expect(entriesOf(w).filter((e) => e.kind === "intent" && (e.call as Obj).item !== 0)).toEqual([]);
    expect(ops.attached).toEqual([]);
    await sweepAt(w, until + 4 * MIN, memos);
    expect(ops.attached).toEqual([DENY_ALL_ARN]);
  });

  it("keeps a signed renewal waiting, not refused, while a cold process cannot read the authority", async () => {
    const { w, b, hash, memos, until } = await applied();
    const ren = signed(await requested(w, memos, b, hash, "renew", until + 2 * MIN), w, until + 3 * MIN);
    const aws = w.aws.bind(w);
    w.aws = (...a) => ({ ...aws(...a), iam: { listRoleTags: () => Promise.reject(new Error("throttled")) } });
    const r = await sweepAt(w, ren.filed + MIN, w.memos());
    expect(r.result).toMatchObject({ outcomes: { fold: "failed" } });
    expect(entriesOf(w).filter((e) => e.kind === "refused" || e.kind === "renewed")).toEqual([]);
    expect(objectOf(w, `defend/verdicts/${ren.hash}.json`)).toBeUndefined();
    w.aws = aws;
    await sweepAt(w, ren.filed + 2 * MIN, w.memos());
    expect(entriesOf(w).filter((e) => e.kind === "renewed")).toHaveLength(1);
  });

  it("starts no new act, and refuses none: the signed request waits for the adopted verifier", async () => {
    const { w, b, hash, k, filed } = signed();
    const memos = w.memos();
    await sweepAt(w, filed + MIN, memos);
    await confirm(w, hash, k, b, filed + 2 * MIN);
    const before = ledgerKinds(w);
    await gapAt(w, filed + 3 * MIN, memos);
    expect(ledgerKinds(w)).toEqual(before);
    expect(objectOf(w, `defend/verdicts/${hash}.json`)).toBeUndefined();
    expect(objectOf(w, `defend/holds/${hash}.json`)).toBeUndefined();
    expect(writes(w)).toEqual([]);
    await sweepAt(w, filed + 4 * MIN, memos);
    const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
    await gapAt(w, until + 2 * MIN, memos);
    expect(writes(w)).toEqual([]);
    await sweepAt(w, until + 3 * MIN, memos);
    expect(attached(w)).toEqual([DENY_ALL_ARN]);
  });
});

describe.each(["the verifier's own", "a signed"] as const)("under %s pause", (whose) => {
  /** A confirmed solo quarantine, held out, and the sweep that accepts it. */
  async function accepted(sessions = true) {
    const { w, b, hash, k, filed } = signed();
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, memos);
    const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
    w.stsWorks = sessions;
    await sweepAt(w, until + 2 * MIN, memos);
    w.stsWorks = true;
    return { w, hash, until, memos };
  }

  it("makes no first call of an act accepted before it, ends it unchanged and says to sign it again", async () => {
    const { w, hash, until } = await accepted(false);
    expect(ledgerKinds(w).at(-1)).toBe("accepted");
    await pauseAs(w, whose, until + 2 * MIN + 10_000);
    await sweepAt(w, until + 3 * MIN, w.memos());
    await sweepAt(w, until + 8 * MIN, w.memos());
    expect(writes(w)).toEqual([]);
    expect(ledgerKinds(w).filter((k) => k.startsWith("intent"))).toEqual([]);
    await sweepAt(w, until + 13 * MIN, w.memos());
    await sweepAt(w, until + 14 * MIN, w.memos());
    expect(writes(w)).toEqual([]);
    expect(entriesOf(w).filter((e) => e.kind === "compensated")).toMatchObject([
      { act_hash: hash, call: { outcome: "NoMutation" } },
    ]);
    const mails = w.published.filter((m) => m.message.includes(ACT_MAIL_WORDS.never_started));
    expect(mails.map((m) => m.subject)).toEqual([`Warden ALERT ${hash.slice(0, 12)}`]);
  });

  it("still undoes, at its box's end, what was in force before it", async () => {
    const { w, until } = await accepted();
    expect(attached(w)).toEqual([DENY_ALL_ARN]);
    const expires = Date.parse(String(entriesOf(w).find((e) => e.kind === "accepted")?.expires_at));
    await pauseAs(w, whose, expires - 5 * MIN);
    expect(expires).toBeGreaterThan(until);
    await sweepAt(w, expires + MIN, w.memos());
    expect(attached(w)).toEqual([]);
  });

  it("finishes the remaining steps of an act that had made a call, so none is left half applied", async () => {
    const { w, b, hash, k, filed } = signed();
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, memos);
    const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
    // No session opens after the first write.
    w.fake.intercept = (_req, run) => {
      if (writes(w).length > 0) w.stsWorks = false;
      return run();
    };
    await sweepAt(w, until + 2 * MIN, memos);
    w.fake.intercept = (_req, run) => run();
    w.stsWorks = true;
    const steps = new Set(entriesOf(w).flatMap((e) => (e.kind === "intent" ? [(e.call as Obj).step] : [])));
    expect(steps).toEqual(new Set([0]));
    await pauseAs(w, whose, until + 2 * MIN + 10_000);
    await sweepAt(w, until + 4 * MIN, w.memos());
    expect(attached(w)).toEqual([DENY_ALL_ARN]);
    expect(ledgerKinds(w).some((x) => x.startsWith("read_back_ok"))).toBe(true);
  });
});

type Bar = "the verifier's own pause" | "a signed pause" | "an unfinished upgrade";
const attached = (w: VerifierWorld) => w.fake.roles.get("ci-deployer")?.attached;
const calls = (w: VerifierWorld) => writes(w).filter((c) => c.operation === "AttachRolePolicy").length;

/** An act whose first call's intent is stored and whose answer never came, then the bar. `landed`: IAM made it. */
async function unanswered(landed: boolean, bar: Bar) {
  const { w, b, hash, k, filed } = signed();
  const memos = w.memos();
  await confirm(w, hash, k, b, filed + MIN);
  await sweepAt(w, filed + 2 * MIN, memos);
  const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
  w.fake.intercept = async (req, run) => {
    if (/^(Get|List)/.test(req.operation)) return run();
    if (landed) await run();
    w.stsWorks = false;
    throw new Error("no answer");
  };
  await sweepAt(w, until + 2 * MIN, memos);
  w.fake.intercept = (_req, run) => run();
  w.stsWorks = true;
  expect(ledgerKinds(w).slice(-2)).toEqual(["accepted", "intent:attach_role_policy"]);
  expect(attached(w)).toEqual(landed ? [DENY_ALL_ARN] : []);
  if (bar === "the verifier's own pause") await pauseAs(w, "the verifier's own", until + 2 * MIN + 10_000);
  if (bar === "a signed pause") await pauseAs(w, "a signed", until + 2 * MIN + 10_000);
  const at = (min: number) => (bar === "an unfinished upgrade" ? gapAt : sweepAt)(w, until + min * MIN, w.memos());
  return { w, hash, until, at };
}

describe.each(["the verifier's own pause", "a signed pause", "an unfinished upgrade"] as const)("under %s", (bar) => {
  it("does not send a first call again that changed nothing, and ends its item with the start window", async () => {
    const { w, hash, at } = await unanswered(false, bar);
    for (const min of [3, 7, 9, 11]) await at(min);
    expect(calls(w)).toBe(1);
    expect(ledgerKinds(w).filter((k) => k.startsWith("applied"))).toEqual([]);
    for (const min of [13, 16]) await at(min);
    expect([calls(w), attached(w)]).toEqual([1, []]);
    expect(entriesOf(w).filter((e) => e.kind === "compensated")).toMatchObject([{ act_hash: hash }]);
  });

  it("finds the change a first call made though its answer was lost, and keeps it", async () => {
    const { w, at } = await unanswered(true, bar);
    for (const min of [3, 7, 13]) await at(min);
    expect([calls(w), attached(w)]).toEqual([1, [DENY_ALL_ARN]]);
    expect(ledgerKinds(w).slice(-2)).toEqual(["applied:attach_role_policy", "read_back_ok:attach_role_policy"]);
  });
});

it("sends an unproven first call again once the upgrade finishes inside its start window", async () => {
  const { w, at, until } = await unanswered(false, "an unfinished upgrade");
  for (const min of [3, 8]) await at(min);
  expect(attached(w)).toEqual([]);
  await sweepAt(w, until + 9 * MIN, w.memos());
  expect([calls(w), attached(w)]).toEqual([2, [DENY_ALL_ARN]]);
});

describe("the pause the verifier records after a wrong write", () => {
  const HOUR = 60 * MIN;
  const estateOf = (keepers: 1 | 2 = 1) => new VerifierWorld({ held: "account", witness: false, keepers });
  const pauses = (w: VerifierWorld) =>
    entriesOf(w).flatMap((e) => (e.kind === "paused" || e.kind === "resumed" ? [String(e.kind)] : []));

  /** A signed act filed now, and the verdict of the sweep a minute later. */
  async function actAt(w: VerifierWorld, ms: number) {
    w.L.t = ms;
    const s = signed((b) => b, w, ms);
    await sweepAt(w, s.filed + MIN, w.memos());
    return objectOf(w, `defend/verdicts/${s.hash}.json`);
  }

  it("refuses a new signed act as paused", async () => {
    const w = estateOf();
    await pauseLedger(w, w.at);
    expect(await actAt(w, w.at + MIN)).toMatchObject({ verdict: "refused", why: "paused" });
    expect(writes(w)).toEqual([]);
  });

  it("ends on one keeper's resume only after the four hours such a resume waits, and then acts are taken", async () => {
    const w = estateOf();
    const at = w.at;
    await pauseLedger(w, at);
    signResume(w, at + 10 * MIN);
    // The fold applies the record after its own hour; the verifier's pause waits the longer one.
    await sweepAt(w, at + 3 * HOUR, w.memos());
    expect(pauses(w)).toEqual(["paused"]);
    expect(await actAt(w, at + 3 * HOUR + 2 * MIN)).toMatchObject({ why: "paused" });
    await sweepAt(w, at + 4 * HOUR + 15 * MIN, w.memos());
    expect(pauses(w)).toEqual(["paused", "resumed"]);
    // Written once, and the next signed act is judged on its own merits: it waits for its confirmation.
    expect(await actAt(w, at + 4 * HOUR + 20 * MIN)).toBeUndefined();
    expect(pauses(w)).toEqual(["paused", "resumed"]);
    expect(ledgerKinds(w).at(-1)).toBe("pending_quorum");
  });

  it("ends at once on a resume two keepers signed", async () => {
    const w = estateOf(2);
    const at = w.at;
    await pauseLedger(w, at);
    signResume(w, at + 10 * MIN);
    await sweepAt(w, at + 12 * MIN, w.memos());
    expect(pauses(w)).toEqual(["paused", "resumed"]);
  });

  it("is not ended by a resume signed before a wrong write found under the pause", async () => {
    const w = estateOf();
    const at = w.at;
    await pauseLedger(w, at);
    signResume(w, at + 10 * MIN);
    await pauseLedger(w, at + HOUR, "deviation");
    await sweepAt(w, at + 8 * HOUR, w.memos());
    expect(pauses(w)).toEqual(["paused"]);
    signResume(w, at + 8 * HOUR + MIN);
    await sweepAt(w, at + 12 * HOUR + 10 * MIN, w.memos());
    expect(pauses(w)).toEqual(["paused", "resumed"]);
  });

  it("is not ended by a resume signed before it, nor by an older one once Defend pauses again", async () => {
    const w = estateOf(2);
    const at = w.at;
    signResume(w, at);
    await pauseLedger(w, at + 10 * MIN);
    await sweepAt(w, at + 10 * HOUR, w.memos());
    expect(pauses(w)).toEqual(["paused"]);
    signResume(w, at + 10 * HOUR + MIN);
    await sweepAt(w, at + 10 * HOUR + 5 * MIN, w.memos());
    expect(pauses(w)).toEqual(["paused", "resumed"]);
    await pauseLedger(w, at + 11 * HOUR);
    await sweepAt(w, at + 20 * HOUR, w.memos());
    expect(pauses(w)).toEqual(["paused", "resumed", "paused"]);
  });
});

describe("one signed act, request to revert, through the verifier's entry", () => {
  it.each(["WDD1", "WDR1"] as const)(
    "counts only verified signatures toward the four-credential bound for %s",
    async (tag) => {
      const keys = Array.from({ length: 9 }, (_, i) => passkey(`keeper${i}`));
      const roster = testRoster(keys.map((k) => keeper(k.keeper, [k])));
      const text = canon({ note: "Confirm this request" });
      const sigs = keys.map((k) => signAct(k, text, { tag }));
      const dir = tag === "WDD1" ? "console/defend/sigs/" : "console/defend/plan-sigs/";
      const files = new Map(
        keys.map((k, i) => [
          `${dir}${k.cred.credential_id}.json`,
          {
            state: "present",
            lm: 2,
            text:
              i === 1
                ? "not json"
                : i === 2
                  ? canon(sigs[0] as Obj)
                  : i === 3
                    ? canon(signAct(k, "{}", { tag }))
                    : i === 4
                      ? ` ${canon(sigs[i] as Obj)}`
                      : canon(sigs[i] as Obj),
          },
        ]),
      );
      const read = vi.fn((key: string) => Promise.resolve(files.get(key)));
      const result = await withKeeperSigs(
        { read } as never,
        dir,
        [sigs[0] as Obj],
        roster,
        {
          tag,
          body_c14n: text,
          created_ms: 0,
          last_modified_ms: 1,
          cls: "standard",
          renew: false,
        },
        10,
      );
      expect(result).toEqual([sigs[0], sigs[5], sigs[6], sigs[7]]);
      expect(read).toHaveBeenCalledTimes(7);
    },
  );

  it("merges only canonical, credential-named co-signatures on a later sweep and records what passed", async () => {
    const world = new VerifierWorld({ keepers: 2, witness: false, held: "account" });
    const { w, b, hash, k, filed, roster } = signed(undefined, world);
    const second = actKey(w.key2 ?? w.key, roster);
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    const dir = `${ROOT}console/defend/sigs/${hash}/`;
    const sig = signAct(second, canon(b));
    w.state.clock = () => filed + 2 * MIN;
    for (let i = 0; i < 10; i++) w.state.put(`${dir}invalid-${i}.json`, canon(sig));
    w.state.put(`${dir}wrong.json`, canon(sig));
    w.state.put(`${dir}${k.cred.credential_id}.json`, canon(signAct(k, canon(b))));
    await sweepAt(w, filed + 3 * MIN, memos);
    expect(ledgerKinds(w)).toEqual(["pending_quorum"]);
    w.state.clock = () => filed + 4 * MIN;
    w.state.put(`${dir}${second.cred.credential_id}.json`, canon(sig));
    await sweepAt(w, filed + 5 * MIN, memos);
    const original = objectOf(w, `${requestHours(filed)[0]}${hash}.json`);
    if (!Array.isArray(original?.sigs)) throw new Error("original signatures missing");
    expect(entriesOf(w).find((e) => e.kind === "accepted")?.request).toEqual({
      body: b,
      sigs: [...original.sigs, sig],
    });
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
  });

  it("requires the separately filed terminal signature for an act, a long critical renewal and an early revert", async () => {
    const w = new VerifierWorld({ keepers: 2, witness: false, held: "account" });
    const memos = w.memos();
    const terminal = terminalKey(w.key2?.keeper ?? "", {}, `ssh:wardensec-${INSTALL_ID}`);
    const original = authority.defendAuthority;
    // The test estate enrolls passkeys. Add a terminal credential to its second keeper at the roster boundary.
    const view = vi.spyOn(authority, "defendAuthority").mockImplementation((input) => {
      const a = original(input);
      return {
        ...a,
        roster: {
          ...a.roster,
          read: (k) => (k === "assurance.second_path" ? "terminal" : a.roster.read(k)),
          keepers: a.roster.keepers.map((k) =>
            k.keeper_id === terminal.keeper ? { ...k, credentials: [...k.credentials, terminal.cred] } : k,
          ),
        },
      };
    });
    try {
      const act = signed((b) => {
        const plan = b.plan as Obj;
        const items = (plan.items as Obj[]).map((item) => ({ ...item, time_box_s: 6 * 3600 }));
        return { ...b, plan: { ...plan, items, terminal_required: true } };
      }, w);
      for (const [i, intent] of (["apply", "renew", "revert"] as const).entries()) {
        const at = act.filed + i * 7 * MIN;
        const s =
          intent === "apply" ? act : signed(await requested(w, memos, act.b, act.hash, intent, at), w, at + MIN);
        expect((s.b.plan as Obj).terminal_required).toBe(true);
        await sweepAt(w, s.filed + MIN, memos);
        expect(entriesOf(w).some((e) => e.kind === "pending_quorum" && e.act_hash === s.hash)).toBe(true);
        w.state.clock = () => s.filed + 2 * MIN;
        w.state.put(
          `${ROOT}console/defend/sigs/${s.hash}/${terminal.cred.credential_id}.json`,
          canon(signAct(terminal, canon(s.b))),
        );
        await sweepAt(w, s.filed + 3 * MIN, memos);
        const verdict = objectOf(w, `defend/verdicts/${s.hash}.json`);
        expect(verdict, `${intent} ${verdict?.why}`).toMatchObject({ verdict: "accepted" });
      }
      expect(ledgerKinds(w)).toEqual(
        expect.arrayContaining(["accepted", "renewed", "revert_accepted", "reverted:detach_role_policy"]),
      );
      expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
    } finally {
      view.mockRestore();
    }
  });

  it.each([false, true])(
    "executes a settled standard hold past signing expiry without claiming another keeper slot (spent %s)",
    async (spent) => {
      const world = new VerifierWorld({ held: "account" });
      const { w, b, hash, k, filed, roster } = signed(undefined, world, world.L.t + 2 * MIN, "standard");
      const memos = w.memos();
      const keys = keeperActSlotKeys(k.keeper, fromLastModified(filed), roster.read);
      if (spent) for (const key of keys) w.state.put(ROOT + key, canon({ v: 1, kind: "slot" }));
      await confirm(w, hash, k, b, filed + MIN);
      // The hold and its grace run from the actual notice, even when the first sweep came late.
      await sweepAt(w, filed + (spent ? 9 : 2) * MIN, memos);
      const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
      expect(until).toBeGreaterThan(Date.parse(String(b.not_after)));
      await sweepAt(w, until + MIN - 1000, memos);
      expect(writes(w)).toEqual([]);
      await sweepAt(w, until + MIN, memos);
      expect(ledgerKinds(w)).toContain("read_back_ok:attach_role_policy");
      expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
      expect(keys.filter((key) => objectOf(w, key))).toHaveLength(spent ? keys.length : 0);
      expect(w.state.objects.filter((o) => o.key.includes("/slots/manual_acts_"))).toHaveLength(2);
    },
  );

  it("does not spend manual slots when another claim takes the keeper's last slot", async () => {
    const world = new VerifierWorld({ held: "account" });
    const { w, b, hash, k, filed, roster } = signed(undefined, world, world.L.t + 2 * MIN, "standard");
    const keys = keeperActSlotKeys(k.keeper, fromLastModified(filed), roster.read);
    // Exercise the immediate branch. The current standard policy normally holds a solo keeper.
    const seconds = classes.holdSeconds;
    const policy = vi
      .spyOn(classes, "holdSeconds")
      .mockImplementation((row) => (row === "defend.act.solo_keeper" ? 0 : seconds(row)));
    try {
      await confirm(w, hash, k, b, filed + MIN);
      const put = w.state.transport;
      const race = vi.spyOn(w.state, "transport").mockImplementation((req) => {
        if (req.method === "PUT" && keys.some((key) => req.path.endsWith(key))) {
          w.state.put(decodeURIComponent(req.path.slice(1)), canon({ v: 1, kind: "slot" }));
        }
        return put(req);
      });
      await sweepAt(w, filed + 2 * MIN, w.memos());
      race.mockRestore();
      expect(keys.every((key) => objectOf(w, key))).toBe(true);
      expect(w.state.objects.filter((o) => o.key.includes("/slots/manual_acts_"))).toEqual([]);
      expect(writes(w)).toEqual([]);
    } finally {
      policy.mockRestore();
    }
  });

  it("spends one act's cap slots once when its judgement is retried after the accepted write is lost", async () => {
    const world = new VerifierWorld({ held: "account" });
    const { w, b, hash, k, filed } = signed(undefined, world, world.L.t + 2 * MIN, "standard");
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, w.memos());
    const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
    // The settle judgement claims its slots, then its accepted write is refused: nothing is decided.
    w.state.override = (request) =>
      request.method === "PUT" &&
      request.path.includes("/defend/ledger/") &&
      Buffer.from(request.body ?? "")
        .toString()
        .includes('"kind":"accepted"')
        ? s3Error(403, "AccessDenied")
        : null;
    await sweepAt(w, until + MIN, w.memos());
    w.state.override = null;
    expect(entriesOf(w).filter((e) => e.act_hash === hash && e.kind === "accepted")).toHaveLength(0);
    expect(w.state.objects.filter((o) => o.key.includes("/slots/manual_acts_"))).toHaveLength(2);
    // Judged again from a fresh process, the act reuses the slots that already name it and is accepted once.
    await sweepAt(w, until + 2 * MIN, w.memos());
    expect(entriesOf(w).filter((e) => e.act_hash === hash && e.kind === "accepted")).toHaveLength(1);
    const slots = w.state.objects.filter((o) => o.key.includes("/slots/manual_acts_"));
    expect(slots).toHaveLength(2);
    expect(slots.every((o) => o.body.toString("utf8").includes(hash))).toBe(true);
  });

  it("refuses an otherwise signed manual act outside the folded scope before any hold, session or slot", async () => {
    const { w, filed, hash } = signed(undefined, new VerifierWorld());
    await sweepAt(w, filed + MIN, w.memos());
    expect(objectOf(w, `defend/verdicts/${hash}.json`)).toMatchObject({ why: "not_allowed" });
    expect(w.state.objects.some((o) => o.key.includes("/slots/manual_acts_"))).toBe(false);
    expect(writes(w)).toEqual([]);
  });

  it("does not spend manual slots or write after the solo hold grace expires", async () => {
    const world = new VerifierWorld({ held: "account" });
    const { w, b, hash, k, filed } = signed(undefined, world, world.L.t + 2 * MIN, "standard");
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, memos);
    const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
    await sweepAt(w, until + HELD_GRACE_S * 1000 + MIN, memos);
    expect(objectOf(w, `defend/verdicts/${hash}.json`)).toMatchObject({ why: "expired" });
    expect(w.state.objects.filter((o) => o.key.includes("/slots/manual_acts_"))).toEqual([]);
    expect(writes(w)).toEqual([]);
  });

  it("quarantines a role: confirmation mail, hold, execute, revert at the box's end", async () => {
    const { w, b, hash, k, filed } = signed();
    const memos = w.memos();
    // Sweep 1: the keeper's act waits for its confirmation. The CONFIRM mail goes to the confirm topic only; the SIGN
    // mail of its pending_quorum entry to the pager.
    await sweepAt(w, filed + MIN, memos);
    expect(ledgerKinds(w)).toEqual(["pending_quorum"]);
    const first = ["wardensec-defend-confirm CONFIRM", "wardensec-pager SIGN"];
    expect(subjects(w)).toEqual(first);
    // A second sweep mails nothing again.
    await sweepAt(w, filed + 2 * MIN, memos);
    expect(subjects(w)).toEqual(first);
    // The keeper confirms; the next sweep holds the solo act and announces it on the pager.
    await confirm(w, hash, k, b, filed + 3 * MIN);
    await sweepAt(w, filed + 4 * MIN, memos);
    expect(subjects(w)).toEqual([...first, "wardensec-pager HOLD"]);
    expect(w.state.objects.some((o) => o.key === `${ROOT}defend/holds/${hash}.json`)).toBe(true);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
    // After the hold, the act runs: accepted, write-ahead, applied, read back. DenyAll is on the role.
    const held = JSON.parse(
      (w.state.objects.find((o) => o.key === `${ROOT}defend/holds/${hash}.json`)?.body ?? Buffer.from("{}")).toString(),
    ) as Obj;
    const runAt = Date.parse(String(held.hold_until)) + 2 * MIN;
    const r = await sweepAt(w, runAt, memos);
    expect(ledgerKinds(w)).toEqual([
      "pending_quorum",
      "accepted",
      "intent:attach_role_policy",
      "applied:attach_role_policy",
      "read_back_ok:attach_role_policy",
    ]);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
    expect(subjects(w)).toEqual([
      ...first,
      "wardensec-pager HOLD",
      "wardensec-pager APPROVED",
      "wardensec-pager ACTED",
    ]);
    expect("verdicts" in r.result && r.result.verdicts.accepted).toBe(1);
    // Every call was made with an act role session tagged for this act, never the verifier's own credentials.
    const writes = w.fake.calls.filter((c) => c.operation === "AttachRolePolicy");
    expect(writes).toHaveLength(1);
    const session = w.assumes.find((a) => a.roleSessionName.startsWith("wd-a-"));
    expect(Object.fromEntries((session?.tags ?? []).map((t) => [t.key, t.value]))).toMatchObject({
      "wd-mode": "act",
      "wd-action": "aws.iam.role.quarantine",
      "wd-act": hash.slice(0, 32),
      "wd-target": "ci-deployer",
    });
    // The box ends: the revert runs under revert credentials, CloudTrail shows no foreign write, the role is clean.
    const accepted = w.state.objects.find((o) => o.body.toString().includes('"kind":"accepted"'));
    const expires = Date.parse(String((JSON.parse(String(accepted?.body)) as Obj).expires_at));
    // Before it ends, one ENDING mail inside its notice (the larger of 15 minutes and a quarter of the box), once.
    await sweepAt(w, expires - 10 * MIN, memos);
    await sweepAt(w, expires - 5 * MIN, memos);
    expect(ledgerKinds(w).slice(5)).toEqual(["expiring", "confirmed:attach_role_policy"]);
    expect(subjects(w)).toEqual([
      ...first,
      "wardensec-pager HOLD",
      "wardensec-pager APPROVED",
      "wardensec-pager ACTED",
      "wardensec-pager ENDING",
    ]);
    const ending = w.published.at(-1)?.message ?? "";
    expect(ending).toContain(`To renew, open action ${hash.slice(0, 12)} in Defend in your console.`);
    await sweepAt(w, expires + MIN, memos);
    // The same sweep's confirmations step finds the act key's write in CloudTrail and records it confirmed.
    expect(ledgerKinds(w).slice(7)).toEqual([
      "revert_intent:detach_role_policy",
      "applied:detach_role_policy",
      "reverted:detach_role_policy",
    ]);
    expect(subjects(w).filter((x) => x.endsWith("ENDING"))).toHaveLength(1);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
    expect(w.state.objects.some((o) => o.key === `${ROOT}defend/verdicts/${hash}.json`)).toBe(true);
    // every call above ran under the session policy it was assumed with, and none was refused.
    expect(w.refused).toEqual([]);
    expect(w.fake.calls.filter((c) => c.operation === "ListAttachedRolePolicies").length).toBeGreaterThan(0);
  });

  it("never executes the act its keeper canceled during the hold", async () => {
    const { w, b, hash, k, filed } = signed();
    const memos = w.memos();
    await sweepAt(w, filed + MIN, memos);
    await confirm(w, hash, k, b, filed + 2 * MIN);
    await sweepAt(w, filed + 3 * MIN, memos);
    // The keeper cancels from the HOLD mail: the console files the signed cancel under the act's directory.
    const created = filed + 4 * MIN;
    const cb: Obj = {
      v: 1,
      ctx: "wardensec.defend.v1",
      kind: "defend.cancel",
      instance_id: String(b.instance_id),
      hub_account_id: String(b.hub_account_id),
      created: formatUtcSeconds(Math.floor(created / 1000) * 1000),
      not_after: formatUtcSeconds(Math.floor(created / 1000) * 1000 + 15 * MIN),
      nonce: "UmVwbGF5Q2FuY2VsTm9uY2VB",
      note: "Not me.",
      act_hash: hash,
    };
    const c14n = canon(cb);
    w.state.clock = () => created + 30_000;
    for (let n = 0; n < 12; n++) {
      const invalid = { ...cb, note: `Other confirmation ${n}` };
      w.state.put(
        `${ROOT}${cancelKey(hash, cancelHash(canon(invalid)))}`,
        canon({ body: invalid, sig: signAct(k, c14n) }),
      );
    }
    w.state.put(`${ROOT}${cancelKey(hash, cancelHash(c14n))}`, canon({ body: cb, sig: signAct(k, c14n) }));
    w.state.clock = null;
    for (let m = 6; m <= 40; m += 2) await sweepAt(w, filed + m * MIN, memos);
    expect(ledgerKinds(w)).toEqual(["pending_quorum", "refused"]);
    expect(w.fake.calls.filter((c) => !/^(Get|List)/.test(c.operation))).toEqual([]);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
  });

  it("refuses the act as confirm_failed after three wrong confirmations, and never executes it", async () => {
    const { w, b, hash, k, filed } = signed();
    const memos = w.memos();
    await sweepAt(w, filed + MIN, memos);
    for (const n of [1, 2, 3]) {
      // Real words, but another act's: what a lying signing page would have shown.
      const other = [
        ...(await confirmWords({ generateMac: (m) => Promise.resolve(confirmMac(m)) }, String(n).repeat(64))),
      ];
      await confirm(w, hash, k, b, filed + (1 + n) * MIN, other);
      await sweepAt(w, filed + (1 + n) * MIN + 30_000, memos);
    }
    await sweepAt(w, filed + 10 * MIN, memos);
    const refused = w.state.objects.find((o) => o.body.toString().includes('"kind":"refused"'));
    expect(JSON.parse(String(refused?.body)).refusal).toBe("confirm_failed");
    expect(w.fake.calls.filter((c) => !/^(Get|List)/.test(c.operation))).toEqual([]);
  });

  it("announces the hold of a solo act first judged after its hold would have ended, and never runs it unannounced", async () => {
    const { w, b, hash, k, filed } = signed();
    const memos = w.memos();
    // The keeper confirms at once; no sweep reads the request for twenty minutes (a missed schedule, a flood).
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 20 * MIN, memos);
    expect(ledgerKinds(w)).toEqual([]);
    expect(writes(w)).toEqual([]);
    expect(subjects(w)).toEqual(["wardensec-pager HOLD"]);
    const held = objectOf(w, `defend/holds/${hash}.json`);
    const until = Date.parse(String(held?.hold_until));
    // The hold counts from the notice: the whole hold to cancel.
    expect(until).toBeGreaterThanOrEqual(filed + 35 * MIN);
    await sweepAt(w, until, memos);
    expect(writes(w)).toEqual([]);
    await sweepAt(w, until + 2 * MIN, memos);
    expect(ledgerKinds(w).slice(0, 2)).toEqual(["accepted", "intent:attach_role_policy"]);
  });

  it("refuses a signed new act whose plan is not the verifier's stored answer, before any mail, and never runs it", async () => {
    // The verifier answered one plan and the act embeds other bytes (another principal's unique id), or it answered nothing.
    const forgeries: ((w: VerifierWorld, b: Obj) => Obj)[] = [
      (w, b) => {
        const a = answeredApply(w, b);
        const plan = a.plan as Obj;
        const items = (plan.items as Obj[]).map((i) => ({
          ...i,
          target: { ...(i.target as Obj), unique_id: "AROAEXAMPLEROLEID0002" },
        }));
        return { ...a, plan: { ...plan, items } };
      },
      (_w, b) => b,
    ];
    for (const forge of forgeries) {
      const world = new VerifierWorld({ held: "account" });
      const { w, hash, filed } = signed((b) => b, world, world.L.t + 2 * MIN, "critical", forge);
      await sweepAt(w, filed + MIN, w.memos());
      expect(entriesOf(w).map((e) => [e.act_hash, e.kind, e.refusal])).toEqual([[hash, "refused", "plan_unknown"]]);
      expect(writes(w)).toEqual([]);
      expect(subjects(w)).toEqual([]);
    }
  });

  it("refuses as expired an act first judged after its not_after, even within a hold's grace", async () => {
    // A standard act on a target no incident suggests: one keeper, no confirmation, a 15-minute hold, a 14-minute life.
    const world = new VerifierWorld({ held: "account" });
    const { w, filed } = signed((b) => b, world, world.L.t + 2 * MIN, "standard");
    const memos = w.memos();
    // First read two minutes past not_after (a missed schedule): inside one sweep window of the hold's end.
    await sweepAt(w, filed + 16 * MIN, memos);
    expect(entriesOf(w).map((e) => [e.kind, e.refusal])).toEqual([["refused", "expired"]]);
    expect(writes(w)).toEqual([]);
    expect(subjects(w)).toEqual([]);
  });

  it("holds a solo early revert with a HOLD notice, then lets it run only after the hold and its settle minute", async () => {
    const { w, b, hash, k, filed } = signed();
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, memos);
    const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
    await sweepAt(w, until + 2 * MIN, memos);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
    // The keeper (or a thief of the only key) signs an early revert of that act: critical, held 30 minutes.
    const plan = b.plan as Obj;
    const rev = signed(await requested(w, memos, b, hash, "revert", until + 2 * MIN), w, until + 3 * MIN);
    expect(plan.intent).toBe("apply");
    await confirm(w, rev.hash, rev.k, rev.b, rev.filed + MIN);
    const before = subjects(w).length;
    await sweepAt(w, rev.filed + 2 * MIN, memos);
    expect(subjects(w).slice(before)).toEqual(["wardensec-pager HOLD"]);
    const revUntil = Date.parse(String(objectOf(w, `defend/holds/${rev.hash}.json`)?.hold_until));
    expect(revUntil).toBeGreaterThanOrEqual(rev.filed + 30 * MIN);
    // At the hold's end, within the settle minute, nothing is undone.
    await sweepAt(w, revUntil + 30_000, memos);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
    await sweepAt(w, revUntil + 2 * MIN, memos);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
  });

  it("renews a live act on one keeper's signature through the same gate: a critical renewal holds no time", async () => {
    const { w, b, hash, k, filed } = signed();
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, memos);
    const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
    await sweepAt(w, until + 2 * MIN, memos);
    const ren = signed(await requested(w, memos, b, hash, "renew", until + 2 * MIN), w, until + 3 * MIN);
    const before = subjects(w).length;
    await sweepAt(w, ren.filed + MIN, memos);
    expect(entriesOf(w).filter((e) => e.kind === "renewed")).toHaveLength(1);
    expect(subjects(w).slice(before)).not.toContain("wardensec-pager HOLD");
    expect(w.state.objects.some((o) => o.key === `${ROOT}defend/holds/${ren.hash}.json`)).toBe(false);
  });

  it("boxes a two-item act by its shortest item: no item outlives the box it was signed for", async () => {
    const world = new VerifierWorld({ held: "account" });
    const ops = world.fake.addRole("ops-runner");
    const { w, b, hash, k, filed } = signed((x) => {
      const plan = x.plan as Obj;
      const [item] = plan.items as Obj[];
      const json = JSON.stringify(item)
        .replaceAll("ci-deployer", "ops-runner")
        .replaceAll("AROAEXAMPLEROLEID0001", ops.id);
      const second = { ...(JSON.parse(json) as Obj), time_box_s: 60 };
      return { ...x, plan: { ...plan, items: [{ ...item, time_box_s: 72 * 3600 }, second] } };
    }, world);
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, memos);
    const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
    await sweepAt(w, until + 2 * MIN, memos);
    const accepted = entriesOf(w).find((e) => e.kind === "accepted");
    expect(Date.parse(String(accepted?.expires_at)) - Date.parse(String(accepted?.at))).toBeLessThanOrEqual(60_000);
  });

  it("judges a keeper-signed request behind two hundred junk objects in the same sweep, and reads a bounded number", async () => {
    const { w, b, hash, k, filed } = signed();
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    // A compromised console floods the oldest listed hour with junk, ahead of the keeper's request in key order.
    const old = requestHours(filed)[2];
    w.state.clock = () => filed;
    for (let n = 0; n < 200; n += 1) w.state.put(`${ROOT}${old}${String(n).padStart(64, "0")}.json`, "{not json");
    // And floods the act's confirm and cancel directories.
    for (let n = 0; n < 500; n += 1) {
      w.state.put(`${ROOT}${confirmRequestKey(hash, k.cred.credential_id, String(n).padStart(64, "0"))}`, "{}");
      w.state.put(`${ROOT}${cancelKey(hash, String(n).padStart(64, "0"))}`, "{}");
    }
    w.state.clock = null;
    const before = w.state.requests.length;
    await sweepAt(w, filed + 2 * MIN, memos);
    // The signed confirmation still starts its hold. Malformed objects do not spend a filing slot.
    expect(objectOf(w, `defend/holds/${hash}.json`)).toMatchObject({ act_hash: hash });
    expect(writes(w)).toEqual([]);
    // The listing, the bounded request reads and the act's bounded filings: never one GET per flooded object.
    expect(w.state.requests.length - before).toBeLessThan(600);
  });

  it.each(["acts", "signed-plans"])(
    "keeps recovery and box expiry running when the active %s hour exceeds its bounds",
    async (dir) => {
      const { w, b, hash, k, filed } = signed();
      const memos = w.memos();
      await confirm(w, hash, k, b, filed + MIN);
      await sweepAt(w, filed + 2 * MIN, memos);
      const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
      await sweepAt(w, until + MIN, memos);
      const expiry = Date.parse(String(entriesOf(w).find((e) => e.kind === "accepted")?.expires_at));
      expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
      const scan = DefendStore.prototype.scan;
      const current = `console/defend/${dir}/${new Date(expiry).toISOString().slice(0, 13).replace(/[-T]/g, "")}/`;
      const attempts = vi.spyOn(DefendStore.prototype, "scan").mockImplementation(function (
        this: DefendStore,
        prefixes,
        signed,
      ) {
        if (prefixes.includes(current)) return Promise.reject(new RangeError("listing bound"));
        return scan.call(this, prefixes, signed);
      });
      const { result } = await sweepAt(w, expiry + 1000, memos);
      expect(attempts.mock.calls.some(([keys]) => keys.includes(current))).toBe(true);
      expect(result).toMatchObject({
        aborted: false,
        outcomes: {
          tamper: "ok",
          recover: "ok",
          reverts: "ok",
          hold_check: "ok",
          confirmations: "ok",
          standing_orders: "ok",
          act_requests: "failed",
          health: "ok",
        },
      });
      expect(ledgerKinds(w)).toContain("reverted:detach_role_policy");
      expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
    },
  );

  it.each(["renew", "revert"] as const)("isolates a failed %s filing read from automatic expiry", async (intent) => {
    const { w, b, hash, k, filed } = signed((x) => {
      const plan = x.plan as Obj;
      return { ...x, plan: { ...plan, items: (plan.items as Obj[]).map((i) => ({ ...i, time_box_s: 600 })) } };
    });
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, memos);
    const at = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until)) + MIN;
    await sweepAt(w, at, memos);
    const ref = signed(await requested(w, memos, b, hash, intent, at + MIN), w, at + 2 * MIN);
    const scan = DefendStore.prototype.scan;
    let failed = false;
    vi.spyOn(DefendStore.prototype, "scan").mockImplementation(function (this: DefendStore, prefixes, signed) {
      if (prefixes.includes(`console/defend/cancels/${ref.hash}/`)) {
        failed = true;
        return Promise.reject(new Error("cancel listing unavailable"));
      }
      return scan.call(this, prefixes, signed);
    });
    await sweepAt(w, at + 10 * MIN, memos);
    expect(failed).toBe(true);
    expect(objectOf(w, `defend/verdicts/${ref.hash}.json`)).toBeUndefined();
    expect(ledgerKinds(w)).toContain("reverted:detach_role_policy");
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([]);
  });

  it("limits cancel reads per request, never treats a partial walk as clearance, and advances over immutable junk", async () => {
    const { w, b, hash, k, filed } = signed();
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, memos);
    const at = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until)) + MIN;
    const other = signed(undefined, w, at - 2 * MIN);
    await confirm(w, other.hash, other.k, other.b, at - MIN);
    w.state.clock = () => at - MIN;
    const prefix = `console/defend/cancels/${hash}/`;
    for (let i = 0; i < 70; i++) w.state.put(ROOT + cancelKey(hash, i.toString(16).padStart(64, "0")), "x".repeat(140));
    const cancel: Obj = {
      v: 1,
      ctx: "wardensec.defend.v1",
      kind: "defend.cancel",
      instance_id: String(b.instance_id),
      hub_account_id: String(b.hub_account_id),
      created: formatUtcSeconds(at - MIN),
      not_after: formatUtcSeconds(at + 12 * MIN),
      nonce: "UmVwbGF5Q2FuY2VsTm9uY2VB",
      note: "Cancel this change.",
      act_hash: hash,
    };
    const text = canon(cancel);
    w.state.put(ROOT + cancelKey(hash, cancelHash(text)), canon({ body: cancel, sig: signAct(k, text) }));
    const reads = vi.spyOn(DefendStore.prototype, "read");
    for (let n = 0; n < 3; n++) {
      reads.mockClear();
      await sweepAt(w, at + n * MIN, memos);
      expect(reads.mock.calls.filter(([key]) => key.startsWith(prefix)).length).toBeLessThanOrEqual(32);
      expect(writes(w)).toEqual([]);
      expect(objectOf(w, `defend/holds/${other.hash}.json`)).toMatchObject({ act_hash: other.hash });
      if (n === 0) expect(objectOf(w, `defend/verdicts/${hash}.json`)).toBeUndefined();
    }
    expect(objectOf(w, `defend/verdicts/${hash}.json`)).toMatchObject({ why: "cancelled" });
  });

  it("advances past invalid cancel signatures without granting clearance on a short read", async () => {
    const { w, b, k, hash, filed } = signed();
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, memos);
    const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
    w.state.clock = () => filed + 4 * MIN;
    for (let n = 0; n < 40; n++) {
      const cancel: Obj = {
        v: 1,
        ctx: "wardensec.defend.v1",
        kind: "defend.cancel",
        instance_id: String(b.instance_id),
        hub_account_id: String(b.hub_account_id),
        created: formatUtcSeconds(filed + 3 * MIN),
        not_after: formatUtcSeconds(filed + 12 * MIN),
        nonce: "UmVwbGF5Q2FuY2VsTm9uY2VB",
        note: `Cancel request ${n}`,
        act_hash: hash,
      };
      w.state.put(
        ROOT + cancelKey(hash, cancelHash(canon(cancel))),
        canon({ body: cancel, sig: signAct(k, canon(b)) }),
      );
    }
    await sweepAt(w, until + MIN, memos);
    expect(writes(w)).toEqual([]);
    await sweepAt(w, until + 2 * MIN, memos);
    expect(ledgerKinds(w)).toContain("read_back_ok:attach_role_policy");
  });

  it.each(["body", "verdict"])("retries a transient %s read without losing a later signed request", async (fault) => {
    const first = signed();
    const { w, filed } = first;
    const other = signed(undefined, w, filed + MIN);
    const memos = w.memos();
    const key = fault === "body" ? `${requestHours(filed)[0]}${first.hash}.json` : `defend/verdicts/${first.hash}.json`;
    const read = DefendStore.prototype.read;
    let failed = false;
    vi.spyOn(DefendStore.prototype, "read").mockImplementation(function (this: DefendStore, k, bytes) {
      if (!failed && k === key) {
        failed = true;
        return Promise.reject(new Error("read unavailable"));
      }
      return read.call(this, k, bytes);
    });
    await sweepAt(w, filed + 3 * MIN, memos);
    expect(failed).toBe(true);
    expect(entriesOf(w).map((e) => e.act_hash)).toEqual([other.hash]);
    await sweepAt(w, filed + 4 * MIN, memos);
    expect(entriesOf(w).map((e) => e.act_hash)).toContain(first.hash);
  });

  it.each([true, false])("resumes a late solo hold only inside its recorded grace (inside %s)", async (inside) => {
    const world = new VerifierWorld({ held: "account" });
    const ops = world.fake.addRole("ops-runner");
    const { w, b, hash, k, filed } = signed(
      (x) => {
        const plan = x.plan as Obj;
        const [item] = plan.items as Obj[];
        const second = JSON.parse(
          JSON.stringify(item).replaceAll("ci-deployer", "ops-runner").replaceAll("AROAEXAMPLEROLEID0001", ops.id),
        );
        return { ...x, plan: { ...plan, items: [item as Obj, second] } };
      },
      world,
      world.L.t + 2 * MIN,
      "standard",
    );
    const memos = w.memos();
    await confirm(w, hash, k, b, filed + MIN);
    await sweepAt(w, filed + 2 * MIN, memos);
    const until = Date.parse(String(objectOf(w, `defend/holds/${hash}.json`)?.hold_until));
    w.fake.intercept = ({ operation }, run) => {
      const reply = run();
      if (operation === "AttachRolePolicy") w.at += MIN;
      return reply;
    };
    await sweepAt(w, until + MIN, memos);
    expect(w.fake.roles.get("ci-deployer")?.attached).toEqual([DENY_ALL_ARN]);
    expect(ops.attached).toEqual([]);
    w.fake.intercept = (_req, run) => run();
    await sweepAt(w, until + (inside ? 3 * MIN : HELD_GRACE_S * 1000 + 1000), w.memos());
    expect(ops.attached).toEqual(inside ? [DENY_ALL_ARN] : []);
  });

  it("lists only the current and the two previous hours of requests", () => {
    const at = Date.UTC(2026, 9, 9, 0, 30);
    expect(requestHours(at)).toEqual([
      `${ACTS_PREFIX}2026100900/`,
      `${ACTS_PREFIX}2026100823/`,
      `${ACTS_PREFIX}2026100822/`,
    ]);
    expect(STATE_BUCKET).toMatch(/^wardensec-state-/);
  });
});
