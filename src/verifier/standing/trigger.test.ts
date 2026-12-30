import { describe, expect, it } from "vitest";
import { caseSeedOf, property, Rand } from "../../testing/rng.js";
import { BODIES_ROOT, LaneIds, parseBodies } from "../intake/event-index.js";
import { type IntakeMessage, type IntakePorts, runIntake } from "../intake/index.js";
import { MemoryLane, MemoryStore, settle } from "../intake/testing.js";
import { delivered, envelope, indexOf, SCOPE, T0 } from "./__fixtures__/night.js";
import {
  ACCT,
  at,
  attachUserPolicy,
  baselines,
  createAccessKey,
  createRole,
  createUser,
  event,
  helpdesk,
  historyEvidence,
  INSTALL,
  INVENTORY,
  loginProfile,
  mallory,
  PIPELINE_ROLE,
  pipeline,
  putRolePolicy,
  READ_DOCUMENT,
  role,
  template,
  trailCall,
  user,
} from "./__fixtures__/templates.js";
import type { Delivered } from "./firing.js";
import { selectFresh } from "./template-binders.js";
import { TEMPLATE_REGISTRY } from "./templates.js";
import {
  type BurstWitness,
  judgeTrigger,
  readBurstWitness,
  readFreshCreations,
  sameIdentity,
  type TriggerContext,
  witnessBurst,
} from "./trigger.js";

// Each first template's trigger as data: a record that fires, and matched harmless twins that must not (a deploy
// pipeline on `exclude`, a rotation on its own user, a help-desk reset or an admin with history, the same from a new
// address, a CI role on a new runner, a call AWS made for itself, a team's own trail, Warden's own stack). Bursts and
// fresh offspring are re-proved over the verifier's own intake index, never taken from the delivery.

type Raw = Record<string, unknown>;

/** Mallory has no history; the help desk, the onboarding admin and the pipeline do. */
const HISTORY = baselines(["helpdesk", "onboard", "deploy-pipeline", "rotator"]);

function ctx(raw: Raw, over: Partial<TriggerContext> = {}): TriggerContext {
  return {
    inventory: INVENTORY,
    exclude: [PIPELINE_ROLE],
    history: historyEvidence(raw, HISTORY),
    burst: null,
    ...over,
  };
}

const judge = (id: string, raw: Raw, over: Partial<TriggerContext> = {}) =>
  judgeTrigger(template(id), delivered(raw), ctx(raw, over));

describe("T1 fresh-key", () => {
  it("fires on a key minted on another user by a caller with no history", () => {
    expect(judge("T1-fresh-key", createAccessKey(mallory(), "bob"))).toMatchObject({
      outcome: "match",
      by: ["clause"],
      creator: { unusual: true },
    });
  });

  it("never fires on a rotation of the caller's own key, from the pipeline, or for an admin with history", () => {
    // A rotation job on its own user: V-004 does not hold and no burst is proved.
    expect(judge("T1-fresh-key", createAccessKey(user("rotator"), null))).toMatchObject({
      outcome: "no_match",
      why: "neither",
      clause: { holds: false, why: "own_key" },
    });
    // The deploy pipeline minting a service user's key is on `exclude`.
    expect(judge("T1-fresh-key", createAccessKey(pipeline(), "svc-build"))).toMatchObject({
      outcome: "no_match",
      why: "excluded",
    });
    // An onboarding admin with history minting a new hire's key is held for a person, never fired.
    expect(judge("T1-fresh-key", createAccessKey(user("onboard"), "newhire"))).toMatchObject({
      outcome: "hold",
      hold: "creator_usual",
    });
    // Without baselines, the caller is unknown and held.
    expect(judge("T1-fresh-key", createAccessKey(mallory(), "bob"), { history: null })).toMatchObject({
      outcome: "hold",
      hold: "creator_unknown",
    });
  });

  it("never fires on a failed mint or another API", () => {
    expect(judge("T1-fresh-key", createAccessKey(mallory(), "bob", 0, { errorCode: "AccessDenied" }))).toMatchObject({
      outcome: "no_match",
      why: "not_listed",
    });
    expect(judge("T1-fresh-key", createUser(mallory(), "eve"))).toMatchObject({ why: "not_listed" });
  });
});

describe("T2 fresh-identity", () => {
  it("fires on a user made by a caller with no history", () => {
    expect(judge("T2-fresh-identity", createUser(mallory(), "eve"))).toMatchObject({ outcome: "match", by: ["event"] });
  });

  describe("a user CloudFormation made", () => {
    const STACK = "cloudformation.amazonaws.com";
    const stack = (caller: Raw) => createUser({ ...caller, invokedBy: STACK }, "eve");
    const missed = (why: string) => ({ outcome: "no_match", why, clause: null });

    it("is held for a person when its caller is new or its history cannot be read, and never fires", () => {
      expect(judge("T2-fresh-identity", stack(mallory()))).toEqual({
        outcome: "hold",
        by: ["event"],
        hold: "clause_unknown",
        creator: expect.objectContaining({ unusual: true }),
        burst_count: 0,
      });
      expect(judge("T2-fresh-identity", stack(mallory()), { history: null })).toMatchObject({
        outcome: "hold",
        hold: "clause_unknown",
        creator: { unusual: false, why: "history_unknown" },
      });
      // The same call without the stack does fire: only the stack holds it.
      expect(judge("T2-fresh-identity", createUser(mallory(), "eve"))).toMatchObject({ outcome: "match" });
    });

    it("stays silent for a caller with history", () => {
      expect(judge("T2-fresh-identity", stack(helpdesk()))).toEqual(missed("where_false"));
    });

    it("stays silent when CloudFormation called as itself, whatever else the identity names", () => {
      const service = { type: "AWSService", invokedBy: STACK };
      for (const identity of [service, { ...mallory(), ...service }, { ...helpdesk(), ...service }]) {
        const raw = createUser(identity, "eve");
        for (const history of [historyEvidence(raw), null])
          expect(judge("T2-fresh-identity", raw, { history })).toEqual(missed("where_false"));
      }
    });

    it("stays silent for an excluded caller, a failed call, and any other service", () => {
      expect(judge("T2-fresh-identity", stack(pipeline()))).toEqual(missed("excluded"));
      const failed = { ...stack(mallory()), errorCode: "AccessDenied" };
      expect(judge("T2-fresh-identity", failed)).toEqual(missed("not_listed"));
      for (const invokedBy of ["sso.amazonaws.com", `${STACK}.example`]) {
        const raw = createUser({ ...mallory(), invokedBy }, "eve");
        expect(judge("T2-fresh-identity", raw), invokedBy).toEqual(missed("where_false"));
      }
    });

    it("is a miss when the template's condition fails for another reason too", () => {
      const t = template("T2-fresh-identity");
      const where = { all: [t.trigger.where, { exists: "vpcEndpointId" }] } as typeof t.trigger.where;
      const narrowed = { ...t, trigger: { ...t.trigger, where } };
      const raw = stack(mallory());
      expect(judgeTrigger(narrowed, delivered(raw), ctx(raw))).toEqual(missed("where_false"));
    });
  });

  it("never fires on a call AWS made for itself, the pipeline, or a help desk with history", () => {
    const viaService = createUser({ ...mallory(), invokedBy: "sso.amazonaws.com" }, "eve");
    expect(judge("T2-fresh-identity", viaService)).toMatchObject({ outcome: "no_match", why: "where_false" });
    expect(judge("T2-fresh-identity", createUser(pipeline(), "svc-build"))).toMatchObject({ why: "excluded" });
    expect(judge("T2-fresh-identity", createUser(helpdesk(), "newhire"))).toMatchObject({
      outcome: "hold",
      hold: "creator_usual",
    });
  });
});

describe("caller triggers", () => {
  it("requires call-kind history for grant and door and verified install facts for tampering", () => {
    for (const [id, raw] of [
      ["T3-escalation", attachUserPolicy(mallory(), "ops", "AdministratorAccess")],
      ["T4-console-door", loginProfile(mallory(), "CreateLoginProfile", "bob")],
    ] as const) {
      expect(judge(id, raw)).toMatchObject({ outcome: "hold", hold: "creator_unknown" });
      expect(judge(id, raw, { caller: HISTORY })).toMatchObject({ outcome: "match", by: ["clause"] });
      expect(judge(id, raw, { caller: baselines(["mallory"]) })).toMatchObject({
        outcome: "hold",
        hold: "creator_usual",
      });
    }
    // The same new caller through a CloudFormation stack is held for a person, whatever its history shows.
    for (const [id, call] of [
      ["T3-escalation", (caller: Raw) => attachUserPolicy(caller, "ops", "AdministratorAccess")],
      ["T4-console-door", (caller: Raw) => loginProfile(caller, "CreateLoginProfile", "bob")],
    ] as const) {
      const stack = call({ ...mallory(), invokedBy: "cloudformation.amazonaws.com" });
      expect(judge(id, call(mallory()), { caller: baselines([]) }), id).toMatchObject({ outcome: "match" });
      expect(judge(id, stack, { caller: baselines([]) }), id).toEqual({
        outcome: "hold",
        by: ["clause"],
        hold: "clause_unknown",
        creator: expect.objectContaining({ unusual: true }),
        burst_count: 0,
      });
      expect(judge(id, stack, { caller: baselines(["mallory"]) }), id).toMatchObject({ hold: "creator_usual" });
      expect(judge(id, stack, { caller: null }), id).toMatchObject({ hold: "creator_unknown" });
    }
    const stop = trailCall(mallory(), "cloudtrail", "StopLogging", { name: "org-trail" });
    expect(judge("T6-trail-tamper", stop)).toMatchObject({ outcome: "hold", hold: "clause_unknown" });
    expect(judge("T6-trail-tamper", stop, { install: INSTALL })).toMatchObject({ outcome: "match" });
  });

  it("still never judge a call the order excludes, a failed call, or another API", () => {
    expect(judge("T3-escalation", attachUserPolicy(pipeline(), "ops", "AdministratorAccess"))).toMatchObject({
      outcome: "no_match",
      why: "excluded",
    });
    const failed = { ...attachUserPolicy(mallory(), "ops", "AdministratorAccess"), errorCode: "AccessDenied" };
    expect(judge("T3-escalation", failed)).toMatchObject({ why: "not_listed" });
    expect(judge("T6-trail-tamper", createUser(mallory(), "eve"))).toMatchObject({ why: "not_listed" });
  });
});

describe("exclusion", () => {
  it("names an identity whatever IAM path the list or the record carries, and nothing else", () => {
    const pathed = {
      ...role("ci-deploy"),
      sessionContext: { sessionIssuer: { arn: `arn:aws:iam::${ACCT}:role/service/ci-deploy` } },
    };
    const raw = createUser(pathed, "svc-build");
    expect(judge("T2-fresh-identity", raw, { exclude: [`arn:aws:iam::${ACCT}:role/ci-deploy`] })).toMatchObject({
      outcome: "no_match",
      why: "excluded",
    });
    expect(sameIdentity(`arn:aws:iam::${ACCT}:role/ci-deploy`, `arn:aws:iam::${ACCT}:role/a/b/ci-deploy`)).toBe(true);
    expect(sameIdentity(`arn:aws:iam::${ACCT}:role/ci-deploy`, `arn:aws:iam::${ACCT}:user/ci-deploy`)).toBe(false);
    expect(sameIdentity(`arn:aws:iam::${ACCT}:role/ci-deploy`, `arn:aws:iam::${ACCT}:role/ci-deploy2`)).toBe(false);
    expect(sameIdentity(`arn:aws:iam::${ACCT}:role/ci-deploy`, "arn:aws:iam::111111111111:role/ci-deploy")).toBe(false);
    expect(sameIdentity(`arn:aws:iam::${ACCT}:role/ci-deploy`, null)).toBe(false);
  });
});

describe("names select only fresh offspring, proved over the intake index", () => {
  it("quarantines a user the same origin made minutes ago, and holds an existing one, end to end", async () => {
    const store = new MemoryStore();
    await intake(store, [createUser(mallory(), "eve", { eventTime: at(-240) }), createRole(mallory(), "relay", -120)]);
    const t2 = template("T2-fresh-identity");
    const fresh_s = t2.bind.fresh_s ?? 0;
    expect(fresh_s).toBe(900);
    const door = loginProfile(mallory(), "CreateLoginProfile", "eve");
    const read = await readFreshCreations(store, delivered(door), fresh_s, SCOPE, T0 + 5 * 60_000);
    expect(read.complete).toBe(true);
    const made = read.complete ? read.creations : [];
    expect(selectFresh("event.created_login_profile", door, made, fresh_s)).toMatchObject({
      ok: true,
      target: { kind: "user", arn: `arn:aws:iam::${ACCT}:user/eve` },
    });
    // An existing user's console password is held; another origin's on eve is not eve's maker.
    for (const raw of [
      loginProfile(mallory(), "CreateLoginProfile", "alice"),
      loginProfile(user("trent"), "CreateLoginProfile", "eve"),
    ]) {
      expect(selectFresh("event.created_login_profile", raw, made, fresh_s)).toEqual({
        ok: false,
        why: "not_offspring",
      });
    }
    expect(
      selectFresh("event.named_user", attachUserPolicy(mallory(), "eve", "AdministratorAccess"), made, fresh_s),
    ).toMatchObject({ ok: true, target: { kind: "user", arn: `arn:aws:iam::${ACCT}:user/eve` } });
    expect(
      selectFresh("event.named_role", putRolePolicy(mallory(), "relay", READ_DOCUMENT), made, fresh_s),
    ).toMatchObject({ ok: true, target: { kind: "role", arn: `arn:aws:iam::${ACCT}:role/relay` } });
  });

  it("is not blinded by a failed creation or another service's same-named one in the window", async () => {
    const store = new MemoryStore();
    await intake(store, [
      createUser(mallory(), "eve", { eventTime: at(-240) }),
      { ...createUser(mallory(), "ghost"), errorCode: "AccessDenied" },
      { ...createUser(mallory(), "cache"), eventSource: "elasticache.amazonaws.com" },
    ]);
    const door = loginProfile(mallory(), "CreateLoginProfile", "eve");
    const read = await readFreshCreations(store, delivered(door), 900, SCOPE, T0 + 5 * 60_000);
    expect(read.complete).toBe(true);
    const made = read.complete ? read.creations : [];
    expect(made.map((c) => c.name)).toEqual(["eve"]);
  });

  it("proves nothing when the index cannot be read, or the request is out of bounds", async () => {
    const grant = attachUserPolicy(mallory(), "eve", "AdministratorAccess");
    const bad = await readFreshCreations(new MemoryStore(), delivered(grant), 1200, SCOPE, T0);
    expect(bad).toMatchObject({ complete: false });
    const early = await readFreshCreations(new MemoryStore(), delivered(grant), 900, SCOPE, T0 - 1);
    expect(early).toMatchObject({ complete: false, why: "unreadable" });
  });
});

// ---- bursts --------------------------------------------------------------------------------------------------

/** Mallory mints keys on her own user (no V-004), at these seconds after T0. */
const ownMints = (seconds: readonly number[], caller = mallory()): Raw[] =>
  seconds.map((s) => createAccessKey(caller, null, s));

/** One intake run over these records, as the verifier's intake function receives them. */
async function intake(store: MemoryStore, records: readonly Raw[]): Promise<void> {
  const messages: IntakeMessage[] = records.map((m, i) => ({ receiptHandle: `h${i}`, body: envelope(m) }));
  const ports: IntakePorts = {
    queue: { receive: (max) => settle(() => messages.splice(0, max)), delete: () => settle(() => 0) },
    store,
    lane: new MemoryLane(),
    pager: { publish: () => Promise.resolve() },
    scope: async () => SCOPE,
  };
  expect((await runIntake(ports, { lane: new LaneIds() }, () => T0 + 5 * 60_000)).outcome).toBe("ok");
}

function witness(records: readonly Raw[], trigger: Raw, bodies = records.map(envelope)): BurstWitness {
  return witnessBurst(template("T1-fresh-key"), delivered(trigger), bodies, indexOf(bodies), SCOPE, INVENTORY);
}

describe("burst over the intake index", () => {
  it("fires T1 on three own-user mints from one origin within five minutes, proved over the index", () => {
    const mints = ownMints([0, 60, 120]);
    const trigger = mints[2] as Raw;
    const w = witness(mints, trigger);
    expect(w).toMatchObject({ holds: true, count: 3 });
    expect(w.events.map((d) => (d.raw as Raw).eventID)).toEqual(mints.map((m) => m.eventID));
    expect(judge("T1-fresh-key", trigger, { burst: w })).toMatchObject({
      outcome: "match",
      by: ["burst"],
      burst_count: 3,
    });
  });

  it("does not hold for a slow rotation, for three origins, or outside the window", () => {
    // A rotation job minting once every ten minutes.
    const slow = ownMints([0, 600, 1200], user("rotator"));
    expect(witness(slow, slow[2] as Raw)).toMatchObject({ holds: false, why: "below_count", count: 1 });
    const three = [
      createAccessKey(user("trent"), null, 0),
      createAccessKey(role("intruder"), "carol", 30),
      ...ownMints([60]),
    ];
    expect(witness(three, three[2] as Raw)).toMatchObject({ holds: false, why: "below_count", count: 1 });
    // A mint after the trigger never counts toward it.
    const later = ownMints([0, 60, 120]);
    expect(witness(later, later[0] as Raw)).toMatchObject({ holds: false, count: 1 });
  });

  it("counts only bodies the index vouches for: a forged or altered body never adds a mint", () => {
    const mints = ownMints([0, 60, 120]);
    const bodies = mints.map(envelope);
    const index = indexOf(bodies.slice(1));
    // The first body was never indexed; an altered copy of the second is not the indexed bytes.
    const altered = envelope({ ...(mints[1] as Raw), sourceIPAddress: "192.0.2.1" });
    const w = witnessBurst(
      template("T1-fresh-key"),
      delivered(mints[2] as Raw),
      [altered, ...bodies],
      index,
      SCOPE,
      INVENTORY,
    );
    expect(w).toMatchObject({ holds: false, why: "below_count", count: 2 });
  });

  it("proves nothing for a trigger the index lacks or that differs from the indexed record", () => {
    const mints = ownMints([0, 60, 120]);
    const bodies = mints.slice(0, 2).map(envelope);
    expect(witness(mints, mints[2] as Raw, bodies)).toMatchObject({ holds: false, why: "trigger_absent" });
    const changed: Delivered = { ...delivered(mints[2] as Raw), sha256: "0".repeat(64) };
    const all = mints.map(envelope);
    const w = witnessBurst(template("T1-fresh-key"), changed, all, indexOf(all), SCOPE, INVENTORY);
    expect(w).toMatchObject({ holds: false, why: "trigger_differs" });
  });

  it("a witness for another trigger never fires this one", () => {
    const mints = ownMints([0, 60, 120, 150]);
    const w = witness(mints, mints[2] as Raw);
    expect(w.holds).toBe(true);
    expect(judge("T1-fresh-key", mints[3] as Raw, { burst: w })).toMatchObject({ outcome: "no_match", why: "neither" });
  });

  it("the intake keeps the body of every event a bundled template's burst counts", async () => {
    const counted = TEMPLATE_REGISTRY.flatMap((e) =>
      e.ok && e.template.trigger.burst !== null ? e.template.trigger.events : [],
    );
    expect(counted.length).toBeGreaterThan(0);
    const records = counted.map((e, i) =>
      event({ eventSource: e.source, eventName: e.name, readOnly: false, eventTime: at(i), userIdentity: mallory() }),
    );
    const store = new MemoryStore();
    await intake(store, records);
    const kept = [...store.objects]
      .filter(([k]) => k.startsWith(BODIES_ROOT))
      .flatMap(([, o]) => parseBodies(o.text)?.bodies ?? []);
    expect(kept).toHaveLength(records.length);
  });

  it("re-proves the burst from the intake's own index and kept bodies, end to end", async () => {
    const mints = ownMints([0, 60, 120]);
    const store = new MemoryStore();
    await intake(store, mints);
    const t = template("T1-fresh-key");
    const w = await readBurstWitness(store, t, delivered(mints[2] as Raw), SCOPE, INVENTORY, T0 + 6 * 60_000);
    expect(w).toMatchObject({ holds: true, count: 3 });
    expect(
      await readBurstWitness(new MemoryStore(), t, delivered(mints[2] as Raw), SCOPE, INVENTORY, T0),
    ).toMatchObject({ holds: false });
  });
});

// ---- fuzz ----------------------------------------------------------------------------------------------------

const FIRING: readonly [string, () => Raw][] = [
  ["T1-fresh-key", () => createAccessKey(mallory(), "bob")],
  ["T2-fresh-identity", () => createUser(mallory(), "eve")],
  ["T3-escalation", () => attachUserPolicy(mallory(), "eve", "AdministratorAccess")],
  ["T4-console-door", () => loginProfile(mallory(), "UpdateLoginProfile", "bob")],
  ["T6-trail-tamper", () => trailCall(role("intruder"), "cloudtrail", "StopLogging", { name: "org-trail" })],
  ["T6-trail-tamper", () => trailCall(role("intruder"), "events", "PutRule", { name: "wardensec-trail" })],
];

const JUNK: readonly unknown[] = [null, true, 0, -1, "", "x", "*", [], {}, ["*"], { a: 1 }, "AdministratorAccess"];

function mutate(rand: Rand, raw: Raw): Raw {
  const out = JSON.parse(JSON.stringify(raw)) as Raw;
  const paths = [
    ["eventName"],
    ["eventSource"],
    ["errorCode"],
    ["userIdentity"],
    ["userIdentity", "type"],
    ["userIdentity", "arn"],
    ["userIdentity", "invokedBy"],
    ["requestParameters"],
    ["requestParameters", "userName"],
    ["requestParameters", "policyArn"],
    ["requestParameters", "name"],
    ["requestParameters", "rule"],
    ["requestParameters", "trailName"],
    ["responseElements"],
    ["eventTime"],
    ["recipientAccountId"],
  ];
  for (let n = rand.int(1, 3); n > 0; n -= 1) {
    const path = rand.pick(paths);
    let o: Raw = out;
    for (const k of path.slice(0, -1)) {
      if (typeof o[k] !== "object" || o[k] === null) o[k] = {};
      o = o[k] as Raw;
    }
    const last = path[path.length - 1] as string;
    if (rand.chance(0.3)) delete o[last];
    else o[last] = rand.pick(JUNK);
  }
  return out;
}

describe("trigger fuzz", () => {
  it("never throws, and fires only on a listed, successful event of its template", () => {
    property({ seed: 0x7e1a, runs: 1500 }, (rand) => {
      const [id, make] = rand.pick(FIRING);
      const raw = mutate(rand, make());
      const t = template(id);
      const v = judgeTrigger(t, delivered(raw), ctx(raw, { history: historyEvidence(raw) }));
      if (v.outcome !== "no_match") {
        expect(raw.errorCode === undefined || raw.errorCode === null).toBe(true);
        expect(t.trigger.events.some((e) => e.source === raw.eventSource && e.name === raw.eventName)).toBe(true);
      }
    });
  });

  it("a burst never holds on fewer proved matching events than its count", () => {
    for (let i = 0; i < 200; i += 1) {
      const rand = new Rand(caseSeedOf(0xb0257, i));
      const seconds = Array.from({ length: rand.int(1, 6) }, () => rand.int(0, 900)).sort((a, b) => a - b);
      const callers = [mallory(), user("trent"), role("intruder")];
      const mints = seconds.map((s) => createAccessKey(rand.pick(callers), null, s));
      const trigger = rand.pick(mints);
      const w = witness(mints, trigger);
      const tAt = Date.parse(String(trigger.eventTime));
      const sameOrigin = mints.filter(
        (m) =>
          JSON.stringify(m.userIdentity) === JSON.stringify(trigger.userIdentity) &&
          Date.parse(String(m.eventTime)) <= tAt &&
          Date.parse(String(m.eventTime)) >= tAt - 300_000,
      );
      expect(w.holds, `case ${i}`).toBe(sameOrigin.length >= 3);
      if (w.holds) expect(w.count).toBe(sameOrigin.length);
    }
  });
});
