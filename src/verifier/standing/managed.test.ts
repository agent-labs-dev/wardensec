import { readdirSync, readFileSync } from "node:fs";
import { join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { fromLastModified } from "../../authority/kernel/clock.js";
import { type ManagedOrder, readManagedOrder } from "../../authority/kernel/kinds/order.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { Raw } from "../../rules/clauses/__fixtures__/trail.js";
import { loadRegistry, templateDigest } from "../../standing/template-reader.js";
import { DEFAULT_LIMITS } from "../judge/limits.js";
import { MAX_ORDER_ACTIVE, NEVER_ACTED_ON, readFiringBody } from "../parse.js";
import { delivered, envelope, indexOf, MemorySlots, SCOPE } from "./__fixtures__/night.js";
import {
  ACCT,
  at,
  attachUserPolicy,
  baselines,
  createAccessKey,
  createRole,
  createUser,
  helpdesk,
  historyEvidence,
  INVENTORY,
  loginProfile,
  MALLORY_KEY,
  mallory,
  ORG_TRAIL,
  PIPELINE_ROLE,
  pipeline,
  role,
  trailCall,
  user,
} from "./__fixtures__/templates.js";
import { DEACTIVATE, type Target, USER_QUARANTINE } from "./derive.js";
import { eventSlotKey, type JudgeFacts } from "./firing.js";
import { defendTargetOf, firingAct } from "./firing-act.js";
import {
  candidateTargets,
  evaluateManaged,
  type ManagedContext,
  type ManagedDecision,
  pathExcluded,
  withinTemplate,
} from "./managed.js";
import { type Creation, creationOf, ROLE_FENCE } from "./template-binders.js";
import { TEMPLATE_REGISTRY } from "./templates.js";
import { witnessBurst } from "./trigger.js";

// A managed order carries out its bundled template inside what a person signed: the template's trigger, binders and
// ceilings, the order's caps, box, scope, exclusions and origin list, the shared once-per-event slots, and its own
// hour. Every template has a firing case and a harmless twin that must not act. A name read from a request acts only
// through a creation the index proves, by the same caller, within 15 minutes: an existing user is never acted on.

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const T0 = Date.parse(at(0)); // 2026-10-20T02:00:00Z
const NOW = T0 + MIN;
const DRAFTED = Date.parse("2026-10-10T00:00:00Z");
const ORDER_HASH = "b".repeat(64);
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const MALLORY_ID = "AIDAEXAMPLEMALLORY000";
const MALLORY_ARN = `arn:aws:iam::${ACCT}:user/mallory`;

function digestOf(id: string, registry = TEMPLATE_REGISTRY): string {
  const e = registry.find((x) => x.ok && x.template.id === id);
  if (e === undefined || !e.ok) throw new Error(`no template ${id}`);
  return e.sha256;
}

/** A managed order on a bundled template, live: offspring templates at once, caller ones past rehearsal and reviewed. */
function order(id: string, over: Record<string, Json> = {}, sha256 = digestOf(id)): ManagedOrder {
  const caller = !["T1-fresh-key", "T2-fresh-identity"].includes(id);
  const o = readManagedOrder(
    {
      subtype: "managed",
      template: { id, version: 1, sha256, release: "0.3.0-alpha.3" },
      scope: { accounts: [ACCT], regions: ["us-east-1"] },
      exclude: { principals: [], paths: [] },
      protect: [],
      origin: { mode: "never" },
      caps: caller ? { per_hour: 6, per_activation: 3, live: 6 } : { per_hour: 30, per_activation: 10, live: 30 },
      class: caller ? "critical" : "standard",
      box_s: 3600,
      undo: "box_end",
      not_before: iso(DRAFTED),
      rehearse_until: iso(DRAFTED + (caller ? DAY : 0)),
      expires: iso(DRAFTED + 20 * DAY),
      ...over,
    },
    DRAFTED,
  );
  if (o === null) throw new Error("the order does not read");
  return o;
}

const listed = (users: { arn: string; unique_id: string }[], roles: { arn: string; unique_id: string }[] = []) => ({
  origin: { mode: "listed", users, roles },
});
const MALLORY_LISTED = listed([{ arn: MALLORY_ARN, unique_id: MALLORY_ID }]);

const JUDGE: JudgeFacts = {
  crown_jewel_accounts: [],
  crown_jewel_resource_accounts: [],
  management_account: "999999999999",
  workload_consumer: () => false,
  judge_class: "standard",
  plan_marks: [],
};

function ctx(o: ManagedOrder, over: Partial<ManagedContext> = {}): ManagedContext {
  return {
    order: o,
    order_hash: ORDER_HASH,
    effective_at: DRAFTED + HOUR,
    reviewed_at: DRAFTED + 2 * DAY,
    now_ms: NOW,
    at: fromLastModified(NOW),
    judge: JUDGE,
    defend_accounts: [ACCT],
    protected_ids: [],
    defend_role_arns: [`arn:aws:iam::${ACCT}:role/Wardensec-Defend-Act`],
    limits: DEFAULT_LIMITS,
    facts: {
      inventory: INVENTORY,
      history: historyEvidence({ recipientAccountId: ACCT, userIdentity: mallory() }),
      burst: null,
    },
    creations: [],
    used: () => false,
    live: [],
    ...over,
  };
}

async function decide(raw: Record<string, unknown>, o: ManagedOrder, over: Partial<ManagedContext> = {}) {
  const store = new MemorySlots();
  return { d: await evaluateManaged(delivered(raw), ctx(o, over), store), store };
}

const why = (d: ManagedDecision) => (d.outcome === "ignore" ? d.why : d.outcome);
const fired = (d: ManagedDecision) =>
  d.outcome === "ignore" ? [] : d.fire.map((t) => [t.role, t.target.kind, t.action] as const);
const holds = (d: ManagedDecision) => (d.outcome === "ignore" ? [] : d.held.map((h) => `${h.role}:${h.hold}`));
const made = (raws: readonly Record<string, unknown>[]): Creation[] =>
  raws.flatMap((r) => {
    const c = creationOf(r);
    return c === null ? [] : [c];
  });

describe("T1 fresh-key", () => {
  const t1 = () => order("T1-fresh-key");

  it("deactivates a key minted on another user at once, boxed to the order's box, as the template's v1", async () => {
    const { d, store } = await decide(createAccessKey(mallory(), "bob"), t1());
    expect(why(d)).toBe("fire");
    if (d.outcome === "ignore") throw new Error();
    expect(d.trigger).toBe("T1-fresh-key::v1");
    expect(fired(d)).toEqual([["offspring", "access_key", DEACTIVATE]]);
    expect(d.fire[0]?.time_box_s).toBe(3600);
    expect(d.held).toEqual([]);
    // The event once, the order's own hour, the backstop.
    expect([...store.keys].filter((k) => k.includes("/template_offspring_firings_per_hour/"))).toHaveLength(1);
    expect(store.keys.size).toBe(3);
  });

  it("never fires on a rotation of one's own key, nor on a pipeline the order excludes", async () => {
    expect(why((await decide(createAccessKey(helpdesk(), null), t1())).d)).toBe("neither");
    const o = order("T1-fresh-key", { exclude: { principals: [PIPELINE_ROLE], paths: [] } });
    expect(why((await decide(createAccessKey(pipeline(), "bob"), o)).d)).toBe("excluded");
  });

  it("holds a key something used since it was made, or whose use cannot be read", async () => {
    const used = await decide(createAccessKey(mallory(), "bob"), t1(), { used: () => true });
    expect(holds(used.d)).toEqual(["offspring:target_used"]);
    const unknown = await decide(createAccessKey(mallory(), "bob"), t1(), { used: () => null });
    expect(holds(unknown.d)).toEqual(["offspring:use_unknown"]);
  });
});

describe("T2 fresh-identity", () => {
  const t2 = () => order("T2-fresh-identity");

  it("quarantines a user an unusual caller just made, by the id AWS's response gave it", async () => {
    const { d } = await decide(createUser(mallory(), "temp"), t2());
    if (d.outcome !== "fire") throw new Error(why(d));
    expect(fired(d)).toEqual([["offspring", "user", USER_QUARANTINE]]);
    expect(d.fire[0]?.target).toMatchObject({ unique_id: "AIDAEXAMPLETEMP000000" });
  });

  it("never fires on a call an AWS service made for itself, and holds a caller with history", async () => {
    const service = createUser({ ...mallory(), invokedBy: "sso.amazonaws.com" }, "temp");
    expect(why((await decide(service, t2())).d)).toBe("where_false");
    // Nor on one CloudFormation made for a new caller: a person reads that, and no slot is claimed.
    const stack = await decide(createUser({ ...mallory(), invokedBy: "cloudformation.amazonaws.com" }, "temp"), t2());
    expect([why(stack.d), holds(stack.d), fired(stack.d)]).toEqual(["hold", ["offspring:clause_unknown"], []]);
    const usual = await decide(createUser(helpdesk(), "newhire"), t2(), {
      facts: {
        ...ctx(t2()).facts,
        history: historyEvidence(createUser(helpdesk(), "newhire"), baselines(["helpdesk"])),
      },
    });
    expect(holds(usual.d)).toEqual(["offspring:creator_usual"]);
    expect(fired(usual.d)).toEqual([]);
  });

  it("holds a console password set on a long-standing administrator: the administrator is never acted on", async () => {
    const { d } = await decide(loginProfile(mallory(), "CreateLoginProfile", "admin"), t2());
    expect(why(d)).toBe("hold");
    expect(holds(d)).toEqual(["offspring:not_offspring"]);
    expect(fired(d)).toEqual([]);
    // Even with other users the same caller just made, and the admin's own old creation by someone else.
    const old = createUser(user("founder"), "admin", { eventTime: at(-30 * 86_400) });
    const other = await decide(loginProfile(mallory(), "CreateLoginProfile", "admin"), t2(), {
      creations: made([createUser(mallory(), "temp", { eventTime: at(-30) }), old]),
    });
    expect(holds(other.d)).toEqual(["offspring:not_offspring"]);
    expect(fired(other.d)).toEqual([]);
  });

  it("holds the profile even when its caller recently created that user in another event", async () => {
    const creations = made([createUser(mallory(), "temp", { eventTime: at(-120) })]);
    const { d, store } = await decide(loginProfile(mallory(), "CreateLoginProfile", "temp"), t2(), { creations });
    expect(fired(d)).toEqual([]);
    expect(holds(d)).toEqual(["offspring:not_offspring"]);
    expect(store.keys.size).toBe(0);
  });

  it("holds an identity on an excluded path, and one the order protects", async () => {
    const deploy = createUser(mallory(), "svc", {
      responseElements: {
        user: { userName: "svc", userId: "AIDAEXAMPLESVC0000000", arn: `arn:aws:iam::${ACCT}:user/deploy/svc` },
      },
    });
    const o = order("T2-fresh-identity", { exclude: { principals: [], paths: ["/deploy/"] } });
    expect(holds((await decide(deploy, o)).d)).toEqual(["offspring:excluded"]);
    const p = order("T2-fresh-identity", { protect: ["AIDAEXAMPLETEMP000000"] });
    expect(holds((await decide(createUser(mallory(), "temp"), p)).d)).toEqual(["offspring:protected"]);
  });
});

describe("T3, T4 and T6 without evidence", () => {
  it("hold every match for a person, act on no caller and no grantee, and claim no slot", async () => {
    for (const [id, raw] of [
      ["T3-escalation", attachUserPolicy(mallory(), "ops", "AdministratorAccess")],
      ["T4-console-door", loginProfile(mallory(), "CreateLoginProfile", "bob")],
      ["T6-trail-tamper", trailCall(mallory(), "cloudtrail", "StopLogging", { name: ORG_TRAIL })],
    ] as const) {
      const { d, store } = await decide(raw, order(id, MALLORY_LISTED));
      expect(why(d), id).toBe("hold");
      if (d.outcome === "ignore") throw new Error(d.why);
      expect(d.fire, id).toEqual([]);
      expect(new Set(holds(d).map((h) => h.split(":")[1])), id).toEqual(
        new Set([id === "T6-trail-tamper" ? "clause_unknown" : "creator_unknown"]),
      );
      expect(store.keys.size, id).toBe(0);
    }
  });
});

describe("T3 and T4 on a call CloudFormation made for a new caller", () => {
  it.each([
    ["T3-escalation", (caller: Raw) => attachUserPolicy(caller, "ops", "AdministratorAccess")],
    ["T4-console-door", (caller: Raw) => loginProfile(caller, "CreateLoginProfile", "bob")],
  ] as const)("%s holds it for a person and claims no slot, where the caller's own call fires", async (id, call) => {
    const o = order(id, MALLORY_LISTED);
    const facts = { ...ctx(o).facts, caller: baselines([]) };
    expect(why((await decide(call(mallory()), o, { facts })).d)).toBe("fire");
    const { d, store } = await decide(call({ ...mallory(), invokedBy: "cloudformation.amazonaws.com" }), o, { facts });
    expect([why(d), fired(d), store.keys.size]).toEqual(["hold", [], 0]);
    expect(new Set(holds(d).map((h) => h.split(":")[1]))).toEqual(new Set(["clause_unknown"]));
  });
});

describe("the order's own bounds, re-checked before every act", () => {
  it("holds every match while the bundled template is not the one signed, and ignores a template it never carried", async () => {
    const changed = order("T1-fresh-key", {}, "e".repeat(64));
    expect(holds((await decide(createAccessKey(mallory(), "bob"), changed)).d)).toEqual(["offspring:template_changed"]);
    const unknown = order("T9-unknown", {}, "e".repeat(64));
    expect(why((await decide(createAccessKey(mallory(), "bob"), unknown)).d)).toBe("template_unknown");
  });

  it("holds an order whose caps pass its template's ceilings", async () => {
    const over = order("T1-fresh-key", { caps: { per_hour: 40, per_activation: 10, live: 30 } });
    const t = TEMPLATE_REGISTRY.find((e) => e.ok && e.template.id === "T1-fresh-key");
    if (t === undefined || !t.ok) throw new Error();
    expect(withinTemplate(over, t.template)).toBe(false);
    expect(withinTemplate(order("T1-fresh-key"), t.template)).toBe(true);
    expect(holds((await decide(createAccessKey(mallory(), "bob"), over)).d)).toEqual(["offspring:order_bounds"]);
  });

  it("ignores Defend's own call, a stale trigger and one outside the order's scope", async () => {
    const own = role("Wardensec-Defend-Act", { sourceIdentity: "wd-defend-0123456789abcdef0123456789abcdef" });
    expect(why((await decide(createAccessKey(own, "bob"), order("T1-fresh-key"))).d)).toBe("own_event");
    const late = { now_ms: T0 + 16 * MIN, at: fromLastModified(T0 + 16 * MIN) };
    expect(why((await decide(createAccessKey(mallory(), "bob"), order("T1-fresh-key"), late)).d)).toBe("stale");
    const elsewhere = createAccessKey(mallory(), "bob", 0, { awsRegion: "eu-west-1" });
    expect(why((await decide(elsewhere, order("T1-fresh-key"))).d)).toBe("out_of_scope");
  });

  it("reads an IAM path from the ARN, and counts an unreadable one as excluded", () => {
    expect(pathExcluded(`arn:aws:iam::${ACCT}:user/deploy/svc`, ["/deploy/"])).toBe(true);
    expect(pathExcluded(`arn:aws:iam::${ACCT}:user/svc`, ["/deploy/"])).toBe(false);
    expect(pathExcluded(`arn:aws:iam::${ACCT}:user/svc`, [])).toBe(false);
    expect(pathExcluded("not an arn", ["/deploy/"])).toBe(true);
  });
});

describe("caps under a burst", () => {
  it("acts on each event once, across every order", async () => {
    const store = new MemorySlots();
    const raw = createAccessKey(mallory(), "bob");
    expect(why(await evaluateManaged(delivered(raw), ctx(order("T1-fresh-key")), store))).toBe("fire");
    const again = await evaluateManaged(delivered(raw), ctx(order("T1-fresh-key")), store);
    expect(why(again)).toBe("already_claimed");
    store.keys.clear();
    store.keys.add(eventSlotKey(String(raw.eventID)));
    expect(why(await evaluateManaged(delivered(raw), ctx(order("T1-fresh-key")), store))).toBe("already_claimed");
  });

  it("holds past the order's own hour, its live cap and the account's standing-order row", async () => {
    const store = new MemorySlots();
    const o = order("T1-fresh-key", { caps: { per_hour: 1, per_activation: 10, live: 30 } });
    const first = await evaluateManaged(delivered(createAccessKey(mallory(), "bob", 0)), ctx(o), store);
    expect(why(first)).toBe("fire");
    const second = await evaluateManaged(delivered(createAccessKey(mallory(), "carol", 1)), ctx(o), store);
    expect(holds(second)).toEqual(["offspring:budget"]);
    const live = Array.from({ length: 30 }, () => ({ order: ORDER_HASH, account: ACCT }));
    expect(holds((await decide(createAccessKey(mallory(), "bob"), order("T1-fresh-key"), { live })).d)).toEqual([
      "offspring:budget",
    ]);
    const others = Array.from({ length: 40 }, () => ({ order: "c".repeat(64), account: ACCT }));
    const row = await decide(createAccessKey(mallory(), "bob"), order("T1-fresh-key"), { live: others });
    expect(holds(row.d)).toEqual(["offspring:budget"]);
  });

  it("leaves the event to another order when its own hour is spent", async () => {
    const store = new MemorySlots();
    const o = order("T1-fresh-key", { caps: { per_hour: 1, per_activation: 10, live: 30 } });
    await evaluateManaged(delivered(createAccessKey(mallory(), "bob", 0)), ctx(o), store);
    const raw = createAccessKey(mallory(), "carol", 1);
    expect(holds(await evaluateManaged(delivered(raw), ctx(o), store))).toEqual(["offspring:budget"]);
    expect(store.keys.has(eventSlotKey(String(raw.eventID)))).toBe(false);
    const other = ctx(order("T1-fresh-key"), { order_hash: "d".repeat(64) });
    expect(why(await evaluateManaged(delivered(raw), other, store))).toBe("fire");
    expect(store.keys.has(eventSlotKey(String(raw.eventID)))).toBe(true);
  });

  it("keeps standing orders' live acts in their own pool: a hundred live anywhere hold the next", async () => {
    const elsewhere = Array.from({ length: MAX_ORDER_ACTIVE }, (_, i) => ({
      order: "c".repeat(64),
      account: String(100000000000 + i),
    }));
    const { d } = await decide(createAccessKey(mallory(), "bob"), order("T1-fresh-key"), { live: elsewhere });
    expect(holds(d)).toEqual(["offspring:budget"]);
    const room = await decide(createAccessKey(mallory(), "bob"), order("T1-fresh-key"), { live: elsewhere.slice(1) });
    expect(why(room.d)).toBe("fire");
  });

  it("leaves an existing user and the event untouched under both matching orders", async () => {
    const store = new MemorySlots();
    const door = loginProfile(mallory(), "CreateLoginProfile", "temp");
    const creations = made([createUser(mallory(), "temp", { eventTime: at(-120) })]);
    // T4 has no call history. T2 sees a profile, with no user creation in the firing.
    const held = await evaluateManaged(
      delivered(door),
      ctx(order("T4-console-door", MALLORY_LISTED), { creations }),
      store,
    );
    expect(why(held)).toBe("hold");
    expect(store.keys.size).toBe(0);
    const acted = await evaluateManaged(delivered(door), ctx(order("T2-fresh-identity"), { creations }), store);
    expect(holds(acted)).toEqual(["offspring:not_offspring"]);
    expect(store.keys.has(eventSlotKey(String(door.eventID)))).toBe(false);
  });

  it("holds Warden's own roles and AWS's reserved ones, which the act role's IAM never touches", async () => {
    const r = createRole(mallory(), "relay");
    const named = { roleName: "Wardensec-Relay", roleId: "AROAEXAMPLERELAY0000", path: "/" };
    const role_ = { ...named, arn: `arn:aws:iam::${ACCT}:role/Wardensec-Relay` };
    const own = { ...r, responseElements: { role: role_ } };
    expect(holds((await decide(own, order("T2-fresh-identity"))).d)).toEqual(["offspring:protected"]);
    for (const arn of [
      `arn:aws:iam::${ACCT}:role/OrganizationAccountAccessRole`,
      `arn:aws:iam::${ACCT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123`,
      `arn:aws:iam::${ACCT}:role/aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport`,
      `arn:aws:iam::${ACCT}:role/wardensec/Wardensec-Defend-Act`,
      `arn:aws:iam::${ACCT}:user/Wardensec-Break-Glass`,
    ]) {
      expect(NEVER_ACTED_ON.test(arn), arn).toBe(true);
    }
    expect(NEVER_ACTED_ON.test(`arn:aws:iam::${ACCT}:role/relay`)).toBe(false);
    expect(NEVER_ACTED_ON.test(`arn:aws:iam::${ACCT}:role/team/wardensecrets`)).toBe(false);
  });

  it("gives the origin's act the first place, then offspring by the time AWS made them", async () => {
    // A burst template that may also stop its maker: test data, never bundled.
    const json = {
      id: "T9-test-swarm",
      version: 1,
      title: "Test swarm",
      sentence: "Test only.",
      trigger: {
        events: [{ source: "iam.amazonaws.com", name: "CreateAccessKey" }],
        clause: "minted_on_another",
        burst: { count: 3, window_s: 300 },
        creator: "any",
      },
      bind: {
        targets: [
          { binder: "event.created_key", action: "aws.iam.access_key.deactivate" },
          { binder: "caller.access_key", action: "aws.iam.access_key.deactivate" },
        ],
        origin_max: "listed",
      },
      ceilings: {
        per_hour: 6,
        per_activation: 3,
        live: 6,
        box_s: 14400,
        rehearsal_min_s: 86400,
        class_min: "critical",
      },
    };
    const sha = templateDigest(json) as string;
    const registry = loadRegistry([{ file: "T9-test-swarm.json", json, sha256: sha }]);
    const mints = [0, 30, 60, 90, 120].map((s, i) => createAccessKey(mallory(), `svc${i}`, s));
    const trigger = mints.at(-1) as Record<string, unknown>;
    const bodies = mints.map(envelope);
    const t = registry[0]?.ok === true ? registry[0].template : null;
    if (t === null) throw new Error("the test template does not read");
    const burst = witnessBurst(t, delivered(trigger), bodies, indexOf(bodies), SCOPE, INVENTORY);
    expect(burst.holds).toBe(true);
    const o = order("T9-test-swarm", MALLORY_LISTED, sha);
    const now = T0 + 3 * MIN;
    const { d } = await decide(trigger, o, {
      registry,
      now_ms: now,
      at: fromLastModified(now),
      facts: { ...ctx(o).facts, burst },
    });
    if (d.outcome !== "fire") throw new Error(why(d));
    expect(d.fire.map((x) => `${x.role}:${x.target.kind === "access_key" ? x.target.key_id : ""}`)).toEqual([
      `origin:${MALLORY_KEY}`,
      "offspring:AKIAEXAMPLE000001000",
      "offspring:AKIAEXAMPLE000001030",
    ]);
    expect(holds(d)).toEqual(["offspring:targets_cap", "offspring:targets_cap", "offspring:targets_cap"]);
  });
});

describe("a name never selects a target the index does not prove fresh", () => {
  it("never fires on the user named by a profile, whatever the index contains", async () => {
    const callers = [mallory(), user("bob", "AKIAEXAMPLEBOB000001")];
    const names = ["ops", "temp"];
    const times = [-2000, -600, -60, 30];
    const o = order("T2-fresh-identity");
    for (const by of callers) {
      for (const madeAt of times) {
        for (const name of names) {
          const creations = made([createUser(by, "temp", { eventTime: at(madeAt) })]);
          const { d } = await decide(loginProfile(mallory(), "CreateLoginProfile", name), o, { creations });
          const users = d.outcome === "ignore" ? [] : d.fire.filter((x) => x.role === "offspring");
          expect([by.userName, madeAt, name, users.length]).toEqual([by.userName, madeAt, name, 0]);
        }
      }
    }
  });

  it("asks IAM ahead about every offspring a template could name, and nothing else", () => {
    const t = TEMPLATE_REGISTRY.find((e) => e.ok && e.template.id === "T2-fresh-identity");
    if (t === undefined || !t.ok) throw new Error();
    const creations = made([createUser(mallory(), "temp")]);
    const targets = candidateTargets(t.template, [delivered(createUser(mallory(), "svc"))], creations);
    expect(targets.map((x: Target) => (x.kind === "user" ? x.arn : x.kind))).toEqual([
      `arn:aws:iam::${ACCT}:user/svc`,
      `arn:aws:iam::${ACCT}:user/temp`,
    ]);
  });
});

describe("where a name is read", () => {
  it("is read only by the binders, the clauses and the two evaluators, each through selectFresh or as a fact", () => {
    const src = join(fileURLToPath(new URL("../../", import.meta.url)));
    const callers = readdirSync(src, { recursive: true, encoding: "utf8" })
      .filter((f) => f.endsWith(".ts") && !/\.(test|prop\.test|e2e\.test)\.ts$/.test(f) && !f.includes("__fixtures__"))
      .filter((f) => /\b(deriveNamed|loginProfileOf)\(/.test(readFileSync(join(src, f), "utf8")))
      .map((f) => f.split(sep).join("/"))
      .sort();
    // The caller clauses compare a door's user with its caller; never a target.
    expect(callers).toEqual([
      "verifier/standing/caller-clauses.ts",
      "verifier/standing/derive.ts",
      "verifier/standing/managed.ts",
      "verifier/standing/night-watch.ts",
      "verifier/standing/template-binders.ts",
    ]);
  });
});

describe("a managed order's act", () => {
  it("is a firing body the ledger reads, for a fence as for a quarantine", async () => {
    const o = order(
      "T3-escalation",
      listed([], [{ arn: `arn:aws:iam::${ACCT}:role/ci-admin`, unique_id: "AROAEXAMPLE0000000001" }]),
    );
    // A listed role with a new grant history and a new network may be fenced.
    const { d } = await decide(attachUserPolicy(role("ci-admin"), "ops", "AdministratorAccess"), o, {
      facts: { ...ctx(o).facts, caller: baselines([]) },
    });
    if (d.outcome === "ignore") throw new Error(why(d));
    expect(d.outcome).toBe("fire");
    const t = d.fire.find((x) => x.role === "origin");
    if (t === undefined) throw new Error();
    const target = await defendTargetOf(t.target, () => Promise.resolve(null));
    if (target === null) throw new Error();
    const act = firingAct({
      scope: { instance_id: "wd-test", hub_account_id: "111122223333" },
      order_hash: ORDER_HASH,
      order_class: o.class,
      night: "2026-10-20",
      trigger: { event_id: "00000000-0000-4000-8000-000000000001", sha256: "c".repeat(64) },
      decision_sha256: "d".repeat(64),
      target: t,
      defend: target,
      now_ms: NOW,
    });
    expect(act).not.toBeNull();
    expect(readFiringBody(act?.body as never)).toMatchObject({ role: "origin", class: "critical" });
    expect(JSON.stringify(act?.body)).toContain(ROLE_FENCE);
  });
});
