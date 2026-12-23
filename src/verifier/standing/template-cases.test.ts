import { describe, expect, it } from "vitest";
import { fromLastModified } from "../../authority/kernel/clock.js";
import { type ManagedOrder, readManagedOrder } from "../../authority/kernel/kinds/order.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { DEFAULT_LIMITS } from "../judge/limits.js";
import { delivered, envelope, indexOf, MemorySlots, SCOPE } from "./__fixtures__/night.js";
import { LISTED, REQUIRED_TWINS, TEMPLATE_CASES, type TemplateCase } from "./__fixtures__/template-cases.js";
import {
  ACCT,
  at,
  baselines,
  historyEvidence,
  INSTALL,
  INVENTORY,
  policies,
  template,
} from "./__fixtures__/templates.js";
import type { JudgeFacts } from "./firing.js";
import { evaluateManaged, type ManagedContext, type ManagedDecision } from "./managed.js";
import { idsOf } from "./night-watch.js";
import { type Creation, creationOf } from "./template-binders.js";
import { TEMPLATE_REGISTRY } from "./templates.js";
import { witnessBurst } from "./trigger.js";

// Every bundled managed template, case by case, through the real evaluator (managed.ts evaluateManaged) with the
// template the release carries: each attack acts on exactly the target it names; each shape the template cannot judge
// waits for a person; each harmless twin (the same call, by a legitimate identity, under the same order) never acts.
// Then every attack again under each bound of the signed order: an excluded caller, a protected target, rehearsal,
// another region, an expired order, caps past the template's ceilings, and the same event twice. A bundled template
// with no attack, no twin or an event no case calls fails here.

const DAY_MS = 86_400_000;
const DRAFTED = Date.parse("2026-10-10T00:00:00Z");
const ORDER_HASH = "b".repeat(64);
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const OFFSPRING = new Set(["T1-fresh-key", "T2-fresh-identity"]);

const JUDGE: JudgeFacts = {
  crown_jewel_accounts: [],
  crown_jewel_resource_accounts: [],
  management_account: "999999999999",
  workload_consumer: () => false,
  judge_class: "standard",
  plan_marks: [],
};

function digestOf(id: string): string {
  const e = TEMPLATE_REGISTRY.find((x) => x.ok && x.template.id === id);
  if (e === undefined || !e.ok) throw new Error(`no template ${id}`);
  return e.sha256;
}

/** The order a person would sign for this template: offspring ones to act at once, caller ones past rehearsal. */
function orderFor(id: string, over: Readonly<Record<string, Json>> = {}): ManagedOrder {
  const offspring = OFFSPRING.has(id);
  const t = template(id).ceilings;
  const o = readManagedOrder(
    {
      subtype: "managed",
      template: { id, version: 1, sha256: digestOf(id), release: "0.3.0-alpha.3" },
      scope: { accounts: [ACCT], regions: ["us-east-1"] },
      exclude: { principals: [], paths: [] },
      protect: [],
      origin: offspring ? { mode: "never" } : LISTED,
      caps: { per_hour: t.per_hour, per_activation: t.per_activation, live: t.live },
      class: t.class_min,
      box_s: 3600,
      undo: "box_end",
      not_before: iso(DRAFTED),
      rehearse_until: iso(DRAFTED + (offspring ? 0 : DAY_MS)),
      expires: iso(DRAFTED + 20 * DAY_MS),
      ...over,
    },
    DRAFTED,
  );
  if (o === null) throw new Error(`the order for ${id} does not read`);
  return o;
}

const timeOf = (r: Record<string, unknown>) => Date.parse(String(r.eventTime));

function contextFor(c: TemplateCase, o: ManagedOrder, over: Partial<ManagedContext> = {}): ManagedContext {
  const now = over.now_ms ?? Math.max(...[c.record, ...(c.burst ?? [])].map(timeOf)) + 60_000;
  const t = template(c.template);
  const bodies = [...(c.burst ?? []), c.record].map(envelope);
  const burst =
    c.burst === undefined ? null : witnessBurst(t, delivered(c.record), bodies, indexOf(bodies), SCOPE, INVENTORY);
  const creations: Creation[] = (c.made ?? []).flatMap((r) => {
    const m = creationOf(r);
    return m === null ? [] : [m];
  });
  return {
    order: o,
    order_hash: ORDER_HASH,
    effective_at: DRAFTED + 3_600_000,
    reviewed_at: DRAFTED + 2 * DAY_MS,
    now_ms: now,
    at: fromLastModified(now),
    judge: JUDGE,
    defend_accounts: [ACCT],
    protected_ids: [],
    defend_role_arns: [`arn:aws:iam::${ACCT}:role/Wardensec-Defend-Act`],
    limits: DEFAULT_LIMITS,
    facts: {
      inventory: INVENTORY,
      caller: baselines(c.history ?? [], [], c.unread),
      install: c.install_unknown ? null : INSTALL,
      policies: policies(c.policies ?? {}),
      history: historyEvidence(c.record, baselines(c.history ?? [], [], c.unread)),
      burst,
    },
    creations,
    used: () => false,
    live: [],
    ...over,
  };
}

async function run(
  c: TemplateCase,
  orderOver: Readonly<Record<string, Json>> = {},
  over: Partial<ManagedContext> = {},
) {
  const store = new MemorySlots();
  const o = orderFor(c.template, { ...c.order, ...orderOver });
  return { d: await evaluateManaged(delivered(c.record), contextFor(c, o, over), store), store };
}

const acts = (d: ManagedDecision) =>
  d.outcome === "ignore" ? [] : d.fire.map((x) => [x.role, x.target.kind, x.action, idsOf(x.target)[0]]);
const held = (d: ManagedDecision) => (d.outcome === "ignore" ? [] : d.held.map((h) => `${h.role}:${h.hold}`));
const outcome = (d: ManagedDecision) => (d.outcome === "ignore" ? `ignore:${d.why}` : d.outcome);

const bundled = TEMPLATE_REGISTRY.flatMap((e) => (e.ok ? [e.template] : []));
const firing = TEMPLATE_CASES.filter((c) => c.kind === "attack");
const acting = firing.filter((c) => "fire" in c.expect);
const label = (c: TemplateCase) => `${c.template}: ${c.name}`;

describe("every bundled template carries its cases", () => {
  it("has at least one attack, and the named harmless twin, for each template the release carries", () => {
    expect(Object.keys(REQUIRED_TWINS).sort()).toEqual(bundled.map((t) => t.id).sort());
    for (const t of bundled) {
      const mine = TEMPLATE_CASES.filter((c) => c.template === t.id);
      expect(
        mine.some((c) => c.kind === "attack"),
        t.id,
      ).toBe(true);
      expect(
        mine.some((c) => c.kind === "twin" && c.name === REQUIRED_TWINS[t.id]),
        t.id,
      ).toBe(true);
    }
  });

  it("calls every event of every template's trigger in some case", () => {
    for (const t of bundled) {
      const called = new Set(
        TEMPLATE_CASES.filter((c) => c.template === t.id).map((c) => `${c.record.eventSource}:${c.record.eventName}`),
      );
      for (const e of t.trigger.events) expect(called.has(`${e.source}:${e.name}`), `${t.id} ${e.name}`).toBe(true);
    }
  });

  it("matches each twin to an attack of its template: the same call, under the same order unless it excludes", () => {
    for (const c of TEMPLATE_CASES.filter((x) => x.kind === "twin")) {
      const a = firing.find((x) => x.template === c.template && x.name === c.twin_of);
      expect(a, label(c)).toBeDefined();
      expect([c.record.eventSource, c.record.eventName], label(c)).toEqual([
        a?.record.eventSource,
        a?.record.eventName,
      ]);
      expect(
        Object.keys(c.order ?? {}).filter((k) => k !== "exclude"),
        label(c),
      ).toEqual([]);
    }
    for (const a of firing) {
      expect(
        TEMPLATE_CASES.some((c) => c.kind === "twin" && c.twin_of === a.name),
        label(a),
      ).toBe(true);
    }
  });
});

describe("through the real evaluator", () => {
  it("fires on a proved attack for every template", () => {
    expect(new Set(acting.map((c) => c.template))).toEqual(new Set(bundled.map((t) => t.id)));
  });

  it.each(TEMPLATE_CASES.map((c) => [label(c), c] as const))("%s", async (_, c) => {
    const { d, store } = await run(c);
    const e = c.expect;
    if ("fire" in e) {
      expect(outcome(d)).toBe("fire");
      expect(acts(d)).toEqual(e.fire);
      expect(held(d)).toEqual([]);
      expect(store.keys.size).toBeGreaterThan(0);
    } else if ("held" in e) {
      expect([outcome(d), acts(d), held(d)]).toEqual(["hold", [], e.held]);
    } else {
      expect(outcome(d)).toBe(`ignore:${e.ignored}`);
      expect(store.keys.size).toBe(0);
    }
    // A twin never acts, whatever it is held or ignored for.
    if (c.kind !== "attack") expect(acts(d)).toEqual([]);
  });
});

describe("every attack, under each bound of the signed order", () => {
  const cases = acting.map((c) => [label(c), c] as const);

  it.each(cases)("%s: never fires for a caller the order excludes", async (_, c) => {
    const identity = c.record.userIdentity as { arn: string; sessionContext?: { sessionIssuer?: { arn: string } } };
    const caller = identity.sessionContext?.sessionIssuer?.arn ?? identity.arn;
    const { d } = await run(c, { exclude: { principals: [caller], paths: [] } });
    expect(outcome(d)).toBe("ignore:excluded");
  });

  it.each(cases)("%s: holds every target the order protects", async (_, c) => {
    const first = await run(c);
    const ids = first.d.outcome === "ignore" ? [] : first.d.fire.map((x) => idsOf(x.target).at(-1) as string);
    const { d } = await run(c, { protect: ids });
    expect(acts(d)).toEqual([]);
    expect(held(d).every((h) => h.endsWith(":protected"))).toBe(true);
  });

  it.each(cases)("%s: only rehearses, and claims nothing, before its review", async (_, c) => {
    const rehearse = { rehearse_until: iso(DRAFTED + DAY_MS) };
    const { d, store } = await run(c, rehearse, { reviewed_at: null });
    expect(outcome(d)).toBe("rehearse");
    expect(store.keys.size).toBe(0);
  });

  it.each(cases)("%s: is not judged outside the order's regions, or once it expired", async (_, c) => {
    const elsewhere = await run(c, { scope: { accounts: [ACCT], regions: ["eu-west-1"] } });
    expect(outcome(elsewhere.d)).toBe("ignore:out_of_scope");
    const late = DRAFTED + 20 * DAY_MS + 1000;
    const expired = await run(c, {}, { now_ms: late, at: fromLastModified(late) });
    expect(outcome(expired.d)).toBe("ignore:not_in_force");
  });

  it.each(cases)("%s: holds an order whose live cap passes the template's", async (_, c) => {
    const t = template(c.template).ceilings;
    const { d } = await run(c, { caps: { per_hour: t.per_hour, per_activation: t.per_activation, live: t.live + 1 } });
    expect(acts(d)).toEqual([]);
    expect(new Set(held(d).map((h) => h.split(":")[1]))).toEqual(new Set(["order_bounds"]));
  });

  it.each(cases)("%s: acts once on one event", async (_, c) => {
    const o = orderFor(c.template, c.order ?? {});
    const store = new MemorySlots();
    const first = await evaluateManaged(delivered(c.record), contextFor(c, o), store);
    expect(outcome(first)).toBe("fire");
    const again = await evaluateManaged(delivered(c.record), contextFor(c, o), store);
    expect(outcome(again)).toBe("ignore:already_claimed");
  });
});

describe("the template data", () => {
  it("names the trigger, binders, actions, ceilings and rehearsal of each, and acts only when a person signed it", () => {
    for (const t of bundled) {
      expect(t.trigger.events.length, t.id).toBeGreaterThan(0);
      expect(t.bind.targets.length, t.id).toBeGreaterThan(0);
      // T1 and T2 may act at once; a template that can stop an existing caller rehearses a day and is critical.
      const offspring = OFFSPRING.has(t.id);
      expect([t.reach, t.ceilings.rehearsal_min_s, t.ceilings.class_min], t.id).toEqual(
        offspring ? ["offspring", 0, "standard"] : ["caller", 86_400, "critical"],
      );
      expect(t.bind.origin_max, t.id).toBe(offspring ? "never" : "listed");
    }
    expect(at(0)).toBe("2026-10-20T02:00:00Z");
  });
});
