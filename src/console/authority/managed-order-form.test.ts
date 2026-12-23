import { describe, expect, it, vi } from "vitest";
import { HEADER_FIELDS } from "../../authority/kernel/body.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { MANAGED_OFFSPRING, readManagedOrder } from "../../authority/kernel/kinds/order.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { TEMPLATE_LIMITS } from "../../standing/template-reader.js";
import { ACCOUNT, DAY, Ledger, newKey } from "../../testing/authority-ledger.js";
import { estate, foldNow, K1 } from "../../testing/defend-authority.js";
import { withinTemplate } from "../../verifier/standing/managed.js";
import { TEMPLATE_REGISTRY } from "../../verifier/standing/templates.js";
import { DEFEND_FORM_WORDS } from "../words/settings.js";
import { DEFEND_FORM_FIELD, DEFEND_FORM_REFUSALS, defendForm } from "./defend-forms.js";
import {
  boundsOf,
  boxCeiling,
  breaches,
  bundledTemplate,
  bundledTemplates,
  formDefaults,
  type ManagedBuild,
  managedOrderFields,
  mayActAtOnce,
  ORDER_TEMPLATE_FIELD,
  REHEARSE_FIRST_S,
  rehearsalSeconds,
  releaseOf,
} from "./managed-order-form.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// The body Settings › Defend drafts for a managed template. The template, its digest and the release are the bundled
// registry's, never the form's; a limit past the template's ceiling is refused here, so a person never signs an order
// that would fire nothing; and what is drafted is what the kernel's reader reads.

const RELEASE = "0.3.0-alpha.3";
const IDS = bundledTemplates().map((b) => b.template.id);
const CALLER = ["T3-escalation", "T4-console-door", "T6-trail-tamper"];
const OFFSPRING = IDS.filter((id) => MANAGED_OFFSPRING.includes(id));
const form = (id: string, entries: readonly (readonly [string, string])[] = []) =>
  new URLSearchParams([[ORDER_TEMPLATE_FIELD, id], ...entries.map(([k, v]): [string, string] => [k, v])]);

function setup(): { state: FoldState; L: Ledger; now: number } {
  const { L } = estate(true);
  return { state: foldNow(L), L, now: L.t };
}

function built(b: ManagedBuild) {
  if (!b.ok) throw new Error(b.refusal);
  return b;
}

const fieldsOf = (b: ManagedBuild): Record<string, Json> => JSON.parse(built(b).fields) as Record<string, Json>;

describe("the bundled templates", () => {
  it("are the first set, and the kernel reads the reach the templates state", () => {
    expect(IDS).toEqual(["T1-fresh-key", "T2-fresh-identity", ...CALLER]);
    for (const { template: t } of bundledTemplates()) {
      expect(MANAGED_OFFSPRING.includes(t.id), t.id).toBe(t.reach === "offspring");
    }
    expect(OFFSPRING).toEqual(["T1-fresh-key", "T2-fresh-identity"]);
  });

  it("offer acting at once only where nothing existing is reached", () => {
    for (const { template: t } of bundledTemplates()) expect(mayActAtOnce(t), t.id).toBe(OFFSPRING.includes(t.id));
    for (const id of CALLER) {
      const entry = TEMPLATE_REGISTRY.find((e) => e.ok && e.template.id === id);
      if (!entry?.ok) throw new Error("missing caller template");
      expect(rehearsalSeconds(entry.template), id).toBeGreaterThanOrEqual(TEMPLATE_LIMITS.caller_rehearsal_min_s);
    }
  });

  it("have a time box inside every bound action's own maximum, which the form offers in whole hours", () => {
    for (const { template: t } of bundledTemplates()) {
      expect(boxCeiling(t) % 3600, t.id).toBe(0);
      expect(formDefaults(t).box_hours * 3600, t.id).toBe(boxCeiling(t));
    }
  });
});

describe("a managed order drafted from the template's own defaults", () => {
  it("uses the home region for an omitted field and preserves explicitly chosen regions", () => {
    const { state, now } = setup();
    const draft = (fields: URLSearchParams) => {
      const result = defendForm("defend.order", fields, state, "test", now, RELEASE, false, "ap-southeast-1");
      if (!result.ok) throw new Error(result.refusal);
      return JSON.parse(result.fields).scope.regions;
    };
    expect(draft(form("T1-fresh-key"))).toEqual(["ap-southeast-1"]);
    expect(draft(form("T1-fresh-key", [["order_regions", "eu-west-1"]]))).toEqual(["eu-west-1"]);
  });

  it.each(IDS)("%s: the kernel reads it, and it stands inside its template", (id) => {
    const { state, now } = setup();
    const b = built(managedOrderFields(state, form(id), now, RELEASE));
    const body = JSON.parse(b.fields) as Record<string, Json>;
    const order = readManagedOrder(body, Math.floor(now / 1000) * 1000);
    expect(order).not.toBeNull();
    expect(order).toEqual(b.order);
    expect(withinTemplate(b.order, b.template)).toBe(true);
    expect(breaches(boundsOf(b.order), b.template)).toEqual([]);
    // Defend's own scope, the template's own id, version and digest, and the release named: nothing else.
    expect(body.scope).toMatchObject({ accounts: [ACCOUNT] });
    expect(body.template).toEqual({
      id,
      version: b.template.version,
      sha256: bundledTemplate(id)?.sha256,
      release: RELEASE,
    });
    expect(Object.keys(body).sort()).toEqual(
      "subtype template scope exclude protect origin caps class box_s undo not_before rehearse_until expires"
        .split(" ")
        .sort(),
    );
    expect(Object.keys(body).some((k) => (HEADER_FIELDS as readonly string[]).includes(k))).toBe(false);
  });

  it("rehearse first is the default for every template, a day long, and starts no earlier than the draft", () => {
    const { state, now } = setup();
    for (const id of IDS) {
      const b = built(managedOrderFields(state, form(id), now, RELEASE));
      expect(b.order.rehearse_until_ms - b.order.not_before_ms, id).toBe(REHEARSE_FIRST_S * 1000);
      expect(b.order.not_before_ms, id).toBe(Math.floor(now / 1000) * 1000);
      expect(b.order.expires_ms - b.order.not_before_ms, id).toBe(30 * DAY);
    }
  });

  it("act at once is a choice only T1 and T2 have: no rehearsal, a standard class, no caller ever stopped", () => {
    const { state, now } = setup();
    for (const id of OFFSPRING) {
      const b = built(managedOrderFields(state, form(id, [["order_rehearse", "now"]]), now, RELEASE));
      expect(b.order.rehearse_until_ms, id).toBe(b.order.not_before_ms);
      expect(b.order.class).toBe("standard");
      expect(b.order.origin.mode).toBe("never");
    }
  });

  it.each(CALLER)("drafts %s as critical with mandatory rehearsal and an exact origin list", (id) => {
    const { state, now } = setup();
    const line = `arn:aws:iam::${ACCOUNT}:user/ops AIDAEXAMPLEOPS0000000`;
    const { order } = built(managedOrderFields(state, form(id, [["order_may_contain", line]]), now, RELEASE));
    expect(order).toMatchObject({
      class: "critical",
      origin: { mode: "listed", users: [{ unique_id: "AIDAEXAMPLEOPS0000000" }] },
    });
    expect(managedOrderFields(state, form(id, [["order_rehearse", "now"]]), now, RELEASE)).toEqual({
      ok: false,
      refusal: "over_ceiling",
    });
  });

  it("refuses to name a caller on a fresh-identity or fresh-key order", () => {
    const { state, now } = setup();
    const line = `arn:aws:iam::${ACCOUNT}:user/ops AIDAEXAMPLEOPS0000000`;
    for (const id of OFFSPRING) {
      expect(managedOrderFields(state, form(id, [["order_may_contain", line]]), now, RELEASE), id).toEqual({
        ok: false,
        refusal: "over_ceiling",
      });
    }
    expect(managedOrderFields(state, form("T1-fresh-key", [["order_may_contain", "ops"]]), now, RELEASE)).toEqual({
      ok: false,
      refusal: "bad_identity",
    });
    // An Identity Center sign-in's role, or one of Warden's own, can never be stopped: not offered as one that can.
    for (const line of [
      "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123 AROAEXAMPLESSOADMIN01",
      "arn:aws:iam::111122223333:role/Wardensec-Deploy AROAEXAMPLEDEPLOY001",
    ]) {
      expect(managedOrderFields(state, form("T1-fresh-key", [["order_may_contain", line]]), now, RELEASE)).toEqual({
        ok: false,
        refusal: "bad_identity",
      });
    }
  });

  it("carry what the person left alone: excluded callers, paths and protected ids", () => {
    const { state, now } = setup();
    const b = built(
      managedOrderFields(
        state,
        form("T1-fresh-key", [
          ["order_exclude", `arn:aws:iam::${ACCOUNT}:role/deploy\narn:aws:iam::${ACCOUNT}:user/rotate`],
          ["order_exclude_paths", "/deploy/"],
          ["order_protect", "AROAEXAMPLEKEEP00001"],
          ["order_regions", "us-east-1\neu-west-1"],
        ]),
        now,
        RELEASE,
      ),
    );
    expect(b.order.exclude).toEqual({
      principals: [`arn:aws:iam::${ACCOUNT}:role/deploy`, `arn:aws:iam::${ACCOUNT}:user/rotate`],
      paths: ["/deploy/"],
    });
    expect(b.order.protect).toEqual(["AROAEXAMPLEKEEP00001"]);
    expect(b.order.scope.regions).toEqual(["us-east-1", "eu-west-1"]);
  });
});

describe("a limit past the template's ceiling is refused", () => {
  const over: readonly [
    string,
    (c: { per_hour: number; per_activation: number; live: number; hours: number }) => [string, string],
  ][] = [
    ["an hourly cap", (c) => ["order_per_hour", String(c.per_hour + 1)]],
    ["a cap on targets", (c) => ["order_per_activation", String(c.per_activation + 1)]],
    ["a cap on live actions", (c) => ["order_live", String(c.live + 1)]],
    ["a time box", (c) => ["order_box_hours", String(c.hours + 1)]],
  ];
  for (const id of IDS) {
    for (const [what, pick] of over) {
      it(`${id}: ${what}`, () => {
        const { state, now } = setup();
        const t = bundledTemplate(id)?.template;
        if (t === undefined) throw new Error("no template");
        const c = {
          per_hour: t.ceilings.per_hour,
          per_activation: t.ceilings.per_activation,
          live: t.ceilings.live,
          hours: boxCeiling(t) / 3600,
        };
        expect(managedOrderFields(state, form(id, [pick(c)]), now, RELEASE)).toEqual({
          ok: false,
          refusal: "over_ceiling",
        });
      });
    }
  }

  it("and a limit at the ceiling, or any lower, is accepted", () => {
    const { state, now } = setup();
    for (const id of IDS) {
      const t = bundledTemplate(id)?.template;
      if (t === undefined) throw new Error("no template");
      const at = form(id, [
        ["order_per_hour", String(t.ceilings.per_hour)],
        ["order_per_activation", "1"],
        ["order_live", "1"],
        ["order_box_hours", "1"],
      ]);
      const b = built(managedOrderFields(state, at, now, RELEASE));
      expect(b.order.caps).toEqual({ per_hour: t.ceilings.per_hour, per_activation: 1, live: 1 });
      expect(b.order.box_s).toBe(3600);
    }
  });

  it("through the Settings form entry, with the words the person reads", () => {
    const { state, now } = setup();
    const posted = new URLSearchParams([
      [DEFEND_FORM_FIELD, "1"],
      [ORDER_TEMPLATE_FIELD, "T1-fresh-key"],
      ["order_per_hour", "31"],
    ]);
    const d = defendForm("defend.order", posted, state, "n", now, RELEASE);
    expect(d).toEqual({ ok: false, refusal: "over_ceiling" });
    expect(DEFEND_FORM_WORDS.over_ceiling).toContain("above what the template allows");
    for (const r of DEFEND_FORM_REFUSALS) expect(DEFEND_FORM_WORDS[r], r).toBeTypeOf("string");
  });
});

describe("what the form cannot choose", () => {
  it("never takes the template's digest, version, class, undo, times or release from the form", () => {
    const { state, now } = setup();
    const pushed = form("T1-fresh-key", [
      ["template_sha256", "e".repeat(64)],
      ["order_sha256", "e".repeat(64)],
      ["version", "9"],
      ["class", "critical"],
      ["undo", "never"],
      ["not_before", "2020-01-01T00:00:00Z"],
      ["expires", "2090-01-01T00:00:00Z"],
      ["release", "9.9.9"],
      ["scope", "{}"],
    ]);
    const base = fieldsOf(managedOrderFields(state, form("T1-fresh-key"), now, RELEASE));
    expect(fieldsOf(managedOrderFields(state, pushed, now, RELEASE))).toEqual(base);
  });

  it("is refused for a template this release does not carry, without a release, or with Defend off", () => {
    const { state, now } = setup();
    for (const id of ["T9-nothing", "T5-secret-sweep", "../T1-fresh-key", ""]) {
      expect(managedOrderFields(state, form(id), now, RELEASE), id).toEqual({ ok: false, refusal: "bad_template" });
    }
    expect(managedOrderFields(state, new URLSearchParams(), now, RELEASE)).toEqual({
      ok: false,
      refusal: "bad_template",
    });
    expect(managedOrderFields(state, form("T1-fresh-key"), now, null)).toEqual({ ok: false, refusal: "no_release" });
    const off = new Ledger();
    off.genesis([newKey(K1)]);
    expect(managedOrderFields(foldNow(off), form("T1-fresh-key"), off.t, RELEASE)).toEqual({
      ok: false,
      refusal: "is_off",
    });
  });

  it("is refused for a template that does not read or whose digest is not its pin", () => {
    const { state, now } = setup();
    const broken = TEMPLATE_REGISTRY.map((e) =>
      e.ok && e.template.id === "T1-fresh-key"
        ? { ...e, ok: false as const, why: "digest_differs" as const, code: null, at: null }
        : e,
    );
    expect(managedOrderFields(state, form("T1-fresh-key"), now, RELEASE, broken)).toEqual({
      ok: false,
      refusal: "bad_template",
    });
  });

  it("refuses a choice, a count or a number of days that is not one", () => {
    const { state, now } = setup();
    for (const bad of [
      ["order_rehearse", "later"],
      ["order_days", "1"],
      ["order_days", "31"],
      ["order_days", "x"],
      ["order_per_hour", "-1"],
      ["order_per_hour", "0"],
      ["order_live", "1.5"],
      ["order_regions", ""],
      ["order_regions", "Mars"],
      ["order_exclude", "not an arn"],
      ["order_exclude_paths", "deploy"],
      ["order_protect", "AKIA"],
    ] as const) {
      const r = managedOrderFields(state, form("T1-fresh-key", [bad]), now, RELEASE);
      expect(r.ok, bad.join("=")).toBe(false);
    }
  });

  it("names the release the console runs, else the one the ledger adopted", () => {
    const { state } = setup();
    expect(releaseOf({ version: "0.3.0-alpha.3" }, state)).toBe("0.3.0-alpha.3");
    expect(releaseOf(undefined, state)).toBe(state.trust.adopted?.version ?? null);
  });
});

describe("the ceilings test is the verifier's", () => {
  // A seeded sweep: every order the form would draft or refuse is judged the same as the verifier's own
  // `withinTemplate` judges the order the kernel reads (the order the verifier would hold as order_bounds).
  it("agrees with withinTemplate over a seeded sweep of caps, boxes and rehearsals", () => {
    const { state, now } = setup();
    let seed = 20_261_119;
    const next = (n: number): number => {
      seed = (seed * 1_103_515_245 + 12_345) & 0x7fffffff;
      return (seed >>> 8) % n;
    };
    let accepted = 0;
    for (let i = 0; i < 400; i++) {
      const id = IDS[next(IDS.length)] as string;
      const t = bundledTemplate(id)?.template;
      if (t === undefined) throw new Error("no template");
      const entries: [string, string][] = [
        ["order_per_hour", String(1 + next(t.ceilings.per_hour + 3))],
        ["order_per_activation", String(1 + next(t.ceilings.per_activation + 3))],
        ["order_live", String(1 + next(t.ceilings.live + 3))],
        ["order_box_hours", String(1 + next(boxCeiling(t) / 3600 + 2))],
        ["order_rehearse", next(2) === 0 ? "first" : "now"],
      ];
      const r = managedOrderFields(state, form(id, entries), now, RELEASE);
      const want = Object.fromEntries(entries);
      const caps = {
        per_hour: Number(want.order_per_hour),
        per_activation: Number(want.order_per_activation),
        live: Number(want.order_live),
      };
      const asked = {
        reach: t.reach,
        caps,
        box_s: Number(want.order_box_hours) * 3600,
        class: t.ceilings.class_min,
        origin_listed: false,
        rehearse_s: want.order_rehearse === "now" ? 0 : rehearsalSeconds(t),
      };
      expect(r.ok, `${id} ${JSON.stringify(entries)}`).toBe(breaches(asked, t).length === 0);
      if (r.ok) {
        accepted += 1;
        expect(withinTemplate(r.order, r.template), id).toBe(true);
      }
    }
    expect(accepted).toBeGreaterThan(20);
  });
});
