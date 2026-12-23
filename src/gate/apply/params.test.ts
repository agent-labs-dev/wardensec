import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { GENESIS_SEALS, readParamsManifest } from "../../authority/kernel/kinds/install-params.js";
import { paramRows } from "../../console/authority/params-form.js";
import { ESTATE } from "../../install/copy.js";
import type { Json } from "../../release/canon.js";
import { CHECK_COPY } from "../../render/check-copy.js";
import { foldWith } from "../__fixtures__/fold.js";
import { PRE_GENESIS_STACKS } from "../mode.js";
import { FIXED_AFTER_GENESIS, type ParamsInput, planParams } from "./params.js";

// The genesis seals are the kernel's list, keyed by stack and name. The gate's fixed list and the console's
// fixed control read that one list, so a parameter of the same name on another stack is not sealed.

const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const entry = { class: "keeper", effect: "widens", because: "a reason", public: true };

function manifestOf(templates: Record<string, string[]>) {
  const m = readParamsManifest({
    v: 1,
    widening: [],
    time_boxed: [],
    never_replace: {},
    templates: Object.fromEntries(
      Object.entries(templates).map(([file, names]) => [file, Object.fromEntries(names.map((n) => [n, entry]))]),
    ),
  } as unknown as Parameters<typeof readParamsManifest>[0]);
  if (m === null) throw new Error("fixture params.json does not read");
  return m;
}

describe("first signature seals: one list", () => {
  // The genesis snapshot reads only the pre-genesis stacks, so it never signs the base's bootstrap: A02 empties
  // BootstrapPrincipalArn before genesis (src/setup/bootstrap/index.test.ts), and the kernel seals it after.
  it("takes no base value into first signature's snapshot", () => {
    expect(PRE_GENESIS_STACKS).not.toContain("base");
  });

  it("the install service's fixed list is the kernel's", () => {
    expect(FIXED_AFTER_GENESIS).toBe(GENESIS_SEALS);
    expect(FIXED_AFTER_GENESIS.map((s) => `${s.stack}.${s.name}`)).toEqual([
      "hub.GenesisCommitment",
      "hub.AuthorityGeneration",
      "edge.FirstOperatorEmail",
      "base.BootstrapPrincipalArn",
    ]);
  });

  it("the console keeps genesis seals stack-specific, including on stacks without a writer", () => {
    const m = manifestOf({
      "wardensec-hub.yaml": ["GenesisCommitment", "AuthorityGeneration", "AlertEmail"],
      "wardensec-edge.yaml": ["FirstOperatorEmail", "BootstrapNonce"],
      "wardensec-base.yaml": ["BootstrapPrincipalArn"],
      // the same name on a stack that does not seal it
      "wardensec-cluster.yaml": ["GenesisCommitment"],
    });
    const rows = paramRows(m, foldWith());
    const fixed = rows.filter((r) => r.control === "fixed").map((r) => `${r.stack}.${r.name}`);
    expect(fixed.sort()).toEqual(GENESIS_SEALS.map((s) => `${s.stack}.${s.name}`).sort());
    expect(rows.find((r) => r.stack === "edge" && r.name === "BootstrapNonce")?.control).toBe("unavailable");
    expect(rows.find((r) => r.stack === "cluster" && r.name === "GenesisCommitment")?.control).toBe("unavailable");
  });

  it("the install service refuses a sealed value that is not the signed one after the first signature, by stack", () => {
    const m = manifestOf({ "wardensec-hub.yaml": ["AuthorityGeneration", "AlertEmail"] });
    const input: ParamsInput = {
      stack: "hub",
      template: {
        Parameters: { AuthorityGeneration: { Type: "String" }, AlertEmail: { Type: "String" } },
        Resources: { Topic: { Type: "AWS::SNS::Topic" } },
      } as Json,
      target: m,
      adopted: m,
      targetAdopted: true,
      mode: "signed",
      requested: { AuthorityGeneration: "2", AlertEmail: "ops@example.com" },
      live: null,
      derive: () => ({ ok: false, notRead: "not read" }),
      signed: (name) => (name === "AuthorityGeneration" ? sha("1") : sha("ops@example.com")),
    };
    const r = planParams(input);
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.refusals).toContainEqual({
      code: "GATE_PARAM_UNSIGNED",
      detail: "AuthorityGeneration does not change after the first signature",
    });
  });
});

it("holds a bootstrap watcher update when another install added zones after the inventory read", () => {
  const target = manifestOf({ "wardensec-hub-global.yaml": ["EdgeZoneIds"] });
  const input: ParamsInput = {
    stack: "hubGlobal",
    template: { Parameters: { EdgeZoneIds: { Type: "CommaDelimitedList", Default: "" } } },
    target,
    adopted: null,
    targetAdopted: true,
    mode: "pre_genesis",
    live: { EdgeZoneIds: "ZFIRST,ZLATE" },
    requested: { EdgeZoneIds: "ZFIRST,ZNEW" },
    signed: () => null,
    derive: () => ({ ok: false, notRead: "unread" }),
  };
  expect(planParams(input)).toMatchObject({ ok: false, refusals: [{ code: "GATE_PLAN_STALE" }] });
  expect(planParams({ ...input, live: {} })).toMatchObject({ ok: false, refusals: [{ code: "GATE_PLAN_STALE" }] });
  expect(planParams({ ...input, requested: { EdgeZoneIds: "ZFIRST,ZLATE,ZNEW" } })).toMatchObject({
    ok: true,
    values: [{ name: "EdgeZoneIds", value: "ZFIRST,ZLATE,ZNEW" }],
  });
});

// BootstrapNonce went with the setup plane: no template declares it, so no word tells an operator to set it.
it("no operator word names BootstrapNonce", () => {
  expect(ESTATE.signInFallback("wardensec-edge")).not.toContain("BootstrapNonce");
  expect(ESTATE.signInFallback("wardensec-edge")).toContain("warden door reissue <e-mail>");
  expect(JSON.stringify(CHECK_COPY)).not.toContain("BootstrapNonce");
});

// The front door switch is the AWS administrator's stack edit: no plan moves it, so a plan keeps whatever the
// administrator set, and a signed value of it, which only genesis's snapshot can hold, never blocks or restores it.
describe("the administrator's switch after the first signature", () => {
  const m = manifestOf({ "wardensec-edge.yaml": ["EdgeEnabled"] });
  const input = (over: Partial<ParamsInput>): ParamsInput => ({
    stack: "edge",
    template: {
      Parameters: { EdgeEnabled: { Type: "String", Default: "yes" } },
      Resources: { Topic: { Type: "AWS::SNS::Topic" } },
    } as Json,
    target: m,
    adopted: m,
    targetAdopted: true,
    mode: "signed",
    requested: {},
    live: { EdgeEnabled: "no" },
    derive: () => ({ ok: false, notRead: "not read" }),
    signed: () => sha("yes"),
    ...over,
  });

  it("keeps the administrator's live value, with no blocker though first signature signed another", () => {
    const r = planParams(input({}));
    if (!r.ok) throw new Error(JSON.stringify(r.refusals));
    expect(r.values).toEqual([{ name: "EdgeEnabled", value: "no" }]);
    expect(r.blockers).toEqual([]);
    expect(r.needs).toEqual([]);
  });

  it("refuses a request that would move it, and takes one that keeps it", () => {
    const r = planParams(input({ requested: { EdgeEnabled: "yes" } }));
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.refusals).toContainEqual({
      code: "GATE_REQUEST_INVALID",
      detail: "EdgeEnabled requires a standalone signed switch",
    });
    expect(planParams(input({ requested: { EdgeEnabled: "no" } })).ok).toBe(true);
  });

  // Emergency stop: while the administrator holds the door shut, the adoption of a
  // newer release keeps it shut too; the administrator's own update to yes is what releases it, and the next plan
  // keeps that.
  it("keeps the door shut through the adoption of a newer release, and keeps yes once the administrator released it", () => {
    const newer = manifestOf({ "wardensec-edge.yaml": ["EdgeEnabled"] });
    const adopting = planParams(input({ target: newer, targetAdopted: false }));
    if (!adopting.ok) throw new Error(JSON.stringify(adopting.refusals));
    expect(adopting.values).toEqual([{ name: "EdgeEnabled", value: "no" }]);
    expect(adopting.blockers).toEqual([]);
    const released = planParams(input({ target: newer, targetAdopted: false, live: { EdgeEnabled: "yes" } }));
    if (!released.ok) throw new Error(JSON.stringify(released.refusals));
    expect(released.values).toEqual([{ name: "EdgeEnabled", value: "yes" }]);
  });
});

it("the install service refuses a changed edge.FirstOperatorEmail after the first signature", () => {
  const m = manifestOf({ "wardensec-edge.yaml": ["FirstOperatorEmail"] });
  const r = planParams({
    stack: "edge",
    template: {
      Parameters: { FirstOperatorEmail: { Type: "String" } },
      Resources: { Topic: { Type: "AWS::SNS::Topic" } },
    } as Json,
    target: m,
    adopted: m,
    targetAdopted: true,
    mode: "signed",
    requested: { FirstOperatorEmail: "someone-else@example.com" },
    live: { FirstOperatorEmail: "first@example.com" },
    derive: () => ({ ok: false, notRead: "not read" }),
    signed: () => sha("first@example.com"),
  });
  expect(r.ok).toBe(false);
  if (r.ok) return;
  expect(r.refusals).toContainEqual({
    code: "GATE_PARAM_UNSIGNED",
    detail: "FirstOperatorEmail does not change after the first signature",
  });
});

describe("selected management reads through the ordinary parameter planner", () => {
  const manifests = manifestOf({
    "wardensec-hub.yaml": ["ReconEnabled"],
    "wardensec-org.yaml": ["ReconEnabled"],
  });
  it("stages the hub off before founding, including a repeat of the install step", () => {
    const input: ParamsInput = {
      stack: "hub",
      template: { Parameters: { ReconEnabled: { Type: "String", Default: "no" } } },
      target: manifests,
      adopted: null,
      targetAdopted: false,
      mode: "pre_genesis",
      requested: {},
      live: { ReconEnabled: "yes" },
      derive: () => ({ ok: false, notRead: "keeper parameter" }),
      signed: () => null,
    };
    expect(planParams(input)).toMatchObject({ ok: true, values: [{ name: "ReconEnabled", value: "no" }] });
    expect(planParams({ ...input, requested: { ReconEnabled: "yes" } })).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_PARAM_UNSIGNED" }],
    });
  });
  it.each(["hub", "org"] as const)("carries signed choices and restores them after rollback on %s", (stack) => {
    const plan = (signed: string | null, live: Record<string, string>, requested = {}, present = true) =>
      planParams({
        stack,
        template: { Parameters: present ? { ReconEnabled: { Type: "String", Default: "no" } } : {} },
        target: manifests,
        adopted: manifests,
        targetAdopted: true,
        mode: "signed",
        requested,
        live,
        derive: () => ({ ok: false, notRead: "keeper parameter" }),
        signed: () => (signed === null ? null : sha(signed)),
      });
    expect(plan(null, { ReconEnabled: "yes" })).toMatchObject({
      ok: true,
      values: [{ name: "ReconEnabled", value: "no" }],
      blockers: [],
    });
    expect(plan(null, {}, { ReconEnabled: "yes" })).toMatchObject({
      ok: true,
      blockers: [{ code: "GATE_PARAM_UNSIGNED" }],
    });
    expect(plan("yes", { ReconEnabled: "no" })).toMatchObject({
      ok: true,
      values: [{ name: "ReconEnabled", value: "yes" }],
      blockers: [],
    });
    expect(plan("yes", { ReconEnabled: "yes" }, {}, false)).toMatchObject({ ok: true, values: [], blockers: [] });
    expect(plan("yes", {})).toMatchObject({ ok: true, values: [{ name: "ReconEnabled", value: "yes" }], blockers: [] });
    expect(plan("no", { ReconEnabled: "yes" })).toMatchObject({
      ok: true,
      values: [{ name: "ReconEnabled", value: "no" }],
      blockers: [],
    });
    expect(plan("yes", {}, { ReconEnabled: "true" })).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_REQUEST_INVALID" }],
    });
  });
});

describe("edge admission after the first signature", () => {
  const defaults = { ConsoleIngressCidrs: "0.0.0.0/0", SignerIngressCidrs: "" };
  const firstOperator = { FirstOperatorEmail: "first@example.com" };
  const admission = (over: Partial<ParamsInput> = {}): ParamsInput => {
    const legacy = manifestOf({ "wardensec-edge.yaml": Object.keys(firstOperator) });
    const target = manifestOf({ "wardensec-edge.yaml": [...Object.keys(firstOperator), ...Object.keys(defaults)] });
    return {
      stack: "edge",
      template: {
        Parameters: {
          FirstOperatorEmail: { Type: "String" },
          ...Object.fromEntries(Object.entries(defaults).map(([name, Default]) => [name, { Type: "String", Default }])),
        },
      },
      adopted: legacy,
      target,
      targetAdopted: true,
      mode: "signed",
      requested: {},
      live: firstOperator,
      derive: () => ({ ok: false, notRead: "unread" }),
      signed: (name) => (name === "FirstOperatorEmail" ? sha(firstOperator.FirstOperatorEmail) : null),
      ...over,
    };
  };

  it.each(["", "sg-0123456789abcdef0"])(
    "keeps the admission of the released edge with group %j through upgrade and repeat planning",
    (AdministratorAlbSecurityGroupId) => {
      for (const present of [{}, defaults]) {
        const live = { ...firstOperator, AdministratorAlbSecurityGroupId, ...present };
        for (const requested of [{}, defaults]) {
          const planned = planParams(admission({ live, requested }));
          expect(planned).toMatchObject({ ok: true, needs: [], blockers: [] });
          if (!planned.ok) throw new Error(JSON.stringify(planned.refusals));
          expect(Object.fromEntries(planned.values.map(({ name, value }) => [name, value]))).toEqual({
            ...firstOperator,
            ...defaults,
          });
        }
      }
    },
  );

  it.each(Object.keys(defaults))("blocks unsigned admission changes and carries the signed %s", (name) => {
    const restricted = "192.0.2.0/24";
    const initial = admission();
    const deny = { ok: true, blockers: [{ code: "GATE_PARAM_UNSIGNED" }] };
    expect(planParams(admission({ requested: { [name]: restricted } }))).toMatchObject(deny);
    expect(planParams(admission({ live: { ...firstOperator, [name]: restricted } }))).toMatchObject(deny);
    const signed = (n: string) => (n === name ? sha(restricted) : initial.signed(n));
    expect(planParams(admission({ requested: defaults, signed }))).toMatchObject(deny);
    expect(planParams(admission({ requested: { ...defaults, [name]: restricted }, signed }))).toMatchObject({
      ok: true,
      blockers: [],
    });
  });

  it.each(Object.entries(defaults))("keeps a signed restriction when the target omits %s", (name, legacy) => {
    const current = admission();
    const released = manifestOf({ "wardensec-edge.yaml": Object.keys(firstOperator) });
    const older = {
      ...current,
      target: released,
      adopted: current.target,
      template: { Parameters: { FirstOperatorEmail: { Type: "String" } } },
    };
    const signed = (value: string) => (n: string) => (n === name ? sha(value) : current.signed(n));
    expect(planParams({ ...older, signed: signed("192.0.2.0/24") })).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_PARAM_UNSIGNED" }],
    });
    expect(planParams({ ...older, signed: signed(legacy) })).toMatchObject({ ok: true, blockers: [] });
  });

  it("requires an installed edge and keeps unknown unsigned parameters blocked", () => {
    const input = admission();
    const unknown = { OtherSetting: { Type: "String", Default: "" } };
    const target = manifestOf({
      "wardensec-edge.yaml": [...Object.keys(firstOperator), ...Object.keys(defaults), ...Object.keys(unknown)],
    });
    expect(
      planParams({
        ...input,
        target,
        template: {
          Parameters: { ...(input.template as { Parameters: Record<string, Json> }).Parameters, ...unknown },
        },
      }),
    ).toMatchObject({
      ok: true,
      blockers: [{ code: "GATE_PARAM_UNSIGNED", detail: expect.stringContaining("OtherSetting") }],
    });
    expect(planParams(admission({ live: null, requested: firstOperator }))).toMatchObject({
      ok: true,
      blockers: [{ code: "GATE_PARAM_UNSIGNED" }, { code: "GATE_PARAM_UNSIGNED" }],
    });
  });
});
