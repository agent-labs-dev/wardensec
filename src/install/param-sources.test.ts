import { describe, expect, it } from "vitest";
import { z } from "zod";
import { CORE_VALUE_SOURCES, resolveParam, TEMPLATE_PARAM_SOURCES, type ValueSource } from "./param-sources.js";
import { s } from "./schema-lite.js";
import { VALUE_SOURCES } from "./values.js";

// groundwork: the template parameters' sources live apart from the chart's, with schemas that need no package, so the
// install gate's trust-path zip can derive a parameter. Splitting them must change no answer: the schemas take what zod
// took, and the one chart value a parameter reads is the chart's own source.

const inputsOf = (v: ValueSource): readonly string[] => (v.from === "derived" ? v.inputs : []);

describe("the template parameters' half", () => {
  it("sets stack hosting from the install even when a cluster name is missing", () => {
    const context = { region: "eu-west-1", accountId: "111122223333" };
    const env = { context, outputs: {}, estate: {}, release: {}, keeper: {}, docs: {} };
    for (const hosting of [undefined, "eks", "ecs"] as const) {
      const at = { ...env, context: { ...context, hosting } };
      expect(resolveParam("Hosting", { ...at, keeper: { clusterName: "" } })).toEqual({
        ok: true,
        value: hosting ?? "eks",
      });
      expect(resolveParam("Hosting", { ...at, keeper: { clusterName: "prod" } })).toEqual({
        ok: true,
        value: hosting ?? "eks",
      });
      expect(resolveParam("Hosting", at)).toEqual({ ok: true, value: hosting ?? "eks" });
    }
    // The base takes no ECS closer switch: the gate's own sweep closes deploy windows on ECS too.
    expect(TEMPLATE_PARAM_SOURCES).not.toHaveProperty("EcsWindowCloser");
  });

  it("reads only chart values it holds itself, and holds them as the chart does", () => {
    const read = new Set(
      Object.values(TEMPLATE_PARAM_SOURCES)
        .flatMap(inputsOf)
        .filter((i) => i.startsWith("values:"))
        .map((i) => i.slice("values:".length)),
    );
    expect([...read].sort()).toEqual(Object.keys(CORE_VALUE_SOURCES).sort());
    for (const path of read) expect(CORE_VALUE_SOURCES[path]).toBe(VALUE_SOURCES[path]);
  });

  it("takes the ECS tasks' values from the install service's own ECS plan, each held to its template pattern", () => {
    const env = (values: unknown, ok = true) => ({
      context: { region: "eu-west-1", accountId: "111122223333" },
      outputs: {},
      estate: { "gate.ecsTaskValues": (ok ? { ok, value: values } : { ok, notRead: "not read: the plan" }) as never },
      release: {},
      keeper: {},
      docs: {},
    });
    const good: Record<string, string> = {
      ImageDigest: `sha256:${"a".repeat(64)}`,
      ConsoleTargetGroupArn: `arn:aws:elasticloadbalancing:eu-west-1:111122223333:targetgroup/wardensec-edge-con/${"0".repeat(16)}`,
      ConfigSha256: "b".repeat(64),
      ConfigVersion: "v1.x_y-z",
      LogConfigSha256: "c".repeat(64),
      LogConfigVersion: "v2",
      EgressConfigSha256: "d".repeat(64),
      EgressConfigVersion: "v3",
      EgressConfigSha16: "e".repeat(16),
      PushStagedSecretArn: "arn:aws:secretsmanager:eu-west-1:111122223333:secret:wardensec/abcdefgh/push-staged-aBcD12",
      FounderEmail: "first@example.com",
      ReleaseVersion: "0.3.0-rc.1",
      ReleaseSeq: "7",
      InstallParams: '[{"stack":"hub"}]',
      LogSuspended: "false",
    };
    for (const [p, v] of Object.entries(good)) {
      expect(TEMPLATE_PARAM_SOURCES[p], p).toMatchObject({ from: "derived", inputs: ["estate:gate.ecsTaskValues"] });
      expect(resolveParam(p, env(good)), p).toEqual({ ok: true, value: v });
      // The plan's own value or nothing: absent, unread, or not the template's shape is never a value.
      expect(resolveParam(p, env({})), p).toMatchObject({ ok: false });
      expect(resolveParam(p, env(good, false)), p).toEqual({ ok: false, notRead: "not read: the plan" });
      expect(resolveParam(p, env({ ...good, [p]: `${v}\n` })), p).toEqual({ ok: false, refused: `refused: ${p}` });
    }
    expect(
      resolveParam(
        "ConsoleTargetGroupArn",
        env({ ...good, ConsoleTargetGroupArn: good.ConsoleTargetGroupArn?.replace("wardensec-edge-con", "other") }),
      ),
    ).toMatchObject({ ok: false });
    // The zones are setup's reads; the gate has no reader for them.
    for (const p of ["ZoneA", "ZoneB"])
      expect(TEMPLATE_PARAM_SOURCES[p], p).toMatchObject({ from: "estate", read: `ec2.ecs${p}` });
    expect(TEMPLATE_PARAM_SOURCES.Workload).toMatchObject({ from: "fixed", value: "on" });
  });

  it("resolves a parameter that reads a chart value without the chart's table", () => {
    const env = { context: { region: "eu-west-1", accountId: "111122223333" }, outputs: {}, estate: {}, release: {} };
    const got = resolveParam("DeadmanEvaluationPeriods", { ...env, keeper: {}, docs: {} });
    expect(got).toEqual({ ok: true, value: "2" });
  });

  it("parses as zod parses, for every shape the parameters use", () => {
    const pairs: [{ safeParse(v: unknown): { success: boolean; data?: unknown } }, z.ZodType][] = [
      [s.string().regex(/^a+$/), z.string().regex(/^a+$/)],
      [s.string().regex(/^a/).regex(/b$/), z.string().regex(/^a/).regex(/b$/)],
      [s.enum(["yes", "no"]), z.enum(["yes", "no"])],
      [s.array(s.string().regex(/^x$/)).max(2), z.array(z.string().regex(/^x$/)).max(2)],
      [s.array(s.string()).min(1), z.array(z.string()).min(1)],
    ];
    const values: unknown[] = ["", "a", "aa", "ab", "aab", "b", "yes", "no", "Yes", [], ["x"], ["x", "x"]];
    values.push(["x", "x", "x"], ["y"], [1], 1, null, undefined, {}, true, ["a", "b"], "aaa\n");
    for (const [mine, theirs] of pairs) {
      for (const v of values) {
        const a = mine.safeParse(v);
        const b = theirs.safeParse(v);
        expect(a.success, JSON.stringify(v)).toBe(b.success);
        if (a.success && b.success) expect(a.data).toEqual(b.data);
      }
    }
  });

  it("takes the hub's RouteTableIds from the gate's judged read alone: a list of route tables, empty for none", () => {
    const env = (r: unknown) => ({
      context: { region: "eu-west-1", accountId: "111122223333" },
      outputs: {},
      estate: { "ec2.routeTableIds": r as never },
      release: {},
      keeper: {},
      docs: {},
    });
    const tables = ["rtb-0aaaaaaaaaaaaaaa1", "rtb-0aaaaaaaaaaaaaaa2"];
    expect(TEMPLATE_PARAM_SOURCES.RouteTableIds).toMatchObject({ from: "estate", read: "ec2.routeTableIds" });
    expect(resolveParam("RouteTableIds", env({ ok: true, value: tables }))).toEqual({ ok: true, value: tables });
    expect(resolveParam("RouteTableIds", env({ ok: true, value: [] }))).toEqual({ ok: true, value: [] });
    expect(resolveParam("RouteTableIds", env({ ok: false, notRead: "not read: the instances" }))).toEqual({
      ok: false,
      notRead: "not read: the instances",
    });
    // A carried string, a table of another shape, or a list past the VPC's route table quota is not a judged value.
    for (const v of ["rtb-0aaaaaaaaaaaaaaa1", ["main"], ["rtb-0aaaaaaaaaaaaaaa1,rtb-0aaaaaaaaaaaaaaa2"]]) {
      expect(resolveParam("RouteTableIds", env({ ok: true, value: v })), JSON.stringify(v)).toEqual({
        ok: false,
        refused: "refused: RouteTableIds",
      });
    }
    const many = Array.from({ length: 201 }, (_, n) => `rtb-${n.toString(16).padStart(17, "0")}`);
    expect(resolveParam("RouteTableIds", env({ ok: true, value: many }))).toMatchObject({ ok: false });
  });

  it("a global pattern is tested from its start every time", () => {
    const g = s.string().regex(/a/g);
    expect([g.safeParse("a").success, g.safeParse("a").success]).toEqual([true, true]);
  });

  it("lets a signed keeper override turn DnsAlarmsPage off, never force it on when the prefix proof fails", () => {
    const env = (only: boolean, override?: string) => ({
      context: { region: "eu-west-1", accountId: "111122223333" },
      outputs: {},
      estate: { "ec2.sourcePrefixWardenOnly": { ok: true as const, value: only } },
      release: {},
      keeper: override === undefined ? {} : { dnsAlarmsPage: override },
      docs: {},
    });
    expect(resolveParam("DnsAlarmsPage", env(true))).toEqual({ ok: true, value: "true" });
    expect(resolveParam("DnsAlarmsPage", env(true, "false"))).toEqual({ ok: true, value: "false" });
    expect(resolveParam("DnsAlarmsPage", env(true, "true"))).toEqual({ ok: true, value: "true" });
    expect(resolveParam("DnsAlarmsPage", env(false))).toEqual({ ok: true, value: "false" });
    expect(resolveParam("DnsAlarmsPage", env(false, "true"))).toEqual({ ok: true, value: "false" });
  });
});
