import { describe, expect, it } from "vitest";
import { calibrate } from "../../calibrate/severity.js";
import type { EventRecord, Finding } from "../../model/index.js";
import {
  at,
  cfn,
  deployInput,
  direct,
  gate,
  OTHER_ROLE_NAME_H,
  renew,
  stackBuild,
  windowClose,
  windowOpen,
} from "../__fixtures__/deployment.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V043 } from "./V-043.js";

// V-043's behaviour checks on a fresh install: the install's own deployment is no principal's behaviour, the same calls
// without its proof are judged as any principal's, and a row made wholly before the install first watched is shown at
// INFO.

function run(events: EventRecord[], o: Parameters<typeof deployInput>[1] = {}): Finding[] {
  return runEngine([V043], buildRuleCtx(RuleCtxInput.parse(deployInput(events, o))), "detect").findings;
}
const aboveInfo = (fs: readonly Finding[]) =>
  fs.filter((f) => f.severity.floor !== "info").map((f) => `${String(f.facts.check)}:${String(f.facts.value ?? "")}`);

const GENESIS = at(-240);

describe("V-043 and the install's own deployment", () => {
  it("names nothing for the first install: CloudFormation as the deploy role and the gate's window", () => {
    const events = [...windowOpen(-200), ...stackBuild(-198), ...windowClose(-190)];
    expect(aboveInfo(run(events, { watching: GENESIS }))).toEqual([]);
  });

  it("names nothing for an upgrade through a closed window after genesis", () => {
    const events = [...windowOpen(-100), ...stackBuild(-98), ...windowClose(-90)];
    expect(aboveInfo(run(events, { watching: GENESIS }))).toEqual([]);
  });

  it("allows a 90-second handoff but keeps longer tags, a second renewal and late work High", () => {
    const start = [...windowOpen(-60), ...stackBuild(-58)];
    const tag = renew(-52);
    const shorten = (minutes: number) => ({
      ...tag,
      request: { ...tag.request, "deployWindow.expires": Date.parse(at(-52 + minutes)) },
    });
    const handoff = shorten(1.5);
    const sweep = [...windowClose(-37).slice(1), ...windowClose(-36).slice(0, 1)];
    const active = [...start, handoff, ...stackBuild(-47)];
    expect(run(active, { watching: GENESIS, read_end: at(-45) })).toEqual([]);
    expect(run([...active, ...sweep], { watching: GENESIS })).toEqual([]);
    for (const events of [
      [...start, shorten(5), ...sweep],
      [...start, handoff, renew(-51), ...sweep],
      [...active, ...stackBuild(-39), ...sweep],
    ])
      expect(run(events, { watching: GENESIS }).some((f) => f.severity.floor === "high")).toBe(true);
  });

  it("reports a short unused window separately and requires a complete, uncontested close", () => {
    const open = windowOpen(-60);
    const close = windowClose(-59);
    const empty = [...open, ...close];
    expect(run(empty)).toMatchObject([
      { severity: { floor: "info", ceiling: "info" }, facts: { unused_window: true } },
    ]);
    const failed = cfn({ name: "CreateRole", min: -59.2, error: "AccessDenied" });
    for (const events of [
      [...empty, failed],
      [...empty, direct({ name: "CreateUser", min: -59.2 })],
      [...empty, { ...cfn({ name: "ListRoles", min: -59.2 }), read_only: true }],
      empty.slice(0, -1),
      [...open, ...close.slice(1)],
      [...open, ...windowClose(-34)],
    ]) {
      expect(run(events).some((f) => f.severity.floor === "high")).toBe(true);
      expect(run(events).some((f) => f.facts.unused_window)).toBe(false);
    }
    const mixed = run([...empty, ...windowOpen(-45)]);
    expect(mixed.map((f) => f.severity.floor).sort()).toEqual(["high", "info"]);
  });

  it("names the same calls by a session of the deploy role used directly, with no deployment on record", () => {
    const out = aboveInfo(run(stackBuild(-100, direct), { watching: GENESIS }));
    expect(out).toEqual(["FIRST_PRIVILEGED_USE:admin"]);
  });

  it("names the gate's window calls when the deploy role was used directly inside it", () => {
    const events = [...windowOpen(-100), direct({ name: "CreateUser", min: -98 }), ...windowClose(-90)];
    const out = run(events, { watching: GENESIS }).filter((f) => f.severity.floor !== "info");
    expect(out.map((f) => f.facts.check).sort()).toEqual(["FIRST_PRIVILEGED_USE", "FIRST_PRIVILEGED_USE"]);
  });

  it("names a window left open past the lease's life, and the gate's write outside the window after genesis", () => {
    expect(aboveInfo(run(windowOpen(-100), { watching: GENESIS }))).toEqual(["FIRST_PRIVILEGED_USE:admin"]);
    const other = [gate({ name: "AttachRolePolicy", min: -100, roleName_h: OTHER_ROLE_NAME_H })];
    expect(aboveInfo(run(other, { watching: GENESIS }))).toEqual(["FIRST_PRIVILEGED_USE:admin"]);
    // The same write before the install's first signature is history.
    expect(aboveInfo(run(other, { watching: at(-60) }))).toEqual([]);
  });

  it("names a window held open past the lease's life by CloudFormation's work alone, not one renewed and closed", () => {
    const work = Array.from({ length: 6 }, (_, i) =>
      cfn({ name: "PutMetricAlarm", source: "monitoring.amazonaws.com", min: -118 + 18 * i }),
    );
    const open = [...windowOpen(-120), ...work];
    expect(aboveInfo(run(open, { watching: GENESIS }))).toEqual(["FIRST_PRIVILEGED_USE:admin"]);
    const renewals = Array.from({ length: 6 }, (_, i) => renew(-117 + 18 * i));
    const closed = [...open, ...renewals, ...windowClose(-17)];
    expect(aboveInfo(run(closed, { watching: GENESIS }))).toEqual([]);
  });

  it("uses the read cutoff for an attested open window and never calls it unused", () => {
    const start = windowOpen(-45);
    const open = [...start, ...stackBuild(-43)];
    const during = { watching: GENESIS, read_end: at(-26) };
    expect(run(open, during)).toEqual([]);
    expect(aboveInfo(run(start, during))).toEqual(["FIRST_PRIVILEGED_USE:admin"]);
    expect(aboveInfo(run([...start, cfn({ name: "CreateRole", min: -42, error: "AccessDenied" })], during))).toEqual([
      "FIRST_PRIVILEGED_USE:admin",
    ]);
    expect(aboveInfo(run([...open, direct({ name: "CreateUser", min: -30 })], during))).toContain(
      "FIRST_PRIVILEGED_USE:admin",
    );
    for (const end of [-25, -15]) {
      expect(aboveInfo(run(open, { watching: GENESIS, read_end: at(end) }))).toEqual([
        "FIRST_PRIVILEGED_USE:admin",
        "FIRST_PRIVILEGED_USE:admin",
      ]);
    }
  });

  it("names the window's calls when it detached only some of what it attached", () => {
    const events = [...windowOpen(-100), ...stackBuild(-98), ...windowClose(-90, gate, 1)];
    expect(aboveInfo(run(events, { watching: GENESIS }))).toEqual([
      "FIRST_PRIVILEGED_USE:admin",
      "FIRST_PRIVILEGED_USE:admin",
    ]);
  });

  it("keeps a row made before the install first watched at INFO for a principal outside the organization", () => {
    const outside = gate({ name: "AttachRolePolicy", min: -100, roleName_h: OTHER_ROLE_NAME_H });
    outside.principal = { ...outside.principal, in_org: false };
    const [f, ...rest] = run([outside], { watching: at(-50) });
    expect(rest).toEqual([]);
    expect(f?.facts.before_install).toBe(true);
    const shown = calibrate(f as Finding, { deployer: false, public_by_design: false, packs: [] });
    expect(shown.severity).toMatchObject({ assigned: "info", reasons: ["external_principal"] });
  });

  it("shows a row made wholly before the install first watched at INFO, and the same row after it as before", () => {
    const young = (o: { watching: string }) =>
      runEngine(
        [V043],
        buildRuleCtx(
          RuleCtxInput.parse({
            ...deployInput([gate({ name: "AttachRolePolicy", min: -100, roleName_h: OTHER_ROLE_NAME_H })], o),
          }),
        ),
        "detect",
      ).findings;
    expect(young({ watching: at(-50) }).map((f) => [f.severity.floor, f.facts.before_install])).toEqual([
      ["info", true],
    ]);
    expect(young({ watching: at(-150) }).map((f) => [f.severity.floor, f.facts.before_install])).toEqual([
      ["high", undefined],
    ]);
  });
});
