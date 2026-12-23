import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { baseInput } from "../__fixtures__/estate.js";
import {
  bootAndSerial,
  DEPLOYER_H,
  enableSerial,
  hostCall,
  minutesAgo,
  OPERATOR_H,
  OUTSIDER_H,
  operatorDay,
  pushKey,
  quietDay,
  sendCommand,
  startSession,
  userData,
  V032_FIXTURES,
} from "../__fixtures__/V-032.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V032 } from "./V-032.js";

function run(events: Input["events"]): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ events })));
  const out = runEngine([V032], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

const byCode = (fs: readonly Finding[], code: string): Finding[] => fs.filter((f) => f.facts.code === code);

describe("V-032 host execution through cloud APIs", () => {
  it("one HIGH finding per (check, acting identity, scope), citing every call and counting the hosts reached", () => {
    const events = operatorDay();
    const fs = run(events);
    expect(fs).toHaveLength(4);
    const [cmd] = byCode(fs, "RUN_COMMAND");
    expect(cmd?.title).toBe(TITLES.RUN_COMMAND);
    expect(cmd?.facts).toMatchObject({
      principal_h: OPERATOR_H,
      calls: 2,
      targets: 5,
      outside_org: false,
      with_mfa: true,
    });
    expect(cmd?.severity.floor).toBe("high");
    expect(cmd?.evidence.map((c) => c.ref)).toEqual([events[0]?.tid, events[1]?.tid]);
    expect(cmd?.region).toBe("us-east-1");
    expect(byCode(fs, "SHELL_SESSION")[0]?.facts.targets).toBe(1);
  });

  it("a principal outside the organization or the root user is CRITICAL; so is any serial-console key", () => {
    const keys = byCode(run(operatorDay()), "SSH_KEY_PUSHED");
    const outsider = keys.find((f) => f.facts.principal_h === OUTSIDER_H);
    expect(outsider?.severity.floor).toBe("critical");
    expect(outsider?.exposure.external_principal).toBe(true);
    expect(keys.find((f) => f.facts.principal_h === OPERATOR_H)?.severity.floor).toBe("high");
    const root = run([sendCommand(minutesAgo(10), 1, { type: "Root" })]);
    expect(root[0]?.facts).toMatchObject({ by_root: true });
    expect(root[0]?.severity.floor).toBe("critical");
    const serial = run([pushKey(minutesAgo(10), true)]);
    expect(serial[0]?.facts.code).toBe("SERIAL_CONSOLE_KEY");
    expect(serial[0]?.severity.floor).toBe("critical");
  });

  it("user data counts in either request form; any other instance attribute is not host execution", () => {
    const fs = run(bootAndSerial());
    expect(byCode(fs, "USER_DATA_CHANGED")[0]?.facts).toMatchObject({ calls: 2, targets: 2 });
    expect(byCode(fs, "SERIAL_CONSOLE_ENABLED")).toHaveLength(1);
    const other = hostCall("ec2.amazonaws.com", "ModifyInstanceAttribute", minutesAgo(5), {
      request: { instanceId: "res-34", attribute: "disableApiTermination" },
    });
    expect(run([other])).toEqual([]);
  });

  it("the deployer, AWS services acting for themselves and refused calls are not judged", () => {
    expect(run(quietDay())).toEqual([]);
    const linked = startSession(minutesAgo(5));
    expect(run([{ ...linked, principal: { ...linked.principal, slr: true } }])).toEqual([]);
    expect(run([sendCommand(minutesAgo(5), 1, { principal_h: DEPLOYER_H, is_deployer: true })])).toEqual([]);
    // A signed deployer match quiets the rule as well: the event-policy step sets is_deployer beside it.
    const signed = sendCommand(minutesAgo(5), 1, { principal_h: DEPLOYER_H, is_deployer: true });
    expect(run([{ ...signed, request: { ...signed.request, signed_deployer: "matched" } }])).toEqual([]);
  });

  it("a caller outside the signed deployer list is still judged and says so", () => {
    const command = sendCommand(minutesAgo(5), 1);
    expect(
      run([{ ...command, request: { ...command.request, signed_deployer: "unmatched" } }])[0]?.facts.deployer_context,
    ).toBe("unmatched");
    expect(run([command])[0]?.facts.deployer_context).toBe("unknown");
  });

  it("separates identities and scopes, and keys the fingerprint on them, never on the calls", () => {
    const a = run([sendCommand(minutesAgo(30))]);
    const b = run([sendCommand(minutesAgo(30)), sendCommand(minutesAgo(20), 9)]);
    expect(a[0]?.fingerprint).toBe(b[0]?.fingerprint);
    expect(V032.fingerprint(b[0] as Finding)).toBe(b[0]?.fingerprint);
    const west = run([sendCommand(minutesAgo(30)), sendCommand(minutesAgo(20), 1, { region: "us-west-2" })]);
    expect(west).toHaveLength(2);
    expect(new Set(west.map((f) => f.fingerprint)).size).toBe(2);
    const two = run([enableSerial(minutesAgo(30)), enableSerial(minutesAgo(20), { principal_h: OUTSIDER_H })]);
    expect(two).toHaveLength(2);
  });

  it("never reads the user data, the document name or the instance as a value (I5)", () => {
    const planted = userData(minutesAgo(5), "value", {
      request: { instanceId: "res-34", "userData.count": 1, documentName: "res-35" },
    });
    const f = run([planted])[0];
    expect(JSON.stringify(f?.facts)).not.toContain("res-3");
  });
});

describe("V-032 contract", () => {
  it("is registered, watches its own family and matches its catalog row", () => {
    expect(RULES.map((r) => r.id)).toContain("V-032");
    expect(ruleContractViolations(V032)).toEqual([]);
    expect(catalogMismatches(V032, catalogEntry(loadCatalog(), "V-032"))).toEqual([]);
    expect(V032.needs).toEqual(["ev:host_exec"]);
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V032.fixtures.positive, ...V032.fixtures.negative, ...V032.fixtures.empty].sort();
    expect(V032_FIXTURES.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of V032_FIXTURES) {
      const loaded = loadRuleFixture(path);
      expect(loaded.name).toBe(fixture.name);
      expect(runFixture(V032, loaded).failures).toEqual([]);
    }
  });
});
