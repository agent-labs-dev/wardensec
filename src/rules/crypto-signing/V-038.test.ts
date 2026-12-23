import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { baseInput } from "../__fixtures__/estate.js";
import {
  clusterRecord,
  copiesOfTheKeyMaterial,
  copyBackup,
  createFromBackup,
  DEPLOYER_H,
  deleteBackup,
  deleteCluster,
  destroyAndThinOut,
  hsmCall,
  minutesAgo,
  OPERATOR_H,
  OUTSIDER_H,
  putPolicy,
  quietDay,
  V038_FIXTURES,
} from "../__fixtures__/V-038.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V038 } from "./V-038.js";

function run(events: Input["events"], evidence: Input["evidence"] = []): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ events, evidence })));
  const out = runEngine([V038], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

const byCode = (fs: readonly Finding[], code: string): Finding[] => fs.filter((f) => f.facts.code === code);

describe("V-038 CloudHSM control plane", () => {
  it("one finding per (check, acting identity, scope), citing every call and naming the check", () => {
    const events = destroyAndThinOut();
    const fs = run(events);
    expect(fs).toHaveLength(4);
    const [del] = byCode(fs, "BACKUP_DELETED");
    expect(del?.title).toBe(TITLES.BACKUP_DELETED);
    expect(del?.facts).toMatchObject({
      check: "control_plane",
      principal_h: OPERATOR_H,
      calls: 2,
      outside_org: false,
      with_mfa: true,
    });
    expect(del?.severity.floor).toBe("high");
    expect(del?.evidence.map((c) => c.ref)).toEqual([events[0]?.tid, events[1]?.tid]);
  });

  it("deleting a cluster or an HSM, and copying a backup out, are CRITICAL for anyone", () => {
    const fs = run([...destroyAndThinOut(), copyBackup(minutesAgo(5))]);
    for (const code of ["CLUSTER_DELETED", "HSM_DELETED", "BACKUP_COPIED_OUT"])
      expect(byCode(fs, code)[0]?.severity.floor, code).toBe("critical");
    expect(byCode(fs, "BACKUP_RETENTION_CHANGED")[0]?.severity.floor).toBe("high");
  });

  it("a principal outside the organization or the root user lifts a HIGH check to CRITICAL", () => {
    const outsider = run([deleteBackup(minutesAgo(5), { principal_h: OUTSIDER_H, in_org: false })]);
    expect(outsider[0]?.severity.floor).toBe("critical");
    expect(outsider[0]?.exposure.external_principal).toBe(true);
    const root = run([deleteBackup(minutesAgo(5), { type: "Root" })]);
    expect(root[0]?.facts).toMatchObject({ by_root: true });
    expect(root[0]?.severity.floor).toBe("critical");
  });

  it("a cluster is a copy of key material only when it names a backup; a restore and an added HSM are", () => {
    const fs = run(copiesOfTheKeyMaterial());
    expect(byCode(fs, "CLUSTER_FROM_BACKUP")[0]?.facts.calls).toBe(2);
    expect(byCode(fs, "HSM_ADDED")).toHaveLength(1);
    expect(byCode(fs, "BACKUP_SHARE_CHANGED")[0]?.facts.outside_org).toBe(true);
    expect(run([hsmCall("CreateCluster", minutesAgo(5), { request: {} })])).toEqual([]);
  });

  it("the deployer, AWS services acting for themselves, refused calls and other services' calls are not judged", () => {
    expect(run(quietDay())).toEqual([]);
    const linked = deleteBackup(minutesAgo(5));
    expect(run([{ ...linked, principal: { ...linked.principal, slr: true } }])).toEqual([]);
    expect(run([deleteCluster(minutesAgo(5), { principal_h: DEPLOYER_H, is_deployer: true })])).toEqual([]);
    expect(run([putPolicy(minutesAgo(5), { source: "secretsmanager.amazonaws.com" })])).toEqual([]);
  });

  it("reads the inventory for how much sat behind a call, at the call's own account and region", () => {
    const inv = [clusterRecord("cluster-a", { hsmActive: 2 }), clusterRecord("cluster-b", { hsmActive: 1 })];
    const f = run([deleteCluster(minutesAgo(5))], inv)[0];
    expect(f?.facts).toMatchObject({ clusters: 2, hsms_active: 3 });
    const other = run([deleteCluster(minutesAgo(5), { region: "us-west-2" })], inv)[0];
    expect(other?.facts).toMatchObject({ clusters: 0, hsms_active: 0 });
  });

  it("separates identities and scopes, and keys the fingerprint on them, never on the calls", () => {
    const a = run([deleteBackup(minutesAgo(30))]);
    const b = run([deleteBackup(minutesAgo(30)), deleteBackup(minutesAgo(20))]);
    expect(a[0]?.fingerprint).toBe(b[0]?.fingerprint);
    expect(V038.fingerprint(b[0] as Finding)).toBe(b[0]?.fingerprint);
    const west = run([deleteBackup(minutesAgo(30)), deleteBackup(minutesAgo(20), { region: "us-west-2" })]);
    expect(new Set(west.map((f) => f.fingerprint)).size).toBe(2);
    const two = run([deleteBackup(minutesAgo(30)), deleteBackup(minutesAgo(20), { principal_h: OUTSIDER_H })]);
    expect(two).toHaveLength(2);
  });

  it("never carries a cluster, backup or HSM handle into a finding's facts (I5)", () => {
    const f = run(copiesOfTheKeyMaterial());
    expect(JSON.stringify(f.map((x) => x.facts))).not.toContain("res-4");
    expect(createFromBackup(minutesAgo(1)).request.SourceBackupId).toBe("res-43");
  });
});

describe("V-038 contract", () => {
  it("is registered in the crypto-signing pack, watches its own family and matches its catalog row", () => {
    expect(RULES.map((r) => r.id)).toContain("V-038");
    expect(V038.pack).toBe("crypto-signing");
    expect(ruleContractViolations(V038)).toEqual([]);
    expect(catalogMismatches(V038, catalogEntry(loadCatalog(), "V-038"))).toEqual([]);
    expect(V038.needs).toEqual(["ev:hsm_control"]);
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V038.fixtures.positive, ...V038.fixtures.negative, ...V038.fixtures.empty].sort();
    expect(V038_FIXTURES.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of V038_FIXTURES) {
      const loaded = loadRuleFixture(path);
      expect(loaded.name).toBe(fixture.name);
      expect(runFixture(V038, loaded).failures).toEqual([]);
    }
  });
});
