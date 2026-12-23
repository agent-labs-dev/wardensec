import { describe, expect, it } from "vitest";
import type { FoldState } from "../authority/kernel/fold.js";
import { POLICY_DEFAULTS } from "../authority/kernel/policykeys.js";
import type { PolicyView } from "../authority/project.js";
import { Allowlists, PolicyFile } from "../model/config.js";
import { makeEstate } from "./__fixtures__/estate.js";
import {
  defaultsInForce,
  kernelDefaultPolicy,
  ledgerPolicy,
  projectPolicy,
  SCANNER_POLICY_KEYS,
  withLedgerPolicy,
} from "./ledger-policy.js";
import { loadConfig } from "./load.js";

const ROLE = "arn:aws:iam::123456789012:role/gitops-deployer";

function view(values: Record<string, unknown>): PolicyView {
  return { source: "ledger", values: values as PolicyView["values"] };
}

describe("projectPolicy", () => {
  it("projects the kernel's defaults onto exactly what the schemas read from nothing", () => {
    const d = kernelDefaultPolicy();
    expect(d.refused).toEqual([]);
    expect(d.policy).toEqual(PolicyFile.parse({}));
    expect(d.allowlists).toEqual(Allowlists.parse({}));
    expect(SCANNER_POLICY_KEYS.some((k) => k.startsWith("assurance."))).toBe(false);
  });

  it("places dotted keys, the allowlists apart, and reads permille as a ratio", () => {
    const p = projectPolicy({
      "rules.precision_bar": 900,
      "digest.min_severity": "medium",
      "allowlists.deployer_principals": [ROLE],
      "allowlists.cdn_provider": "fastly",
    });
    expect(p.refused).toEqual([]);
    expect(p.policy.rules.precision_bar).toBe(0.9);
    expect(p.policy.digest.min_severity).toBe("medium");
    expect(p.allowlists.deployer_principals).toEqual([ROLE]);
    expect(p.allowlists.cdn_provider).toBe("fastly");
  });

  it("holds a key the schemas refuse at its default and names it, keeping every other key", () => {
    const p = projectPolicy({
      "rules.packs": ["edge"],
      "digest.min_severity": "medium",
      "allowlists.deployer_principals": [ROLE, ROLE.replace("gitops", "*")],
      "allowlists.cdn_provider": "fastly",
    });
    expect(p.refused).toEqual(["allowlists.deployer_principals", "rules.packs"]);
    expect(p.policy.rules.packs).toEqual(["core"]);
    expect(p.allowlists.deployer_principals).toEqual([]);
    expect(p.policy.digest.min_severity).toBe("medium");
    expect(p.allowlists.cdn_provider).toBe("fastly");
  });

  it("ignores the kernel's own assurance rows and keys no scanner shape carries", () => {
    const p = projectPolicy({ "assurance.critical_hold": 60, "not.a.key": true } as never);
    expect(p.refused).toEqual([]);
    expect(p.policy).toEqual(kernelDefaultPolicy().policy);
  });
});

describe("ledgerPolicy and the defaults in force", () => {
  const folded = (trust: Partial<FoldState["trust"]>): FoldState =>
    ({ trust: { adopted: null, own: null, current: true, delta: null, distrust_pending: [], ...trust } }) as never;

  it("uses this release's defaults when its trust is the adopted one, or nothing is adopted", () => {
    expect(defaultsInForce(null)).toBe(POLICY_DEFAULTS);
    expect(defaultsInForce(folded({}))).toBe(POLICY_DEFAULTS);
    expect(defaultsInForce(folded({ current: false }))).toBe(POLICY_DEFAULTS);
  });

  it("projects only the scanner keys of a view", () => {
    const l = ledgerPolicy(
      view({ "digest.min_severity": "medium", "assurance.critical_hold": 60, "agents.model_target": {} }),
      null,
    );
    expect(l.values).toEqual({ "digest.min_severity": "medium" });
    expect(l.policy.digest.min_severity).toBe("medium");
  });

  it("moves a hash only when the ledger set a key of its document", () => {
    const loaded = loadConfig({ paths: makeEstate(), env: {} });
    expect(withLedgerPolicy(loaded, ledgerPolicy(view({}), null)).hashes).toEqual(loaded.hashes);
    const p = withLedgerPolicy(loaded, ledgerPolicy(view({ "digest.min_severity": "medium" }), null));
    expect(p.hashes.config_hash).not.toBe(loaded.hashes.config_hash);
    expect(p.hashes.allowlists_hash).toBe(loaded.hashes.allowlists_hash);
    expect(p.policy.digest.min_severity).toBe("medium");
    const a = withLedgerPolicy(loaded, ledgerPolicy(view({ "allowlists.cdn_provider": "fastly" }), null));
    expect(a.hashes.config_hash).toBe(loaded.hashes.config_hash);
    expect(a.hashes.allowlists_hash).not.toBe(loaded.hashes.allowlists_hash);
    expect(a.allowlists.cdn_provider).toBe("fastly");
  });
});
