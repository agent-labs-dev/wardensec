import { describe, expect, it, vi } from "vitest";
import { DAY, keeperId, Ledger, newKey, type Placed } from "../../testing/authority-ledger.js";
import { type FoldState, fold } from "./fold.js";
import type { Json } from "./strictjson.js";
import { ownTrust, trustHashes } from "./trust.js";

// The turn-on record's no-lock path is for restraining rules only, by the kernel table's declaration: a fixture
// rule this kernel knows but does not declare restraining, added by the very same same-release adoption, takes
// the ordinary authority-form path (root, 72 hours). The mock adds that one rule to the table every other
// module reads, so the fold's own branch is what decides.

vi.mock("./trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./trust.js")>();
  const table = Object.freeze({
    ...real.FOLD_RULE_TABLE,
    fixture_widens: Object.freeze({ restraining: false }),
  });
  const names = Object.keys(table).sort();
  return {
    ...real,
    FOLD_RULE_TABLE: table,
    FOLD_RULES: Object.freeze(names),
    foldRulesKnown: (rules: readonly string[]) => rules.every((r) => names.includes(r)),
  };
});

const K1 = keeperId(1);
const HASHES = trustHashes(ownTrust([])) as Record<string, Json>;
const GENESIS_KERNEL = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) };
const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);

function ledgerAtUpgrade(rules: readonly string[], anchor = true): { s: FoldState; turnOn: Placed } {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  L.put(
    "release.adopt",
    K1,
    { version: "1.0.1", release_sha256: "3".repeat(64), kernel_sha256: "3".repeat(64), trust: HASHES },
    { key: a },
  );
  L.wait(4 * DAY);
  const turnOn = L.put(
    "release.adopt",
    K1,
    {
      version: "1.0.1",
      release_sha256: "3".repeat(64),
      kernel_sha256: "3".repeat(64),
      trust: HASHES,
      fold_rules: [...rules],
    },
    { key: a, ...(anchor ? { link: "anchor" as const } : {}), refused: true },
  );
  const s = fold(L.input({ trust: { models: [], release: GENESIS_KERNEL } }), L.now());
  return { s, turnOn };
}

describe("the no-lock turn-on path, by the rule table's declaration", () => {
  it("takes restraint when every added rule is declared restraining", () => {
    const { s, turnOn } = ledgerAtUpgrade(["cap_unattested", "last_credential"]);
    expect(decisionOf(s, turnOn)).toMatchObject({ cls: "restraint", lock_s: 0, status: "applied" });
  });

  it("takes the ordinary root class and its 24-hour solo lock when an added rule is not declared restraining", () => {
    const { s, turnOn } = ledgerAtUpgrade(["cap_unattested", "fixture_widens", "last_credential"], false);
    expect(decisionOf(s, turnOn)).toMatchObject({ cls: "root", lock_s: 86_400, status: "locked" });
    expect(s.install_records.adopt_widens[turnOn.body_sha256]).toContain("not_comparable");
  });
});
