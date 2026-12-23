import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { effectiveFloor, enrolMin, FLOOR_ROWS } from "../src/authority/kernel/assurance.js";
import { POLICY_KEY_TABLE, POLICY_KEYS } from "../src/authority/kernel/policykeys.js";
import { AWAY_KEY } from "../src/authority/kernel/sologuards.js";
import type { AuthorityRun } from "../src/run/authority.js";
import { signedExportTargets } from "../src/run/steps/exports/index.js";
import { PROJECTED_ONLY, READERS, READERS_FILE, readerOf, readersDoc, readersText } from "./gen-readers.js";

// Readers.json is generated from the readers' own code and committed current.
describe("the release's readers.json", () => {
  it("is what the generator writes", () => {
    expect(readFileSync(READERS_FILE, "utf8")).toBe(readersText());
  });

  it("requires a production read for every scan and kernel row, independent of projection and registration", () => {
    const { scan = [], kernel = [] } = readersDoc().readers;
    const used = new Set<string>();
    const read = (key: string) => {
      used.add(key);
      return null;
    };
    for (const row of FLOOR_ROWS) effectiveFloor(row, read);
    enrolMin(read);
    // Exercise the signed export reader, which indexes the ledger by a shared key constant.
    const values = new Proxy({}, { get: (_, key) => (typeof key === "string" ? read(key) : undefined) });
    signedExportTargets({
      state: { status: "folded", degraded: null, install: {}, head: {}, tampered: [], strays: [] },
      policy: { source: "ledger", values },
    } as unknown as AuthorityRun);
    expect(used).toContain("export.targets");
    // Executable consumers only. Row definitions, schema projections and UI text do not count.
    for (const file of [
      "authority/kernel/fold",
      "verifier/judge/quorum",
      "gate/derived/agent-models",
      "collectors/budget",
      "run/analyse",
      "run/collect",
      "run/steps/render",
      "run/steps/scope",
      "policy/allowlists",
      "rules/posture/V-014",
      "rules/cognito/V-020",
      "rules/core/V-002",
      "rules/vulns/V-048",
    ]) {
      const source = ts.createSourceFile(
        `${file}.ts`,
        readFileSync(new URL(`../src/${file}.ts`, import.meta.url), "utf8"),
        ts.ScriptTarget.Latest,
        true,
      );
      function visit(node: ts.Node) {
        if (ts.isPropertyAccessExpression(node)) {
          const path = node.getText(source);
          for (const key of scan) if (path.endsWith(`.${key}`) || path === key) used.add(key);
        }
        if (
          ts.isElementAccessExpression(node) &&
          ts.isStringLiteral(node.argumentExpression) &&
          node.expression.getText(source) === "policy"
        )
          used.add(node.argumentExpression.text);
        if (
          ts.isCallExpression(node) &&
          /^(?:roster\.read|read|policyAt\(.*\))$/.test(node.expression.getText(source))
        ) {
          const arg = node.arguments[0];
          if (arg && ts.isStringLiteral(arg)) used.add(arg.text);
          if (arg && ts.isIdentifier(arg) && arg.text === "AWAY_KEY") used.add(AWAY_KEY);
        }
        ts.forEachChild(node, visit);
      }
      visit(source);
    }
    expect([...scan, ...kernel].filter((key) => !used.has(key))).toEqual([]);
  });

  it("records the signed model choice in both the agent runtime and install gate", () => {
    const doc = readersDoc();
    expect(doc.readers.agents).toContain("agents.model_target");
    expect(doc.gate).toContain("agents.model_target");
    expect(doc.gate).not.toContain("agents.models");
  });

  it("lists only keys the table has, each read by one reader", () => {
    const listed = Object.values(readersDoc().readers).flat();
    for (const k of listed) expect(POLICY_KEYS).toContain(k);
    expect(new Set(listed).size).toBe(listed.length);
  });

  // The scheduled run reads from the fold only the keys whose row names no other reader. A row that
  // waits for a later reader or for the install gate is never listed, so its Settings row cannot say "In effect".
  it("lists no row that names an unshipped reader or applies through the gate", () => {
    const scan = readersDoc().readers.scan ?? [];
    for (const k of scan) {
      const row = POLICY_KEY_TABLE[k];
      expect(row?.reader ?? "scan", k).toBe("scan");
      expect(row?.applies, k).toBeUndefined();
    }
    for (const k of [
      "scan.paused",
      "scan.interval_seconds",
      "scan.anchor_utc",
      "digest.timezone",
      "agents.budget.day_usd",
      "agents.max_gb_scanned_day",
      "agents.models",
    ]) {
      expect(scan, k).not.toContain(k);
    }
    for (const k of ["scope.accounts", "scope.regions", "scope.clusters", "sensors.flowlogs"]) {
      expect(POLICY_KEY_TABLE[k]?.applies, k).toBe("gate");
    }
  });

  // the scheduled run reads the scan's limits from its fold.
  it("lists the scan's limits under the scheduled run", () => {
    const scan = readersDoc().readers.scan ?? [];
    for (const k of [
      "budget.api_calls_per_account",
      "budget.region_concurrency",
      "budget.bytes_per_collector",
      "budget.insights_gb_per_run",
      "sensors.eks_audit_gb_per_run",
    ]) {
      expect(scan, k).toContain(k);
    }
  });

  // the digest reads its shape from the run's fold.
  it("lists the digest's reader with every digest shape row", () => {
    expect(readersDoc().readers.digest).toEqual([
      "digest.board_weekday",
      "digest.critical_reminder_days",
      "digest.dashboard",
      "digest.high_reminder_days",
      "digest.max_items",
      "digest.quiet_posts",
      "digest.timezone",
    ]);
  });

  // the tick gate folds the ledger and reads the schedule and the pause at use.
  it("lists the tick's reader with every scan.* row", () => {
    expect(readersDoc().readers.tick).toEqual([
      "scan.anchor_utc",
      "scan.interval_seconds",
      "scan.manual_max_per_day",
      "scan.manual_min_gap_seconds",
      "scan.paused",
    ]);
  });

  // the generator names every reader a row can name, shipped or not, so no row names a reader nobody declared and no
  // shipped reader is left out of readers.json.
  it("names every reader a row names, and lists every shipped reader with its rows", () => {
    const doc = readersDoc().readers;
    const named = new Set(Object.values(POLICY_KEY_TABLE).map((r) => readerOf(r)));
    for (const r of named) expect(Object.keys(READERS), r).toContain(r);
    for (const [name, spec] of Object.entries(READERS)) {
      if (spec.shipped) {
        expect(doc[name], name).toBeDefined();
        expect(existsSync(fileURLToPath(new URL(`../${spec.module}`, import.meta.url))), spec.module).toBe(true);
      } else {
        expect(doc[name], name).toBeUndefined();
        expect(spec.by, name).toMatch(/^[A-Z]{2}-\d{2}[a-z]?$/);
      }
    }
    expect(Object.keys(doc).sort()).toEqual(
      Object.entries(READERS)
        .filter(([, s]) => s.shipped)
        .map(([n]) => n)
        .sort(),
    );
  });

  it("lists each shipped reader's rows: every row naming it that does not apply through the gate", () => {
    const doc = readersDoc().readers;
    for (const row of Object.values(POLICY_KEY_TABLE)) {
      const r = readerOf(row);
      if (PROJECTED_ONLY.has(row.key) || !READERS[r]?.shipped || row.applies === "gate") continue;
      if (r === "scan" && !(doc.scan ?? []).includes(row.key)) continue; // a scanner key the run does not fold
      expect(doc[r], row.key).toContain(row.key);
    }
    expect(doc.embers).toEqual(["assets.embers"]);
    const all = Object.values(doc).flat();
    for (const k of PROJECTED_ONLY) expect(all, k).not.toContain(k);
    for (const k of ["agents.models", "agents.budget.day_usd"]) expect(doc.agents, k).toContain(k);
  });
});
