import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { feedSources } from "../src/advisories/fetch/handler.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { inspectOpenCore, openCore, pathRule, ROOT, statementFindings } from "./open-core.js";

const manifest = openCore();
const read = (path: string) => readFileSync(join(ROOT, path), "utf8");

function scratch() {
  const root = makeTempDir("open-core-");
  const config = {
    ...manifest,
    paths: { open: ["core/"], defend: ["ee/"], vendor: ["vendor/"], generated: ["generated/"] },
    shared_assets: {},
    seams: {},
    computed_loads: {},
  };
  const write = (path: string, source: string) => {
    const file = join(root, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, source);
  };
  return { config, root, write };
}

describe("open-core boundary", () => {
  it("classifies the source tree and allows only the named existing seams", { timeout: 60_000 }, () => {
    const report = inspectOpenCore(ROOT, manifest);
    expect(report.findings.join("\n")).toBe("");
    expect(report.counts.open + report.counts.commercial + report.counts.generated).toBe(report.total);
    expect(report.held).toEqual(
      Object.fromEntries(Object.entries(manifest.seams).map(([path, seam]) => [path, seam.targets])),
    );
    expect(pathRule(manifest, "src/authority/kernel/licstate.ts")).toBe("open");
    expect(pathRule(manifest, "src/install/embers.ts")).toBe("open");
    expect(pathRule(manifest, "src/console/defend-access.ts")).toBe("open");
    expect(pathRule(manifest, "src/verifier/main.ts")).toBe("defend");
  });

  it("fails on an unclassified file added to the tree", () => {
    const { config, root, write } = scratch();
    write("core/watch.ts", "export const watch = true;");
    expect(inspectOpenCore(root, config).findings).toEqual([]);
    write("unclassified/extra.ts", "export const extra = true;");
    expect(inspectOpenCore(root, config).findings).toEqual(["Unclassified path: unclassified/extra.ts"]);
  });

  it.each([
    ["named import", 'import { action } from "../ee/action.js";'],
    ["type import", 'import type { Action } from "../ee/action.js";'],
    ["side-effect import", 'import "../ee/action.js";'],
    ["re-export", 'export * from "../ee/action.js";'],
    ["import type expression", 'type Action = import("../ee/action.js").Action;'],
    ["dynamic import", "void import(`../ee/action.js`);"],
    ["CommonJS", 'const action = require("../ee/action.js");'],
    ["directory import", 'import "../ee/action/index.js";'],
  ])("fails on a commercial %s added to an open module", (_, source) => {
    const { config, root, write } = scratch();
    write("ee/action.ts", 'import "../core/watch.js"; export const action = true;');
    write("ee/action/index.ts", "export const action = true;");
    write("core/watch.ts", "export const watch = true;");
    expect(inspectOpenCore(root, config).findings).toEqual([]);
    write("core/watch.ts", source);
    const target = source.includes("/index.js") ? "ee/action/index.ts" : "ee/action.ts";
    expect(inspectOpenCore(root, config).findings).toEqual([
      `Forbidden open import: core/watch.ts -> ${target} (defend)`,
    ]);
  });

  it("fails on a computed load and on a generated module importing vendor code", () => {
    const { config, root, write } = scratch();
    write("core/watch.ts", "const target = './other.js'; void import(target);");
    write("generated/summary.ts", 'export * from "../vendor/summary.js";');
    write("vendor/summary.ts", "export const summary = '';");
    expect(inspectOpenCore(root, config).findings).toEqual([
      "Forbidden generated import: generated/summary.ts -> vendor/summary.ts (vendor)",
      'Unreviewed computed module load: core/watch.ts ["import(target)"]',
    ]);
  });

  it("pins existing seam targets and fails when a target changes", () => {
    const { config, root, write } = scratch();
    const path = "core/watch.ts";
    const withSeam = {
      ...config,
      seams: { [path]: { reason: "Shared entry point needs an extension interface.", targets: ["ee/old.ts"] } },
    };
    write("ee/old.ts", "export const old = true;");
    write("ee/new.ts", "export const newer = true;");
    write(path, 'export * from "../ee/old.js";');
    expect(inspectOpenCore(root, withSeam)).toMatchObject({ findings: [], held: { [path]: ["ee/old.ts"] } });
    write(path, 'export * from "../ee/new.js";');
    expect(inspectOpenCore(root, withSeam).findings).toEqual([
      "Forbidden open import: core/watch.ts -> ee/new.ts (defend)",
      "Stale import seam: core/watch.ts -> ee/old.ts",
    ]);
  });
});

describe("open-core statements", () => {
  const vendor = JSON.parse(read("data/vendor-statements.json")) as Parameters<typeof statementFindings>[1];
  const site = JSON.parse(read("data/site/vendor.json")) as Parameters<typeof statementFindings>[2];
  const security = read("SECURITY.md");

  it("agrees with the vendor statements, site facts and security policy", () => {
    expect(statementFindings(manifest, vendor, site, security)).toEqual([]);
  });

  it("fails separately when a statement or its site projection drifts", () => {
    const key = "open_core_spdx_identifier";
    const changed = {
      ...manifest,
      publication: { ...manifest.publication, core: { ...manifest.publication.core, licence: "MIT" } },
    };
    expect(statementFindings(changed, vendor, site, security)).toEqual([
      `Vendor statements differ: ${key}`,
      `Site facts differ: ${key}`,
      "SECURITY.md is missing: MIT",
    ]);
  });

  it("discloses the vendor feed that the core advisory client uses", () => {
    expect(feedSources().map(({ base }) => base)).toEqual(["https://wardensec.ai/feed/"]);
    const { dependency } = manifest.publication.advisory_feed;
    expect(security).toContain(dependency);
    expect(statementFindings(manifest, vendor, site, security.replace(dependency, ""))).toContain(
      `SECURITY.md is missing: ${dependency}`,
    );
  });

  it("labels the private packages with their planned core and commercial boundaries", () => {
    const { core, defend } = manifest.publication;
    for (const path of ["package.json", "setup/package.json"]) {
      const pkg = JSON.parse(read(path));
      expect(pkg.private, path).toBe(true);
      expect(pkg.wardenOpenCore, path).toEqual({
        core: core.licence,
        ...(path === "package.json" ? { [defend.directory]: defend.licence } : {}),
      });
    }
  });

  it("carries the recorded licence choices into both publication grants", () => {
    const { core, defend, licensor, contributions, governing_law, venue } = manifest.publication;
    const coreDraft = read(core.draft);
    const defendDraft = read(defend.draft);
    expect(coreDraft).toContain(core.licence);
    expect(core.future_licence).toBe("Apache-2.0");
    expect(coreDraft).toContain("Apache License, Version 2.0");
    expect(coreDraft).toContain("Grant of Future License");
    expect(core.future_licence_years).toBe(2);
    expect(defendDraft).toContain(`Defend code and documentation designated as commercial in ${defend.directory}`);
    expect(defendDraft).toContain(`${governing_law} law governs these terms.`);
    expect(defendDraft).toContain(venue);
    for (const draft of [coreDraft, defendDraft]) {
      expect(draft).toContain(licensor);
      expect(draft).not.toMatch(/draft|grants no licence/i);
    }
    // The contributions clause is contribution policy, not a licence term: the core grant omits it and
    // CONTRIBUTING carries it, while the commercial terms still state it.
    expect(coreDraft.replaceAll(/\n(?!\n)/g, " ")).not.toContain(contributions);
    expect(defendDraft.replaceAll(/\n(?!\n)/g, " ")).toContain(contributions);
    expect(read("CONTRIBUTING.md").replaceAll(/\n(?!\n)/g, " ")).toContain(
      "Outside contributions require a signed agreement allowing relicensing.",
    );
  });
});
