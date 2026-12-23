import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { launcherRunShell } from "../../tools/setup-cmd.js";
import { shellRefusalSites, tsRefusalSites } from "./__fixtures__/refusal-sites.js";
import { PREFLIGHT_SENTENCES } from "./preflight.js";
import { SETUP_REFUSAL_STAGES, SETUP_REFUSALS, type SetupRefusalStage } from "./refusal.js";

const root = new URL("../../", import.meta.url);

function setupSources(dir: URL): URL[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name.startsWith("__")) return [];
    if (entry.isDirectory()) return setupSources(new URL(`${entry.name}/`, dir));
    return entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts") ? [new URL(entry.name, dir)] : [];
  });
}

function sourceStages(fixture?: { file: string; source: string }): string[] {
  const launcher = new URL("launcher/warden", root);
  const sites = fixture ? [new URL(fixture.file, root)] : [launcher, ...setupSources(new URL("src/setup/", root))];
  const pairs = new Set<string>();
  const marker = /@refusal ([A-Z][A-Z0-9_]+) ([A-Z]+(?:,[A-Z]+)*)/g;
  const sources = sites.map((url) => ({
    file: url.pathname.slice(root.pathname.length),
    source: fixture?.source ?? readFileSync(url, "utf8"),
  }));
  // The generated run line is shipped inside the launcher: walk it as launcher shell too, so a refusal
  // the generator emits is counted like one the template prints.
  if (fixture === undefined) sources.push({ file: "launcher/warden", source: launcherRunShell() });

  // No @refusal comment annotations remain in TypeScript setup sources: every site routes through src/setup/refusal.ts.
  for (const { file, source } of sources) {
    if (file.endsWith(".ts") && /\/\* @refusal [^*]*\*\//.test(source)) {
      throw new Error(`${file}: leftover @refusal comment; route through src/setup/refusal.ts`);
    }
    if (file === "launcher/warden") {
      for (const [comment] of source.matchAll(/(?:^[ \t]*|[ \t])# @refusal [^\n]*/gm)) {
        for (const [, id, stages] of comment.matchAll(marker)) {
          for (const stage of stages?.split(",") ?? []) {
            const label = SETUP_REFUSAL_STAGES[stage as SetupRefusalStage];
            expect(label, `${file}: ${id} ${stage}`).toBeDefined();
            pairs.add(`${id} ${label}`);
          }
        }
      }
    }
  }

  const shellSites = sources
    .filter(({ file }) => file === "launcher/warden")
    .flatMap(({ file, source }) => shellRefusalSites(source, file));
  const tsSites = tsRefusalSites(sources.filter(({ file }) => file.endsWith(".ts")));

  const mismatches: string[] = [];
  for (const site of shellSites) {
    const declared = [...new Set([...site.note.matchAll(marker)].map((match) => match[1]))].sort();
    if (!site.codes || JSON.stringify(site.codes) !== JSON.stringify(declared)) {
      mismatches.push(
        `${site.at}: ${site.codes?.join(", ") ?? "unprovable code"}; marked ${declared.join(", ") || "(none)"}`,
      );
    }
  }
  for (const site of tsSites) {
    if (!site.routed) {
      mismatches.push(
        `${site.at}: unrouted refusal (${site.codes?.join(", ") ?? "unknown"}); route through src/setup/refusal.ts`,
      );
      continue;
    }
    if (!site.codes || site.codes.length === 0) {
      mismatches.push(`${site.at}: unprovable refusal code passed to setup refusal helper`);
      continue;
    }
    if (!site.stages || site.stages.length === 0) {
      mismatches.push(`${site.at}: unprovable refusal stage passed to setup refusal helper`);
      continue;
    }
    for (const id of site.codes) {
      for (const stage of site.stages) {
        const label = SETUP_REFUSAL_STAGES[stage as SetupRefusalStage];
        if (!label) {
          mismatches.push(`${site.at}: unknown stage ${stage} for ${id}`);
        } else {
          pairs.add(`${id} ${label}`);
        }
      }
    }
  }
  if (mismatches.length) throw new Error(mismatches.join("\n"));
  if (!fixture) {
    const total = shellSites.length + tsSites.length;
    const routed = shellSites.filter((s) => s.routed).length + tsSites.filter((s) => s.routed).length;
    process.stdout.write(
      `refusal sites routed through one helper ${routed} of ${total} (ts ${tsSites.length}, shell ${shellSites.length})\n`,
    );
  }
  return [...pairs].sort();
}

describe("setup refusal stages", () => {
  it.each([
    {
      label: "variable-selected uninstall fallback without a marker",
      file: "launcher/warden",
      source: [
        "wd_own_release() {",
        '  case "$1:$#" in none:3) wd_why="RELEASE_TOO_YOUNG $2 is installable from $3, and" ;; *) wd_why="RELEASE_PUBLICATION_UNPROVEN could not confirm publication" ;; esac',
        '  wd_die "${wd_why%% *}" "${wd_why#* }"',
        "}",
      ].join("\n"),
      line: 3,
    },
    {
      label: "shell variable with an incomplete marker",
      file: "launcher/warden",
      source:
        'wd_sample() {\n  case "$1" in young) why=RELEASE_TOO_YOUNG ;; *) why=RELEASE_PUBLICATION_UNPROVEN ;; esac\n  wd_die "$why" "cannot proceed" # @refusal RELEASE_TOO_YOUNG LOCAL\n}',
      line: 3,
    },
    {
      label: "TypeScript literal raise bypassing the refusal helper",
      file: "src/setup/fixture.ts",
      source: 'declare const stop: (code: string) => void;\nstop("RELEASE_TOO_YOUNG");',
      line: 2,
    },
    {
      label: "TypeScript raw formatted refusal string bypassing the refusal helper",
      file: "src/setup/fixture.ts",
      source: 'export const msg = "RELEASE_TOO_YOUNG: wait until the release matures.";',
      line: 1,
    },
    {
      label: "TypeScript code property bypassing the refusal helper",
      file: "src/setup/fixture.ts",
      source: 'export const refused = { code: "BOOTSTRAP_STACK_EXISTS" as const };',
      line: 1,
    },
    {
      label: "TypeScript helper call with an unprovable string variable",
      file: "src/setup/fixture.ts",
      source:
        'declare const raiseSetupRefusal: (code: string, stage: string) => string;\ndeclare const code: string;\nraiseSetupRefusal(code, "LOCAL");',
      line: 3,
    },
  ])("rejects $label at its line", ({ file, source, line }) => {
    expect(() => sourceStages({ file, source })).toThrow(`${file}:${line}`);
  });

  it("matches the source refusal stages and reasons in both directions", () => {
    const rows = readFileSync(new URL("data/setup-refusals.tsv", root), "utf8").trimEnd().split("\n").slice(1);
    const seen = new Set<string>();
    const pairs: string[] = [];
    for (const row of rows) {
      const [id, stage, reason, alternate, extra] = row.split("\t");
      if (id === undefined) throw new Error("Missing refusal code");
      expect(id).toMatch(/^[A-Z][A-Z0-9_]+$/);
      expect(stage).toMatch(/^(stage 1|stage 2|stage 3|after approval)$/);
      expect(reason?.trim(), id).toBeTruthy();
      if (alternate !== undefined) expect(alternate, id).toMatch(/^(stage 1|stage 2|stage 3|after approval): .+$/);
      expect(extra).toBeUndefined();
      expect(seen.has(id), id).toBe(false);
      seen.add(id);
      pairs.push(`${id} ${stage}`);
      if (alternate !== undefined) pairs.push(`${id} ${alternate.split(":")[0]}`);
    }
    // Every refusing PREFLIGHT_SENTENCES id is in data/setup-refusals.tsv.
    const preflightMissing = Object.entries(PREFLIGHT_SENTENCES)
      .filter(([, row]) => row.refuses)
      .map(([id]) => id)
      .filter((id) => !seen.has(id));
    expect(preflightMissing).toEqual([]);

    // SETUP_REFUSALS in src/setup/refusal.ts matches data/setup-refusals.tsv in both directions.
    const tablePairs = Object.entries(SETUP_REFUSALS)
      .flatMap(([id, stages]) => stages.map((s) => `${id} ${SETUP_REFUSAL_STAGES[s]}`))
      .sort();
    expect(tablePairs).toEqual([...pairs].sort());

    // Every routed source site across src/setup/ and launcher/warden matches data/setup-refusals.tsv in both directions.
    expect(sourceStages()).toEqual([...pairs].sort());
  });
});
