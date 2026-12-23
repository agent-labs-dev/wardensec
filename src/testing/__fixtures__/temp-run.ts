import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import type { TestProject } from "vitest/node";
import { VERIFIED_DRAFT_CASES } from "../../signer/__fixtures__/draft-runtime-cases.js";
import { createTempRoot, removeTempRoot, TEMP_ROOT_ENV } from "./temp.js";

export default function setup(project: TestProject) {
  const root = createTempRoot();
  const previous = process.env[TEMP_ROOT_ENV];
  process.env[TEMP_ROOT_ENV] = root;
  // The runner owns cleanup, even if a worker fails before it can run hooks.
  return () => {
    if (previous === undefined) delete process.env[TEMP_ROOT_ENV];
    else process.env[TEMP_ROOT_ENV] = previous;
    try {
      const walks = new Set<string>();
      const cases = new Set<string>();
      const caseKey = (suite: string, title: string, kind: string): string => JSON.stringify([suite, title, kind]);
      for (const entry of readdirSync(root)) {
        if (!/^authority-walk-\d+\.jsonl$/.test(entry)) continue;
        for (const line of readFileSync(join(root, entry), "utf8").split("\n")) {
          if (line === "") continue;
          const walk = JSON.parse(line) as { suite: string; test: string; kind: string };
          walks.add(line);
          cases.add(caseKey(walk.suite, walk.test, walk.kind));
        }
      }
      if (walks.size > 0) process.stdout.write(`Authority draft round trips registered at runtime: ${walks.size}.\n`);
      const selectedSuites = new Set(
        project.vitest.state.getFiles().map((file) => relative(process.cwd(), file.filepath)),
      );
      const filter = project.config.testNamePattern;
      const missing = VERIFIED_DRAFT_CASES.filter(
        ({ suite, title, kind }) =>
          selectedSuites.has(suite) &&
          (filter === undefined || filter.test(title)) &&
          !cases.has(caseKey(suite, title, kind)),
      );
      if (missing.length > 0)
        throw new Error(
          missing
            .map(({ suite, title, kind }) => `${suite}: ${title} (${kind}) did not register a signed, folded draft`)
            .join("\n"),
        );
    } finally {
      removeTempRoot(root);
    }
  };
}
