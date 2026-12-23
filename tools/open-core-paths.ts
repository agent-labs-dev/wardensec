import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

// Assembly and the source inspector use the same longest matching path, without loading the compiler at signing time.
export const ROOT = fileURLToPath(new URL("..", import.meta.url));
type PathSet = "open" | "defend" | "vendor" | "generated";
type Seam = { reason: string; targets: string[] };

export interface OpenCore {
  schema: number;
  publication: {
    source: string;
    npm?: { repository: string; licence_sha256: string };
    core: { licence: string; future_licence: string; future_licence_years: number; draft: string };
    defend: { directory: string; licence: string; draft: string };
    licensor: string;
    governing_law: string;
    venue: string;
    contributions: string;
    early_access: string;
    advisory_feed: { client: string; operator: string; dependency: string };
  };
  paths: Record<PathSet, string[]>;
  export?: {
    repository: string;
    exclude: string[];
  };
  shared_assets: Record<string, string>;
  seams: Record<string, Seam>;
  computed_loads: Record<string, { expressions: string[]; reason: string }>;
}

export function openCore(root = ROOT): OpenCore {
  return JSON.parse(readFileSync(join(root, "tools/open-core.json"), "utf8")) as OpenCore;
}

// Missing vendor files alone must never turn a private checkout into a public snapshot.
export function isPublicSnapshot(root = ROOT): boolean {
  const { core, defend } = openCore(root).publication;
  return core.draft === "LICENSE" && defend.draft === "LICENSE-EE";
}

export function publicLinks(repo: string, directory?: string) {
  const url = `https://github.com/${repo}`;
  return {
    homepage: "https://wardensec.ai",
    repository: { type: "git", url: `git+${url}.git`, ...(directory ? { directory } : {}) },
    bugs: { url: `${url}/issues` },
  };
}

export const pathSets: Record<PathSet, "open" | "commercial" | "generated"> = {
  open: "open",
  defend: "commercial",
  vendor: "commercial",
  generated: "generated",
};

export function pathRule(manifest: OpenCore, path: string): PathSet | undefined {
  let best: { length: number; set: PathSet } | undefined;
  for (const set of Object.keys(pathSets) as PathSet[]) {
    for (const rule of manifest.paths[set]) {
      const matches = rule.endsWith("/") ? path.startsWith(rule) : path === rule;
      if (matches && (!best || rule.length > best.length)) best = { length: rule.length, set };
    }
  }
  return best?.set;
}
