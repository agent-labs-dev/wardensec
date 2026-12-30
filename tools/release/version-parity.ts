import { readFileSync } from "node:fs";
import { join } from "node:path";

/** Every place a release's version is written, held to the release name before a production build starts. */
export function versionFaults(release: string, root: string): string[] {
  const want = release.replace(/^v/, "");
  const text = (path: string) => readFileSync(join(root, path), "utf8");
  const json = (path: string) =>
    JSON.parse(text(path)) as { version?: string; packages?: Record<string, { version?: string }> };
  const chart = text("charts/wardensec/Chart.yaml");
  const line = (key: string) => new RegExp(`^${key}: "?([^"\\s]+)"?\\s*$`, "m").exec(chart)?.[1];
  const found: [string, string | undefined, string][] = [];
  for (const dir of ["", "setup/"]) {
    const lock = json(`${dir}package-lock.json`);
    found.push(
      [`${dir}package.json`, json(`${dir}package.json`).version, want],
      [`${dir}package-lock.json`, lock.version, want],
      [`${dir}package-lock.json root`, lock.packages?.[""]?.version, want],
    );
  }
  found.push(
    ["Chart.yaml version", line("version"), want],
    ["Chart.yaml appVersion", line("appVersion"), release],
    // npm-pack.ts fills this one in; a number written here would be published by hand.
    ["launcher/npm/package.json", json("launcher/npm/package.json").version, "0.0.0-dev"],
  );
  return found
    .filter(([, have, need]) => have !== need)
    .map(([at, have, need]) => `${at} is ${have ?? "missing"}, expected ${need}`);
}
