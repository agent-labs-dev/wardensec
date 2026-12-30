import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { ROOT } from "../launcher.js";
import { versionFaults } from "./version-parity.js";

const pkg = (version: string) => `${JSON.stringify({ name: "x", version }, null, 2)}\n`;
const lock = (version: string, root = version) =>
  `${JSON.stringify({ name: "x", version, packages: { "": { name: "x", version: root }, "node_modules/y": { version: "9.9.9" } } }, null, 2)}\n`;
const chart = (version: string, appVersion: string) =>
  `apiVersion: v2\nname: wardensec\nversion: ${version}\nappVersion: ${appVersion}\nkubeVersion: ">=1.32.0-0"\n`;

const MATCHING: Readonly<Record<string, string>> = {
  "package.json": pkg("1.2.3"),
  "package-lock.json": lock("1.2.3"),
  "setup/package.json": pkg("1.2.3"),
  "setup/package-lock.json": lock("1.2.3"),
  "charts/wardensec/Chart.yaml": chart("1.2.3", "v1.2.3"),
  "launcher/npm/package.json": pkg("0.0.0-dev"),
};

function tree(change: Readonly<Record<string, string>> = {}): string {
  const root = makeTempDir("wd-version-parity-");
  for (const [path, text] of Object.entries({ ...MATCHING, ...change })) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

describe("the version a release is built as", () => {
  it("is accepted when every file names it, quoted or not", () => {
    expect(versionFaults("v1.2.3", tree())).toEqual([]);
    const quoted = { "charts/wardensec/Chart.yaml": chart('"1.2.3"', '"v1.2.3"') };
    expect(versionFaults("v1.2.3", tree(quoted))).toEqual([]);
  });

  it.each<[string, string, string]>([
    ["package.json", pkg("1.2.2"), "package.json is 1.2.2, expected 1.2.3"],
    ["package-lock.json", lock("1.2.2", "1.2.3"), "package-lock.json is 1.2.2, expected 1.2.3"],
    ["package-lock.json", lock("1.2.3", "1.2.2"), "package-lock.json root is 1.2.2, expected 1.2.3"],
    ["setup/package.json", pkg("1.2.2"), "setup/package.json is 1.2.2, expected 1.2.3"],
    ["setup/package-lock.json", lock("1.2.2", "1.2.3"), "setup/package-lock.json is 1.2.2, expected 1.2.3"],
    ["setup/package-lock.json", lock("1.2.3", "1.2.2"), "setup/package-lock.json root is 1.2.2, expected 1.2.3"],
    ["charts/wardensec/Chart.yaml", chart("1.2.2", "v1.2.3"), "Chart.yaml version is 1.2.2, expected 1.2.3"],
    ["charts/wardensec/Chart.yaml", chart("1.2.3", "v1.2.2"), "Chart.yaml appVersion is v1.2.2, expected v1.2.3"],
    ["charts/wardensec/Chart.yaml", chart("1.2.3", "1.2.3"), "Chart.yaml appVersion is 1.2.3, expected v1.2.3"],
    ["launcher/npm/package.json", pkg("1.2.3"), "launcher/npm/package.json is 1.2.3, expected 0.0.0-dev"],
    ["package.json", "{}", "package.json is missing, expected 1.2.3"],
  ])("names %s alone when only it differs: %#", (path, text, fault) => {
    expect(versionFaults("v1.2.3", tree({ [path]: text }))).toEqual([fault]);
  });

  it("is one version across this repository", () => {
    const { version } = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { version: string };
    expect(versionFaults(`v${version}`, ROOT)).toEqual([]);
  });
});
