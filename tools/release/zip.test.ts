import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { zipEntry, zipNames } from "../zip.js";
import {
  emitClosure,
  lambdaShim,
  readStoredZip,
  storedZip,
  TrustPathError,
  trustPathZip,
  validZipName,
} from "./zip.js";

// A trust-path zip is the compiler's emitted closure of its entry, stored with a fixed order, fixed times and fixed
// modes, so its bytes are a function of the compiler's output alone.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const temp = makeTempDir("warden-trustzip-");
afterAll(() => rmSync(temp, { recursive: true, force: true }));

/** A repository of its own: the real tsconfig.json and the given sources. */
function fixtureRoot(name: string, files: Record<string, string>): string {
  const root = join(temp, name);
  mkdirSync(root, { recursive: true });
  copyFileSync(join(ROOT, "tsconfig.json"), join(root, "tsconfig.json"));
  copyFileSync(join(ROOT, "tsconfig.build.json"), join(root, "tsconfig.build.json"));
  writeFileSync(join(root, "package.json"), '{"type":"module"}\n');
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const f = (name: string, text: string) => ({ name, data: Buffer.from(text, "utf8") });

describe("the stored zip", () => {
  const files = [f("b/z.js", "z"), f("a.js", "export const a = 1;\n"), f("b/a.json", "{}\n"), f("B.js", "upper")];

  it("gives one set of bytes for one set of files, whatever order they arrive in", () => {
    const a = storedZip(files);
    expect(storedZip([...files].reverse()).equals(a)).toBe(true);
    expect(zipNames(a)).toEqual(["B.js", "a.js", "b/a.json", "b/z.js"]);
  });

  it("stores every entry verbatim, dated 1980-01-01, mode 0644, with no extra field or comment", () => {
    const a = storedZip(files);
    const end = a.length - 22;
    expect(a.readUInt32LE(end)).toBe(0x06054b50);
    let at = a.readUInt32LE(end + 16);
    for (let i = 0; i < files.length; i++) {
      expect(a.readUInt32LE(at)).toBe(0x02014b50);
      expect(a.readUInt16LE(at + 4)).toBe(0x031e);
      expect(a.readUInt16LE(at + 10)).toBe(0);
      expect(a.readUInt16LE(at + 12)).toBe(0);
      expect(a.readUInt16LE(at + 14)).toBe(0x0021);
      expect(a.readUInt32LE(at + 20)).toBe(a.readUInt32LE(at + 24));
      expect(a.readUInt16LE(at + 30) + a.readUInt16LE(at + 32)).toBe(0);
      expect(a.readUInt32LE(at + 38) >>> 16).toBe(0o100644);
      at += 46 + a.readUInt16LE(at + 28);
    }
    expect(a.includes(Buffer.from("export const a = 1;\n"))).toBe(true);
    expect(zipEntry(a, "a.js").toString("utf8")).toBe("export const a = 1;\n");
    expect(readStoredZip(a).map((e) => [e.name, e.data.toString("utf8")])).toEqual([
      ["B.js", "upper"],
      ["a.js", "export const a = 1;\n"],
      ["b/a.json", "{}\n"],
      ["b/z.js", "z"],
    ]);
  });

  it("refuses a name that is absolute, climbs, is empty, names a directory, or comes twice", () => {
    for (const bad of ["", "/a.js", "../a.js", "a/../b.js", "./a.js", "a/./b.js", "a//b.js", "a/", "a\\b.js", ".a"]) {
      expect(validZipName(bad), bad).toBe(false);
      expect(() => storedZip([f(bad, "x")]), bad).toThrow(TrustPathError);
    }
    expect(() => storedZip([f("a.js", "1"), f("a.js", "2")])).toThrow(/twice/);
  });

  it("refuses to read back a zip it would not have written", () => {
    const a = storedZip([f("a.js", "abc")]);
    const flipped = Buffer.from(a);
    flipped[30 + "a.js".length] = "x".charCodeAt(0);
    expect(() => readStoredZip(flipped)).toThrow(/CRC/);
    const deflated = Buffer.from(a);
    deflated.writeUInt16LE(8, a.readUInt32LE(a.length - 6) + 10);
    expect(() => readStoredZip(deflated)).toThrow(/not stored/);
    expect(() => readStoredZip(Buffer.concat([a, Buffer.from("trailer")]))).toThrow(TrustPathError);
  });
});

describe("the emitted closure", () => {
  const root = fixtureRoot("closure", {
    "src/app/main.ts": [
      'import "./first.js";',
      'import { createHash } from "node:crypto";',
      'import type { Shape } from "./types.js";',
      'import data from "./data.json" with { type: "json" };',
      'import { dep } from "./dep.js";',
      "export async function handler(): Promise<string> {",
      "  const s: Shape = { n: dep() + data.n };",
      '  return createHash("sha256").update(String(s.n)).digest("hex");',
      "}",
      "",
    ].join("\n"),
    "src/app/first.ts": "export const first = 1;\n",
    "src/app/dep.ts": 'export { dep } from "../lib/dep.js";\n',
    "src/lib/dep.ts": "export function dep(): number {\n  return 2;\n}\n",
    "src/app/types.ts": 'import "../never/loaded.js";\nexport interface Shape {\n  n: number;\n}\n',
    "src/never/loaded.ts": "export const never = 1;\n",
    "src/app/data.json": '{"n":   3}\n',
  });

  it("holds what the entry's emitted code imports at run time and nothing reached through import type", () => {
    const emit = emitClosure(["src/app/main.ts"], root);
    expect(emit.files.map((x) => x.name)).toEqual([
      "app/data.json",
      "app/dep.js",
      "app/first.js",
      "app/main.js",
      "lib/dep.js",
    ]);
    expect(emit.inputs).toEqual([
      "src/app/data.json",
      "src/app/dep.ts",
      "src/app/first.ts",
      "src/app/main.ts",
      "src/lib/dep.ts",
    ]);
    expect(emit.builtins).toEqual(["node:crypto"]);
    const main = emit.files.find((x) => x.name === "app/main.js")?.data.toString("utf8") ?? "";
    expect(main).not.toMatch(/sourceMappingURL|Shape/);
    expect(main).toContain('import data from "./data.json" with { type: "json" };');
  });

  it("gives the same bytes on a second emit", () => {
    expect(
      trustPathZip("src/app/main.ts", "handler", root).archive.equals(
        trustPathZip("src/app/main.ts", "handler", root).archive,
      ),
    ).toBe(true);
  });

  it("runs under Node from a directory holding nothing but the zip's files", () => {
    const built = trustPathZip("src/app/main.ts", "handler", root);
    expect(built.files).toEqual([
      "app/data.json",
      "app/dep.js",
      "app/first.js",
      "app/main.js",
      "index.js",
      "lib/dep.js",
      "package.json",
    ]);
    const dir = join(temp, "run");
    for (const e of readStoredZip(built.archive)) {
      mkdirSync(dirname(join(dir, e.name)), { recursive: true });
      writeFileSync(join(dir, e.name), e.data);
    }
    const r = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", 'const m = await import("./index.js"); process.stdout.write(await m.handler());'],
      { cwd: dir, env: { PATH: process.env.PATH ?? "" }, encoding: "utf8" },
    );
    expect(r.stderr).toBe("");
    expect(r.stdout).toMatch(/^[0-9a-f]{64}$/);
  });

  it("adds an index.js that re-exports the handler and a package.json that makes the tree ES modules", () => {
    expect(lambdaShim("notary/handler.js", "handler").map((x) => [x.name, x.data.toString("utf8")])).toEqual([
      ["index.js", 'export { handler } from "./notary/handler.js";\n'],
      ["package.json", '{"type":"module"}\n'],
    ]);
    expect(() => lambdaShim("../x.js", "handler")).toThrow(TrustPathError);
    expect(() => lambdaShim("x.js", "a-b")).toThrow(TrustPathError);
    // One entry, two functions: both exports, and never an empty or repeated list.
    expect(lambdaShim("verifier/main.js", ["handler", "intake"])[0]?.data.toString("utf8")).toBe(
      'export { handler, intake } from "./verifier/main.js";\n',
    );
    expect(() => lambdaShim("x.js", [])).toThrow(TrustPathError);
    expect(() => lambdaShim("x.js", ["handler", "handler"])).toThrow(TrustPathError);
    expect(() => lambdaShim("x.js", ["handler", "a-b"])).toThrow(TrustPathError);
  });
});
