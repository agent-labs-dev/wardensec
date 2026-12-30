// biome-ignore lint/style/noRestrictedImports: test only. The launcher and installer grammars run under the real shells; nothing under src/ spawns at run time
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { SHELLS } from "../../launcher/fixture.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { type RootVector, rootVerdict, VECTORS_PATH, vectorsJson } from "./__fixtures__/root-vectors.js";

// Wiring audit 2, E3: one root grammar in three places. The vectors are generated from src/release/root.ts; the
// launcher's wd_root_check gives every verdict parseRoot implies, and so does the website installer's in_root_check
// (its own suite runs the same file, copied byte for byte; this suite runs it too when WARDEN_WEB_DIR names a
// website checkout). The launcher's own words map onto the installer's: `unattested` is a key below the class its root
// requires, and `custody` is a threshold its custodies cannot meet, a malformed root.

const REPO = join(import.meta.dirname, "..", "..");
const VECTORS = JSON.parse(readFileSync(VECTORS_PATH, "utf8")) as RootVector[];
const box = makeTempDir("wd-root-parity-");
afterAll(() => rmSync(box, { recursive: true, force: true }));

/** Runs CHECK (a shell function taking FILE SERIAL) on every vector, from SCRIPT loaded without its last line. */
function verdicts(argv: string[], script: string, check: string, name: string, roots = VECTORS): string[] {
  const lib = join(box, `${name}.sh`);
  writeFileSync(lib, script.replace(/\nmain "\$@"\n$/, "\n"));
  const files = roots.map((v, i) => {
    const f = join(box, `${name}-${i}.txt`);
    writeFileSync(f, v.root, "latin1");
    return f;
  });
  const out = execFileSync(
    argv[0] as string,
    [...argv.slice(1), "-c", `. "$1"; shift; for f in "$@"; do ${check} "$f" 1; done`, "sh", lib, ...files],
    { encoding: "utf8" },
  );
  return out.trim().split("\n");
}

const LAUNCHER_WORDS: Record<string, string> = { unattested: "below", custody: "bad" };
const want = VECTORS.map((v) => `${v.name}: ${v.verdict}`);

describe("the root grammar vectors", () => {
  it("are what the generator makes, each with the verdict parseRoot implies", () => {
    expect(readFileSync(VECTORS_PATH, "utf8")).toBe(vectorsJson());
    for (const v of VECTORS) expect(`${v.name}: ${rootVerdict(v.root)}`).toBe(`${v.name}: ${v.verdict}`);
    // Every vector stays inside what a shell can see: an ok vector is ok, a bad one is bad, for a shape reason.
    expect(new Set(VECTORS.map((v) => v.verdict))).toEqual(new Set(["ok", "bad", "test"]));
    expect(VECTORS.some((v) => v.root.includes(" curator ") && v.root.includes("\nspki ") && v.verdict === "ok")).toBe(
      true,
    );
  });
});

for (const shell of SHELLS) {
  describe(`launcher wd_root_check under ${shell.name}`, () => {
    it("gives the verdict parseRoot implies for every vector", () => {
      const script = readFileSync(join(REPO, "launcher", "warden"), "utf8");
      const got = verdicts(shell.argv, script, "wd_root_check", "launcher").map((w) => LAUNCHER_WORDS[w] ?? w);
      expect(VECTORS.map((v, i) => `${v.name}: ${got[i]}`)).toStrictEqual(want);
    });

    it("gives the verdict parseRoot implies for every shape of reset line", () => {
      const base = VECTORS.find((v) => v.verdict === "ok" && !v.root.includes("\nreset ")) as RootVector;
      const hash = "ab".repeat(32);
      const lines = [
        ...["41", "1", "999999999"].map((n) => `reset ${n} ${hash}`),
        ...["1000000000", "0", "041", "x", "-1", "+1", "1.5", "1e3", "0x1"].map((n) => `reset ${n} ${hash}`),
        ...[hash.toUpperCase(), hash.slice(1), `${hash}a`, "genesis"].map((h) => `reset 41 ${h}`),
        "reset",
        "reset 41",
        `reset ${hash}`,
        `reset 41 ${hash} 7`,
        `reset 41 ${hash}\nreset 42 ${hash}`,
      ];
      const roots = lines.map((name): RootVector => {
        const root = base.root.replace(/end\n$/, `${name}\nend\n`);
        return { name, root, verdict: rootVerdict(root) };
      });
      expect(roots.filter((r) => r.verdict === "ok").map((r) => r.name)).toEqual(lines.slice(0, 3));
      const script = readFileSync(join(REPO, "launcher", "warden"), "utf8");
      expect(verdicts(shell.argv, script, "wd_root_check", "resets", roots)).toEqual(roots.map((r) => r.verdict));
    });
  });
}

const WEB = process.env.WARDEN_WEB_DIR;
const INSTALLER = WEB ? join(WEB, "src", "install", "install.sh") : "";
describe.skipIf(!WEB || !existsSync(INSTALLER))("the website installer's in_root_check", () => {
  it("gives the verdict parseRoot implies for every vector", () => {
    const got = verdicts(["dash"], readFileSync(INSTALLER, "utf8"), "in_root_check", "installer");
    expect(VECTORS.map((v, i) => `${v.name}: ${got[i]}`)).toStrictEqual(want);
  });
});
