import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type Vector, vectorBytes } from "./__fixtures__/vectors.js";
import * as standalone from "./wdproof-verify.mjs";

// The stand-alone verifier as a reader meets it: one file that imports nothing, the command's exit codes and what it
// prints (what it checked, and the online checks it did not make, every time), the browser's path when a platform
// lacks an algorithm, and the product verifier kept apart from src/verifier.

const SOURCE = readFileSync(new URL("./wdproof-verify.mjs", import.meta.url), "utf8");
const VECTORS = new URL("./__fixtures__/wdproof-vectors.v2.json", import.meta.url);
const vectors = (JSON.parse(readFileSync(VECTORS, "utf8")) as { vectors: Vector[] }).vectors;
const first = (pred: (v: Vector) => boolean): Vector => vectors.find(pred) as Vector;
const valid = first((v) => v.expect.ok);
const files = new Map<string, Uint8Array>([
  ["valid.wdproof", vectorBytes(valid)],
  ["scratch.wdproof", vectorBytes(first((v) => !v.expect.ok && v.expect.code === "scratch"))],
]);
const read = (p: string): Uint8Array => {
  const b = files.get(p);
  if (b === undefined) throw new Error("no such file");
  return b;
};
const AT = Date.parse(valid.at);

describe("the stand-alone verifier file", () => {
  it("imports nothing and names no module but Node's own file, URL, path and module lookups, reached only from the command", () => {
    expect(SOURCE).not.toMatch(/^\s*import\s/m);
    expect(SOURCE).not.toMatch(/\bimport\s*\(/);
    expect(SOURCE).not.toMatch(/\brequire\s*\(/);
    expect([...SOURCE.matchAll(/getBuiltinModule\("([^"]+)"\)/g)].map((m) => m[1])).toEqual([
      "node:fs",
      "node:url",
      "node:path",
      "node:module",
    ]);
    // The module built-in only looks a name up: nothing it could load is called.
    expect(SOURCE.match(/createRequire\S*/g)).toEqual([
      "createRequire",
      "createRequire(import.meta.url).resolve(file);",
    ]);
    // Nothing reaches the network or a clock: the instant is the caller's.
    expect(SOURCE).not.toMatch(/\bfetch\s*\(|XMLHttpRequest|WebSocket|new Date\(\)/);
    const clock = SOURCE.split("\n").filter((l) => l.includes("Date.now()") && !l.trim().startsWith("//"));
    expect(clock.length).toBe(1);
    expect(clock[0]).toContain("runCommand(");
  });

  it("verifies with the WebCrypto it is handed, as a browser page would call it", async () => {
    const v = await standalone.verifyWdproof(vectorBytes(valid), AT, globalThis.crypto.subtle);
    expect(v).toMatchObject({ ok: false, outcome: "partial" });
  });

  it("says a browser cannot check an algorithm it lacks, rather than calling the file bad", async () => {
    const subtle = globalThis.crypto.subtle;
    const lacking = {
      digest: subtle.digest.bind(subtle),
      verify: subtle.verify.bind(subtle),
      importKey: () => Promise.reject(Object.assign(new Error("no"), { name: "NotSupportedError" })),
    };
    const v = await standalone.verifyWdproof(vectorBytes(valid), AT, lacking);
    expect(v.outcome === "partial" ? "partial" : [v.code, v.record]).toEqual(["cannot_check_here", "order"]);
  });
});

describe("the command", () => {
  it("prints what it checked, the online checks it did not make, and the words; exit 3", async () => {
    const r = await standalone.runCommand(["valid.wdproof", "--at", valid.at], read, 0);
    expect(r.code).toBe(3);
    const lines = r.out.split("\n");
    expect(lines[0]).toBe("Signatures valid, release not checked.");
    expect(lines).toContain(
      "Online and optional, so this verifier does not check them (check them yourself, or on the Proof's page):",
    );
    expect(r.out).toContain("Not checked offline: that release 0.4.0-alpha.4 is in Warden's signed release index.");
    expect(r.out).toMatch(
      /Not checked offline: that the DNS TXT record _wardensec-proof\.example\.com reads "v=wdp2; key=[0-9a-f]{64}"\./,
    );
    expect(r.out).toContain("Not checked offline: that the Proof has not been withdrawn from Warden's Proof log.");
    expect(r.out).toContain(
      "  Stolen-key swarm test run v1 · 2026-10-06 · the statement names example.com, not checked against its DNS record",
    );
    expect(r.out).not.toContain("Warden Proof ·");
  });

  it("never reports success: without the release index no result is ok, and signatures alone are partial", async () => {
    // The negative case for the public boolean: a reader checking `ok` must never see success for signatures alone.
    expect(SOURCE).not.toMatch(/\bok:\s*true\b|outcome:\s*"verified"/);
    for (const v of vectors) {
      const s = await standalone.verifyWdproof(vectorBytes(v), Date.parse(v.at));
      expect([v.name, s.ok, s.outcome]).toEqual([v.name, false, v.expect.ok ? "partial" : "not_verified"]);
    }
    const r = await standalone.runCommand(["valid.wdproof"], read, AT);
    expect([r.code, r.out.split("\n")[0]]).toEqual([3, "Signatures valid, release not checked."]);
  });

  it("says a rehearsal file plainly; exit 1", async () => {
    const r = await standalone.runCommand(["scratch.wdproof", "--at", valid.at], read, 0);
    expect(r.code).toBe(1);
    expect(r.out.split("\n")[0]).toBe(
      "Not verified: The statement says it is a rehearsal under shortened test timing: it is not a Proof and may never be published. [scratch]",
    );
  });

  it("gives JSON with --json, judges at the clock it is given, and exits 2 on misuse", async () => {
    const j = await standalone.runCommand(["valid.wdproof", "--json"], read, AT);
    expect(j.code).toBe(3);
    expect(JSON.parse(j.out)).toMatchObject({ ok: false, outcome: "partial" });
    expect(j.out).not.toMatch(/"ok":true|"outcome":"verified"/);
    const late = await standalone.runCommand(["valid.wdproof"], read, Date.parse("2027-06-01T00:00:00Z"));
    expect([late.code, late.out.split("\n")[0]]).toEqual([
      1,
      "Not verified: The Proof expired before the time it was checked at. [expired]",
    ]);
    for (const args of [[], ["a", "b"], ["--at", "2026-01-01"], ["valid.wdproof", "--at", "yesterday"], ["--json"]])
      expect((await standalone.runCommand(args, read, AT)).code).toBe(2);
    expect(await standalone.runCommand(["missing.wdproof"], read, AT)).toEqual({
      code: 2,
      out: "cannot read the file",
    });
  });
});

describe("the product verifier", () => {
  it("is kept apart from src/verifier: neither imports the other", () => {
    const here = new URL("./", import.meta.url);
    for (const name of readdirSync(here).filter((n) => /\.(?:ts|mjs)$/.test(n))) {
      const text = readFileSync(new URL(name, here), "utf8");
      expect([name, /from\s+"[^"]*\/verifier\//.test(text)]).toEqual([name, false]);
    }
    const walk = (dir: URL): string[] =>
      readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
        e.isDirectory()
          ? walk(new URL(`${e.name}/`, dir))
          : e.name.endsWith(".ts")
            ? [new URL(e.name, dir).pathname]
            : [],
      );
    for (const f of walk(new URL("../../verifier/", import.meta.url)))
      expect([f, /proof\/wdp2|proof\/drill/.test(readFileSync(f, "utf8"))]).toEqual([f, false]);
  });
});
