import * as nodeCrypto from "node:crypto";
import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import vm from "node:vm";
import { afterAll, describe, expect, it } from "vitest";
import * as canonDirect from "../../src/authority/kernel/canon.js";
import { sha256 as sha256Direct } from "../../src/authority/kernel/intrinsics.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { FIRST_MODULE, HOST_GLOBALS, KERNEL_FILE, kernelSources, linkKernel, main, nodeOnlyReads } from "./link.js";

// (the Witness updater). authority-kernel.js is linked here, not bundled: one script, the compiler's emitted kernel
// modules joined by a link table, evaluable in a vm context that holds nothing but what the host record supplies.

const temp = makeTempDir("warden-link-");
afterAll(() => rmSync(temp, { recursive: true, force: true }));

type Kernel = Readonly<Record<string, Record<string, unknown>>>;

function evaluate(text: string): { kernel: Kernel; context: vm.Context } {
  const context = vm.createContext({});
  const fn = vm.runInContext(text, context, { filename: KERNEL_FILE }) as (host: unknown) => Kernel;
  const kernel = fn({ modules: { "node:crypto": nodeCrypto }, Buffer, TextEncoder, TextDecoder });
  return { kernel, context };
}

describe("the linked kernel", () => {
  const linked = linkKernel();

  it("holds every kernel source and its data, and nothing outside the kernel", () => {
    const sources = kernelSources();
    expect(sources.length).toBeGreaterThan(40);
    for (const s of sources) expect(s).toMatch(/^src\/authority\/kernel\/(?!.*\.test\.ts$)(?!.*__\w+__\/).*\.ts$/);
    for (const s of sources) expect(linked.inputs).toContain(s);
    for (const m of linked.modules) expect(m).toMatch(/^authority\/kernel\/[A-Za-z0-9_/.-]+\.(js|json)$/);
    expect(linked.modules).toContain("authority/kernel/data/floors.json");
  });

  it("is one text for one tree", () => {
    expect(linkKernel().text).toBe(linked.text);
    // Under load this took 21.7 s. Reproducibility needs an independent link of the full kernel.
  }, 70_000);

  it("runs in a bare vm context and computes what the kernel computes in-process", () => {
    const { kernel, context } = evaluate(linked.text);
    expect(Object.isFrozen(kernel)).toBe(true);
    expect(Object.keys(kernel).sort()).toEqual(linked.modules);
    const canon = kernel["authority/kernel/canon.js"] as typeof canonDirect;
    // Values made inside the context, as the Witness updater's would be.
    const value = vm.runInContext('({ b: [1, "x", { z: null }], a: { c: true, "é": "\\u00e9" } })', context);
    const same = { b: [1, "x", { z: null }], a: { c: true, é: "é" } };
    expect(canon.canon(value)).toBe(canonDirect.canon(same));
    const sha = (kernel["authority/kernel/intrinsics.js"] as { sha256: typeof sha256Direct }).sha256;
    expect(Buffer.from(sha(Buffer.from("abc"))).toString("hex")).toBe(
      Buffer.from(sha256Direct(Buffer.from("abc"))).toString("hex"),
    );
    expect(kernel["authority/kernel/data/floors.json"]).toEqual(
      JSON.parse(readFileSync(new URL("../../src/authority/kernel/data/floors.json", import.meta.url), "utf8")),
    );
  });

  it("evaluates the intrinsics before any other kernel module", () => {
    const at = linked.text.indexOf(`out[${JSON.stringify(FIRST_MODULE)}] = load(`);
    expect(at).toBeGreaterThan(-1);
    expect(at).toBeLessThan(linked.text.indexOf("for (const name of Object.keys(DEFS)"));
  });

  it("names no module but node:crypto outside itself, and takes the host's globals by name", () => {
    expect(linked.text).not.toMatch(/require\("(?!\.{1,2}\/|node:crypto")/);
    for (const g of HOST_GLOBALS) expect(linked.text).toContain(`const ${g} = host.${g};`);
    const context = vm.createContext({});
    const fn = vm.runInContext(linked.text, context) as (host: unknown) => unknown;
    expect(() => fn({ modules: {}, Buffer, TextEncoder, TextDecoder })).toThrow(/supplies no node:crypto/);
  });

  it("is written by its command", () => {
    const out = join(temp, KERNEL_FILE);
    const lines: string[] = [];
    expect(main(["--out", out], (s) => lines.push(s))).toBe(0);
    expect(readFileSync(out, "utf8")).toBe(linked.text);
    expect(lines.join("")).toMatch(/^authority-kernel\.js: \d+ bytes, \d+ modules\n$/);
    expect(() => main([], () => undefined)).toThrow(/usage/);
    // Under load this took 29.7 s. The command links and writes the full kernel.
  }, 90_000);
});

describe("a read only a Node process has", () => {
  it("is found as a reference, not as a property name, a key or a local binding", () => {
    expect(nodeOnlyReads("a.js", "const t = setTimeout(() => 1, 1); process.exit(1);")).toEqual([
      "process",
      "setTimeout",
    ]);
    expect(nodeOnlyReads("a.js", "const o = { process: 1, console() {} }; o.process; o.console;")).toEqual([]);
    expect(nodeOnlyReads("a.js", "function f(URL) { return URL; }")).toEqual([]);
    expect(nodeOnlyReads("a.js", "const x = { globalThis };")).toEqual(["globalThis"]);
  });
});
