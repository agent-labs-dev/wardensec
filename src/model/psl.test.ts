import { copyFileSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import {
  loadPinnedPsl,
  PSL_FILE,
  PSL_PATH_ENV,
  PSL_SECTION_MARKERS,
  PublicSuffixListError,
  parsePsl,
  pslCandidates,
} from "./psl.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const PINNED = join(ROOT, "data", PSL_FILE);
const tmp = makeTempDir("warden-psl-");
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

function synthetic(icann: readonly string[], priv: readonly string[], header = true): string {
  const head = header ? `// VERSION: 2026-01-01_00-00-00_UTC\n// COMMIT: ${"a".repeat(40)}\n\n` : "";
  const [bi, ei, bp, ep] = PSL_SECTION_MARKERS;
  return `${head}${bi}\n${icann.join("\n")}\n${ei}\n\n${bp}\n${priv.join("\n")}\n${ep}\n`;
}

describe("parsePsl", () => {
  const psl = parsePsl(
    synthetic(
      ["com", "uk", "co.uk", "jp", "*.kawasaki.jp", "!city.kawasaki.jp", "*.ck", "!www.ck", "cn", "公司.cn"],
      ["github.io", "*.elb.amazonaws.com", "// a comment", "   ", "cloudfront.net  trailing words are ignored"],
    ),
  );

  it("reads the header and counts rules", () => {
    expect(psl.version).toBe("2026-01-01_00-00-00_UTC");
    expect(psl.commit).toBe("a".repeat(40));
    expect(psl.rules).toBe(13);
  });

  it("applies multi-label suffixes", () => {
    expect(psl.publicSuffix("a.b.example.co.uk")).toBe("co.uk");
    expect(psl.registrableDomain("a.b.example.co.uk")).toBe("example.co.uk");
    expect(psl.isPublicSuffix("co.uk")).toBe(true);
    expect(psl.registrableDomain("co.uk")).toBeNull();
    expect(psl.registrableDomain("x.github.io")).toBe("x.github.io");
    expect(psl.registrableDomain("d111111abcdef8.cloudfront.net")).toBe("d111111abcdef8.cloudfront.net");
  });

  it("applies wildcard rules: every label under the rule is a suffix", () => {
    expect(psl.isPublicSuffix("other.kawasaki.jp")).toBe(true);
    expect(psl.registrableDomain("a.other.kawasaki.jp")).toBe("a.other.kawasaki.jp");
    expect(psl.isPublicSuffix("kawasaki.jp")).toBe(false);
    expect(psl.isPublicSuffix("other.ck")).toBe(true);
    expect(psl.registrableDomain("dev.elb.amazonaws.com")).toBeNull();
    expect(psl.registrableDomain("elb.amazonaws.com")).toBe("amazonaws.com");
  });

  it("applies exception rules: they prevail and lose their leftmost label", () => {
    expect(psl.publicSuffix("city.kawasaki.jp")).toBe("kawasaki.jp");
    expect(psl.registrableDomain("a.city.kawasaki.jp")).toBe("city.kawasaki.jp");
    expect(psl.registrableDomain("www.ck")).toBe("www.ck");
    expect(psl.isPublicSuffix("www.ck")).toBe(false);
  });

  it("uses the default rule for an unlisted suffix, IDN rules in their xn-- form, and ignores case and one trailing dot", () => {
    expect(psl.registrableDomain("a.b.example.invalid")).toBe("example.invalid");
    expect(psl.registrableDomain("shop.xn--55qx5d.cn")).toBe("shop.xn--55qx5d.cn");
    expect(psl.registrableDomain("shop.公司.cn")).toBe("shop.xn--55qx5d.cn");
    expect(psl.registrableDomain("A.Example.CO.UK.")).toBe("example.co.uk");
    expect(psl.publicSuffix("bad..name")).toBeNull();
    expect(psl.registrableDomain("")).toBeNull();
    expect(psl.isPublicSuffix("")).toBe(false);
  });

  it("refuses a list without its header, a truncated list and an unknown rule shape", () => {
    expect(() => parsePsl(synthetic(["com"], [], false))).toThrow(PublicSuffixListError);
    expect(() => parsePsl(synthetic(["com"], [], false))).toThrow(/no VERSION and COMMIT/);
    const whole = synthetic(["com"], ["github.io"]);
    const cut = whole.slice(0, whole.indexOf("// ===END PRIVATE DOMAINS==="));
    expect(() => parsePsl(cut)).toThrow(/incomplete: the line \/\/ ===END PRIVATE DOMAINS=== is missing/);
    expect(() => parsePsl(synthetic(["com", "a.*.com"], []))).toThrow(/not a rule this reader knows/);
    expect(() => parsePsl(synthetic([], []))).toThrow(/no rules/);
  });
});

describe("loadPinnedPsl", () => {
  it("reads the pinned list from src: its header, its rule count and the suffixes Warden's rules depend on", () => {
    const psl = loadPinnedPsl({ env: {} });
    expect(psl.version).toBe("2026-09-08_12-18-37_UTC");
    expect(psl.commit).toBe("3955e3ec29b94c3cca7bd4509c5f14a7c0959e26");
    expect(psl.rules).toBe(10325);
    expect(psl.registrableDomain("console.wardensec.example.co.uk")).toBe("example.co.uk");
    // A Cognito prefix domain is its own site, so its cookies are never same-site with the console.
    expect(psl.registrableDomain("wardensec-dev-3f9a1c2e.auth.eu-central-1.amazoncognito.com")).toBe(
      "wardensec-dev-3f9a1c2e.auth.eu-central-1.amazoncognito.com",
    );
    expect(psl.isPublicSuffix("auth.eu-central-1.amazoncognito.com")).toBe(true);
    // Every load balancer's DNS name is its own site (*.elb.amazonaws.com), so a default name cannot share one with a
    // signing page.
    expect(psl.isPublicSuffix("eu-central-1.elb.amazonaws.com")).toBe(true);
    expect(psl.registrableDomain("internal-x-1.eu-central-1.elb.amazonaws.com")).toBe(
      "internal-x-1.eu-central-1.elb.amazonaws.com",
    );
    expect(psl.registrableDomain("d111111abcdef8.cloudfront.net")).toBe("d111111abcdef8.cloudfront.net");
    expect(psl.registrableDomain("a.city.kawasaki.jp")).toBe("city.kawasaki.jp");
    expect(psl.isPublicSuffix("shop.kawasaki.jp")).toBe(true);
  });

  it("reads a dist copy beside the compiled module, and a Lambda copy named by WARDEN_PSL_PATH", () => {
    const dist = join(tmp, "dist");
    mkdirSync(join(dist, "data"), { recursive: true });
    copyFileSync(PINNED, join(dist, "data", PSL_FILE));
    const moduleUrl = pathToFileURL(join(dist, "model", "psl.js")).href;
    expect(pslCandidates({ env: {}, moduleUrl })[0]).toBe(join(dist, "data", PSL_FILE));
    expect(loadPinnedPsl({ env: {}, moduleUrl }).rules).toBe(10325);

    const lambda = join(tmp, "lambda");
    mkdirSync(lambda);
    copyFileSync(PINNED, join(lambda, PSL_FILE));
    const env = { [PSL_PATH_ENV]: join(lambda, PSL_FILE) };
    expect(pslCandidates({ env, moduleUrl })).toEqual([join(lambda, PSL_FILE)]);
    expect(loadPinnedPsl({ env, moduleUrl }).version).toBe("2026-09-08_12-18-37_UTC");
  });

  it("throws a clear error for a missing or unparsable list, and never falls back past WARDEN_PSL_PATH", () => {
    const empty = join(tmp, "empty");
    mkdirSync(join(empty, "dist", "model"), { recursive: true });
    const moduleUrl = pathToFileURL(join(empty, "dist", "model", "psl.js")).href;
    expect(() => loadPinnedPsl({ env: {}, moduleUrl })).toThrow(/the pinned Public Suffix List is missing: looked for/);
    // The named file is missing even though the repository copy exists: no silent fallback.
    expect(() => loadPinnedPsl({ env: { [PSL_PATH_ENV]: join(empty, PSL_FILE) } })).toThrow(
      /WARDEN_PSL_PATH names .* which does not exist/,
    );
    const garbage = join(tmp, "garbage.dat");
    writeFileSync(garbage, "not a suffix list\n");
    expect(() => loadPinnedPsl({ env: { [PSL_PATH_ENV]: garbage } })).toThrow(PublicSuffixListError);
    expect(() => loadPinnedPsl({ env: { [PSL_PATH_ENV]: garbage } })).toThrow(/garbage\.dat: .*no VERSION/);
  });
});

describe("the setup image's layout", () => {
  it("finds the list beside the setup entry point, where the Dockerfile puts it", () => {
    const image = join(tmp, "opt", "wardensec");
    mkdirSync(join(image, "setup"), { recursive: true });
    copyFileSync(PINNED, join(image, "setup", PSL_FILE));
    const moduleUrl = pathToFileURL(join(image, "model", "psl.js")).href;
    expect(pslCandidates({ env: {}, moduleUrl })).toContain(join(image, "setup", PSL_FILE));
    expect(loadPinnedPsl({ env: {}, moduleUrl }).rules).toBe(10325);
  });
});
