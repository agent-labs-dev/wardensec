import { describe, expect, it } from "vitest";
import { HOSTNAME_CASES } from "./__fixtures__/hostnames.js";
import {
  consoleHostnameFor,
  HOSTNAME_PATTERN,
  hostnameIssues,
  ISSUE_MAX_CHARS,
  registrableDomain,
  sameNameServerSet,
  signingHostnameFor,
} from "./hostnames.js";
import { PSL_SECTION_MARKERS, parsePsl } from "./psl.js";

describe("hostnameIssues: the fixture table", () => {
  it.each(HOSTNAME_CASES)("$name", (c) => {
    const issues = hostnameIssues(c.console, c.signer, c.zone);
    if (c.refused.length === 0) expect(issues).toEqual([]);
    for (const pattern of c.refused) {
      expect(
        issues.some((i) => pattern.test(i)),
        `${pattern} in: ${issues.join(" | ")}`,
      ).toBe(true);
    }
    for (const i of issues) expect(i.length).toBeLessThanOrEqual(ISSUE_MAX_CHARS);
  });
});

describe("hostnameIssues", () => {
  it("names the one console address and the one signing address a zone has", () => {
    const zone = "wardensec.example.com";
    expect(consoleHostnameFor(zone)).toBe("console.wardensec.example.com");
    expect(signingHostnameFor(zone)).toBe("sign.wardensec.example.com");
    const issues = hostnameIssues("a.b.wardensec.example.com", "sign.b.wardensec.example.com", zone);
    expect(issues).toContain(
      "The console address must be console.wardensec.example.com, not a.b.wardensec.example.com.",
    );
    expect(issues).toContain(
      "The signing address must be sign.wardensec.example.com, not sign.b.wardensec.example.com.",
    );
  });

  it("refuses names that are not lower-case DNS names without consulting the list", () => {
    const unreadable = {
      version: "x",
      commit: "x",
      rules: 0,
      publicSuffix: () => {
        throw new Error("the list was consulted");
      },
      isPublicSuffix: () => {
        throw new Error("the list was consulted");
      },
      registrableDomain: () => {
        throw new Error("the list was consulted");
      },
      listedSuffix: () => {
        throw new Error("the list was consulted");
      },
    };
    const issues = hostnameIssues(
      "Console.Wardensec.Example.com",
      "sign.wardensec.example.com",
      "wardensec.example.com",
      unreadable,
    );
    expect(issues).toContain('The console address "Console.Wardensec.Example.com" is not a lower-case DNS name.');
  });

  it("uses the list it is given, so a caller can pin another snapshot", () => {
    const [bi, ei, bp, ep] = PSL_SECTION_MARKERS;
    const tiny = parsePsl(
      `// VERSION: t\n// COMMIT: ${"b".repeat(40)}\n${bi}\ncom\nexample.com\n${ei}\n${bp}\n${ep}\n`,
    );
    expect(hostnameIssues("console.example.com", "sign.example.com", "example.com", tiny)).toEqual([
      "example.com is a public suffix, so every name under it is its own site and the signing page could not hand a signature back. Choose a zone under a domain you own.",
    ]);
  });

  it("keeps every sentence within 400 characters for the longest names", () => {
    const label = "a".repeat(63);
    const zone = `${label}.${label}.${label}.${"b".repeat(57)}.com`;
    const other = `${label}.${label}.${label}.${"c".repeat(57)}.com`;
    const issues = hostnameIssues(`x${label}.${zone}`, `sign.${other}`, zone);
    expect(issues.length).toBeGreaterThan(3);
    for (const i of issues) expect(i.length).toBeLessThanOrEqual(ISSUE_MAX_CHARS);
  });
});

describe("registrableDomain on the pinned list", () => {
  it("handles multi-label, wildcard and exception rules", () => {
    expect(registrableDomain("sign.wardensec.example.co.uk")).toBe("example.co.uk");
    expect(registrableDomain("dev.shop.kawasaki.jp")).toBe("dev.shop.kawasaki.jp");
    expect(registrableDomain("shop.kawasaki.jp")).toBeNull();
    expect(registrableDomain("dev.city.kawasaki.jp")).toBe("city.kawasaki.jp");
    expect(registrableDomain("dev.www.ck")).toBe("www.ck");
    expect(registrableDomain("co.uk")).toBeNull();
  });
});

describe("sameNameServerSet", () => {
  const route53 = ["ns-1536.awsdns-32.co.uk", "ns-0.awsdns-00.com", "ns-1024.awsdns-00.org", "ns-512.awsdns-00.net"];

  it("ignores case, one trailing dot and order", () => {
    expect(
      sameNameServerSet(route53, [
        "NS-512.AWSDNS-00.NET.",
        "ns-0.awsdns-00.com.",
        "ns-1536.awsdns-32.co.uk",
        "Ns-1024.Awsdns-00.Org",
      ]),
    ).toBe(true);
  });

  it("refuses a partial, a larger or a different set", () => {
    expect(sameNameServerSet(route53, route53.slice(0, 2))).toBe(false);
    expect(sameNameServerSet(route53, [...route53, "ns-1.example.net"])).toBe(false);
    expect(sameNameServerSet(route53, [...route53.slice(0, 3), "ajay.ns.cloudflare.com"])).toBe(false);
  });
});

describe("HOSTNAME_PATTERN", () => {
  it("is the lower-case DNS hostname shape the config schema uses", () => {
    expect(HOSTNAME_PATTERN.test("console.wardensec.example.com")).toBe(true);
    expect(HOSTNAME_PATTERN.test("xn--55qx5d.example.cn")).toBe(true);
    for (const bad of ["Dev.example.com", "dev-.example.com", "localhost", "a..b.com", "10.0.0.1"]) {
      expect(HOSTNAME_PATTERN.test(bad), bad).toBe(false);
    }
  });
});
