import { describe, expect, it } from "vitest";
import {
  CASE_FOLDED,
  distroToken,
  ECOSYSTEMS,
  isOsEcosystem,
  normaliseName,
  OS_ECOSYSTEMS,
  PURL_NAME_MAX,
  type PurlIdentity,
  type PurlInput,
  purlIdentity,
  purlKey,
} from "./purl.js";

function id(input: PurlInput): PurlIdentity {
  const p = purlIdentity(input);
  if (p === null) throw new Error("identity refused");
  return p;
}

// Names are normalised per ecosystem by fixed rules, keyed by byte equality, and no regular expression ever runs over
// them.

describe("normaliseName", () => {
  it("applies PEP 503 to PyPI names: runs of - _ . become one -, ASCII lower case", () => {
    expect(normaliseName("pypi", "Friendly-Bard")).toBe("friendly-bard");
    expect(normaliseName("pypi", "FRIENDLY__bard")).toBe("friendly-bard");
    expect(normaliseName("pypi", "friendly.-_.bard")).toBe("friendly-bard");
    expect(normaliseName("pypi", "Friendly_Bard")).toBe(normaliseName("pypi", "friendly.bard"));
  });

  it("folds ASCII case only where the ecosystem is case-insensitive", () => {
    for (const eco of CASE_FOLDED) expect(normaliseName(eco, "LibFoo")).toBe("libfoo");
    expect(normaliseName("maven", "org.Example:Lib")).toBe("org.Example:Lib");
    expect(normaliseName("rpm", "NetworkManager")).toBe("NetworkManager");
    expect(normaliseName("gem", "Rack")).toBe("Rack");
    expect(normaliseName("golang", "github.com/Foo/bar")).toBe("github.com/Foo/bar");
  });

  it("never folds non-ASCII letters, so a confusable cannot collide with an ASCII name", () => {
    // U+0130 lower-cases to "i\u0307" under toLowerCase; a fixed ASCII rule leaves it alone.
    expect(normaliseName("npm", "\u0130nfo")).toBe("\u0130nfo");
    expect(normaliseName("npm", "\u0130nfo")).not.toBe(normaliseName("npm", "info"));
  });

  it("rejects empty, over-long and control-bearing names", () => {
    expect(normaliseName("npm", "")).toBeNull();
    expect(normaliseName("npm", "a".repeat(PURL_NAME_MAX + 1))).toBeNull();
    expect(normaliseName("npm", "a".repeat(PURL_NAME_MAX))).not.toBeNull();
    expect(normaliseName("deb", "lib\u0000c")).toBeNull();
    expect(normaliseName("deb", "lib\nc")).toBeNull();
  });
});

describe("distroToken", () => {
  it("joins a lower-case distro id and version into a token", () => {
    expect(distroToken("ubuntu", "24.04")).toBe("ubuntu-24.04");
    expect(distroToken("amzn", "2023")).toBe("amzn-2023");
    expect(distroToken("Ubuntu", "24.04")).toBe("ubuntu-24.04");
  });
  it("refuses anything outside the token alphabet or caps", () => {
    expect(distroToken("ubu ntu", "24.04")).toBeUndefined();
    expect(distroToken("ubuntu", "24.04;rm")).toBeUndefined();
    expect(distroToken("x".repeat(40), "1")).toBeUndefined();
    expect(distroToken("", "1")).toBeUndefined();
  });
});

describe("purlIdentity and purlKey", () => {
  it("keys two spellings of one PyPI package to the same bytes", () => {
    const a = id({ ecosystem: "pypi", name: "Requests_OAuthlib", version: "1.3.1" });
    const b = id({ ecosystem: "pypi", name: "requests.oauthlib", version: "1.3.1" });
    expect(purlKey(a)).toBe(purlKey(b));
  });

  it("keeps distro, ecosystem and version in the key", () => {
    const base = { ecosystem: "deb", distro: "ubuntu-24.04", name: "openssl", version: "3.0.13-0ubuntu3.4" } as const;
    const k = purlKey(id(base));
    expect(purlKey(id({ ...base, distro: "debian-12" }))).not.toBe(k);
    expect(purlKey(id({ ...base, ecosystem: "rpm" }))).not.toBe(k);
    expect(purlKey(id({ ...base, version: "3.0.13-0ubuntu3.5" }))).not.toBe(k);
  });

  it("does not let a name forge a separator into another identity", () => {
    const a = purlIdentity({ ecosystem: "npm", name: "a\u001fb", version: "1" });
    expect(a).toBeNull();
    const x = purlKey(id({ ecosystem: "npm", name: "a@b", version: "1" }));
    const y = purlKey(id({ ecosystem: "npm", name: "a", version: "b@1" }));
    expect(x).not.toBe(y);
  });

  it("rejects unknown ecosystems and over-long versions", () => {
    expect(purlIdentity({ ecosystem: "cobol" as never, name: "x", version: "1" })).toBeNull();
    expect(purlIdentity({ ecosystem: "npm", name: "x", version: "1".repeat(129) })).toBeNull();
    expect(purlIdentity({ ecosystem: "npm", name: "x", version: "" })).toBeNull();
  });

  it("keeps repository_url and file_owner as given, untouched", () => {
    const p = purlIdentity({
      ecosystem: "pypi",
      name: "x",
      version: "1",
      repository_url: "https://mirror.invalid/simple",
      file_owner: "python3-x",
    });
    expect(p?.repository_url).toBe("https://mirror.invalid/simple");
    expect(p?.file_owner).toBe("python3-x");
  });

  it("names exactly the OS package managers as OS ecosystems", () => {
    expect([...OS_ECOSYSTEMS].sort()).toEqual(["apk", "deb", "rpm", "windows"]);
    for (const e of ECOSYSTEMS) expect(isOsEcosystem(e)).toBe(OS_ECOSYSTEMS.has(e));
  });
});
