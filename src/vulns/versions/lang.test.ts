import { describe, expect, it } from "vitest";
import { ECOSYSTEMS } from "../purl.js";
import { COMPONENT_MAX, type Comparison, VERSION_MAX } from "./common.js";
import {
  compareVersions,
  composer,
  golang,
  maven,
  nuget,
  pep440,
  rubygems,
  semver,
  semverStrict,
  versionsFor,
} from "./index.js";

// the language-ecosystem comparators against each ecosystem's published ordering examples.

type Cmp = { compare(a: string, b: string): Comparison };

function ordered(c: Cmp, chain: string[]): void {
  for (let i = 0; i + 1 < chain.length; i++) {
    const a = chain[i] as string;
    const b = chain[i + 1] as string;
    expect(c.compare(a, b), `${a} < ${b}`).toBe(-1);
    expect(c.compare(b, a), `${b} > ${a}`).toBe(1);
  }
  // Transitivity over the whole published chain, not only neighbours.
  for (let i = 0; i < chain.length; i++)
    for (let j = i + 1; j < chain.length; j++)
      expect(c.compare(chain[i] as string, chain[j] as string), `${chain[i]} < ${chain[j]}`).toBe(-1);
}
const equal = (c: Cmp, a: string, b: string): void => {
  expect(c.compare(a, b), `${a} = ${b}`).toBe(0);
  expect(c.compare(b, a), `${b} = ${a}`).toBe(0);
};
function invalid(c: Cmp & { parse(s: string): unknown }, bad: string[]): void {
  for (const b of bad) {
    expect(c.parse(b), JSON.stringify(b)).toBeNull();
    expect(c.compare(b, "1.0.0")).toBe("unknown");
    expect(c.compare("1.0.0", b)).toBe("unknown");
  }
}

describe("SemVer 2.0.0 (the SemVer 2.0.0 specification, section 11)", () => {
  it("orders the specification's example chain", () => {
    ordered(semver, [
      "1.0.0-alpha",
      "1.0.0-alpha.1",
      "1.0.0-alpha.beta",
      "1.0.0-beta",
      "1.0.0-beta.2",
      "1.0.0-beta.11",
      "1.0.0-rc.1",
      "1.0.0",
    ]);
    ordered(semver, ["1.9.0", "1.10.0", "1.11.0", "2.0.0"]);
    ordered(semver, ["1.0.0-0", "1.0.0-1", "1.0.0-10", "1.0.0-0a", "1.0.0-a", "1.0.0-a-b", "1.0.0-b"]);
  });
  it("ignores build metadata and compares huge numbers exactly", () => {
    equal(semver, "1.0.0+a", "1.0.0+b");
    equal(semver, "1.0.0-rc.1+build.5", "1.0.0-rc.1");
    ordered(semver, ["1.99999999999999999999.0", "1.100000000000000000000.0"]);
  });
  it("accepts a leading v (npm, Kubernetes) except for Cargo", () => {
    equal(semver, "v1.28.3", "1.28.3");
    expect(semverStrict.compare("v1.0.0", "1.0.0")).toBe("unknown");
    expect(semver.print(semver.parse("v1.2.3-rc.1+x") ?? fail())).toBe("1.2.3-rc.1");
  });
  it("returns unknown for anything that does not parse", () => {
    invalid(semver, [
      "",
      "1",
      "1.0",
      "01.0.0",
      "1.00.0",
      "1.0.0-",
      "1.0.0-01",
      "1.0.0+",
      "1.0.0-a..b",
      "1.0.0.0",
      "1.0.0 ",
      "1.0.0-a_b",
      "x",
      "1.0.0-+b",
      "V1.0.0",
    ]);
  });
});

describe("Go modules", () => {
  it("orders releases, pre-releases and the shorthands as the Go semver package does", () => {
    ordered(golang, ["v1.0.0-pre", "v1.0.0", "v1.0.1", "v1.1.0", "v2.0.0"]);
    equal(golang, "v1", "v1.0.0");
    equal(golang, "v1.2", "v1.2.0");
    equal(golang, "v2.0.0+incompatible", "v2.0.0");
    equal(golang, "1.2.3", "v1.2.3");
  });
  it("orders pseudo-versions as the pre-releases they are", () => {
    ordered(golang, [
      "v0.0.0-20180101000000-aaaaaaaaaaaa",
      "v0.0.0-20190101000000-bbbbbbbbbbbb",
      "v0.1.0",
      "v1.2.3",
      "v1.2.4-0.20191109021931-daa7c04131f5",
      "v1.2.4",
    ]);
    ordered(golang, ["v1.2.3-pre", "v1.2.3-pre.0.20191109021931-daa7c04131f5", "v1.2.3"]);
    ordered(golang, ["v1.2.3-pre.0.20191109021931-daa7c04131f5", "v1.2.3-pre.0.20201109021931-daa7c04131f5"]);
  });
  it("rejects what Go rejects", () => {
    invalid(golang, ["", "v", "v1.2.3.4", "v01.2.3", "v1.2.3-", "v1-pre", "v1.", "vv1.0.0", "v1.2.3-01", "v1..3"]);
  });
  it("prints with a v and three numbers", () => {
    expect(golang.print(golang.parse("1.2") ?? fail())).toBe("v1.2.0");
    expect(golang.print(golang.parse("v2.0.0+incompatible") ?? fail())).toBe("v2.0.0");
  });
});

describe("PEP 440", () => {
  it("orders the PEP's own example chain", () => {
    ordered(pep440, [
      "1.dev0",
      "1.0.dev456",
      "1.0a1",
      "1.0a2.dev456",
      "1.0a12.dev456",
      "1.0a12",
      "1.0b1.dev456",
      "1.0b2",
      "1.0b2.post345.dev456",
      "1.0b2.post345",
      "1.0rc1.dev456",
      "1.0rc1",
      "1.0",
      "1.0+abc.5",
      "1.0+abc.7",
      "1.0+5",
      "1.0.post456.dev34",
      "1.0.post456",
      "1.1.dev1",
    ]);
  });
  it("normalises spellings", () => {
    equal(pep440, "1.0-alpha1", "1.0a1");
    equal(pep440, "1.0c1", "1.0rc1");
    equal(pep440, "1.0.preview.1", "1.0rc1");
    equal(pep440, "1.0-1", "1.0.post1");
    equal(pep440, "1.0_post_1", "1.0.post1");
    equal(pep440, "1.0.REV1", "1.0.post1");
    equal(pep440, "V1.0", "1.0");
    equal(pep440, "1.0.0", "1.0");
    equal(pep440, "1.0.dev", "1.0.dev0");
    equal(pep440, "1.0a", "1.0a0");
    equal(pep440, "1.0+Ubuntu-1", "1.0+ubuntu.1");
    equal(pep440, "1.0+007", "1.0+7");
    equal(pep440, "01.00", "1.0");
  });
  it("compares the epoch first", () => {
    ordered(pep440, ["2.0", "1!0.5", "2!0.1"]);
  });
  it("sorts a release below its post-release and a dev release below its pre-release", () => {
    ordered(pep440, ["1.0.dev1", "1.0a0", "1.0", "1.0.post0", "1.0.post0.dev1".replace("post0.dev1", "post1")]);
    ordered(pep440, ["1.0.post0.dev1", "1.0.post0"]);
    ordered(pep440, ["1.0.9", "1.0.10", "1.0.99999999999999999999"]);
  });
  it("returns unknown for anything that does not parse", () => {
    invalid(pep440, [
      "",
      "abc",
      "1.0.",
      "1..0",
      "1.0a1a",
      "1.0+",
      "1.0+a..b",
      "1.0.dev1.post1",
      "1.0.post1.post2",
      "1.0-",
      "1!",
      "1.0 ",
      "1.0!2",
      "1.0+a+b",
      "1.0.x",
      "1.0a1-b",
    ]);
  });
  it("prints canonically", () => {
    expect(pep440.print(pep440.parse("1!2.0-ALPHA.3-1.dev4+Foo_01") ?? fail())).toBe(
      "1!2.0a3.post1.dev4+Foo.1".toLowerCase(),
    );
    expect(pep440.print(pep440.parse("1.0c") ?? fail())).toBe("1.0rc0");
  });
});

describe("Maven (ComparableVersion)", () => {
  it("orders the qualifiers: alpha < beta < milestone < rc < snapshot < release < sp", () => {
    ordered(maven, ["1-alpha", "1-beta", "1-milestone", "1-rc", "1-snapshot", "1", "1-sp"]);
    ordered(maven, [
      "1-alpha2snapshot",
      "1-alpha2",
      "1-alpha-123",
      "1-beta-2",
      "1-beta123",
      "1-m2",
      "1-m11",
      "1-rc",
      "1-cr2",
      "1-rc123",
      "1-SNAPSHOT",
    ]);
    ordered(maven, ["1-sp", "1-sp2", "1-sp123", "1-abc", "1-def", "1-pom-1"]);
  });
  it("treats trailing zeros and release words as nothing", () => {
    equal(maven, "1", "1.0");
    equal(maven, "1", "1.0.0");
    equal(maven, "1", "1.ga");
    equal(maven, "1", "1-final");
    equal(maven, "1.0", "1-release");
    equal(maven, "1-0.0", "1");
    equal(maven, "1.0.0-alpha", "1-alpha");
    equal(maven, "1a1", "1-alpha-1");
    equal(maven, "1-CR1", "1-rc1");
  });
  it("orders numbers against sublists the way Maven does", () => {
    ordered(maven, ["1", "1-1", "1.1", "1.1-1", "1.2", "1.10"]);
    ordered(maven, [
      "2.0",
      "2-1",
      "2.0.2",
      "2.0.123",
      "2.1.0",
      "2.1-a",
      "2.1b",
      "2.1-c",
      "2.1-1",
      "2.1.0.1",
      "2.2",
      "2.123",
    ]);
    ordered(maven, ["1-1-snapshot", "1-1", "1-2", "1-123"]);
    ordered(maven, ["9", "10", "99999999999999999999"]);
  });
  it("returns unknown for anything that does not parse", () => {
    invalid(maven, ["", "abc", "...", "1 0", "1.0+x", "1.0:2", "1.0\n", "é"]);
  });
  it("prints the lower-cased input", () => {
    expect(maven.print(maven.parse("1.0-SNAPSHOT") ?? fail())).toBe("1.0-snapshot");
  });
});

describe("RubyGems", () => {
  it("orders pre-releases below their release", () => {
    ordered(rubygems, ["1.0.a", "1.0.a2", "1.0.a10", "1.0.b", "1.0.rc1", "1.0", "1.0.1", "1.1", "1.9", "1.10"]);
    ordered(rubygems, ["2.0.0.rc1", "2.0.0.rc2", "2.0.0"]);
  });
  it("drops trailing zeros and reads dashes as .pre.", () => {
    equal(rubygems, "1.0", "1");
    equal(rubygems, "1.0.0", "1.0");
    equal(rubygems, "1.0.a", "1.a");
    equal(rubygems, "1.0.0.a", "1.0.a");
    equal(rubygems, "1.0-beta", "1.0.pre.beta");
    equal(rubygems, "1.0a1", "1.0.a.1");
    equal(rubygems, "1.01", "1.1");
    ordered(rubygems, ["1.0-beta", "1.0.pre", "1.0"]);
  });
  it("returns unknown for anything that does not parse", () => {
    invalid(rubygems, ["", "a", "1.", "1..2", "1.0 ", "-1", "1.-2", "1.0_1", "1.0-", ".1"]);
  });
  it("prints the segments", () => {
    expect(rubygems.print(rubygems.parse("01.0-beta2") ?? fail())).toBe("1.0.pre.beta.2");
  });
});

describe("Composer", () => {
  it("orders stabilities: dev < alpha < beta < RC < stable < patch", () => {
    ordered(composer, ["1.0.0-dev", "1.0.0-alpha1", "1.0.0-beta1", "1.0.0-RC1", "1.0.0", "1.0.0-p1", "1.0.1"]);
    ordered(composer, ["1.0.0-beta", "1.0.0-beta1", "1.0.0-beta2", "1.0.0-beta10"]);
    ordered(composer, ["1.0.0-beta1-dev", "1.0.0-beta1", "1.0.0-beta2-dev"]);
    ordered(composer, ["1.0.0-pl1", "1.0.0-pl2", "1.0.0.1", "1.0.1", "1.1", "2"]);
  });
  it("normalises like Composer", () => {
    equal(composer, "v1.2", "1.2.0.0");
    equal(composer, "1.0.0+build5", "1.0.0");
    equal(composer, "1.0.0-RC1", "1.0.0-rc1");
    equal(composer, "1.0.0-stable", "1.0.0");
    equal(composer, "1.0.0b1", "1.0.0-beta1");
    equal(composer, "1.0.0-a1", "1.0.0-alpha1");
    equal(composer, "1.0.0-p1", "1.0.0-patch1");
    equal(composer, "1.0.0_beta.1", "1.0.0-beta1");
    expect(composer.print(composer.parse("v1.2-RC1+x") ?? fail())).toBe("1.2.0.0-RC1");
  });
  it("returns unknown for branches and anything that does not parse", () => {
    invalid(composer, [
      "",
      "dev-master",
      "1.x-dev",
      "x",
      "1.x",
      "1.0.0.0.0",
      "1.0.0-foo",
      "1.0.0-dev1",
      "1.0.0+",
      "1.0 0",
      "1.0.0-beta-dev-dev",
    ]);
  });
});

describe("NuGet", () => {
  it("orders SemVer pre-releases and four-part versions", () => {
    ordered(nuget, [
      "1.0.0-alpha",
      "1.0.0-alpha.1",
      "1.0.0-alpha.beta",
      "1.0.0-beta",
      "1.0.0-beta.2",
      "1.0.0-beta.11",
      "1.0.0-rc.1",
      "1.0.0",
    ]);
    ordered(nuget, ["1.0.0", "1.0.0.1", "1.0.1", "1.1", "1.10", "2"]);
  });
  it("pads missing parts, folds case and ignores build metadata", () => {
    equal(nuget, "1", "1.0.0.0");
    equal(nuget, "1.0", "1.0.0");
    equal(nuget, "1.0.01", "1.0.1");
    equal(nuget, "1.0.0-ALPHA", "1.0.0-alpha");
    equal(nuget, "1.0.0+b1", "1.0.0");
    expect(nuget.print(nuget.parse("1.2-RC.01+x") ?? fail())).toBe("1.2.0-rc.1");
    expect(nuget.print(nuget.parse("1.2.3.4") ?? fail())).toBe("1.2.3.4");
  });
  it("returns unknown for anything that does not parse", () => {
    invalid(nuget, ["", "x", "-1", "1.a", "1.0.0.0.0", "1.0.0-", "1.0.0-a..b", "1.0.0+", "1.0.0 ", "1..0", "v1.0"]);
  });
});

describe("caps and the ecosystem table", () => {
  const sample: Record<string, string> = {
    npm: "1.0.0",
    cargo: "1.0.0",
    golang: "v1.0.0",
    pypi: "1.0",
    maven: "1.0",
    gem: "1.0",
    composer: "1.0.0",
    nuget: "1.0.0",
    deb: "1.0-1",
    rpm: "1.0-1",
    apk: "1.0-r1",
  };
  it("maps every ecosystem to a comparator, and windows to none", () => {
    for (const e of ECOSYSTEMS) {
      if (e === "windows") {
        expect(compareVersions(e, "1.0", "1.0")).toBe("unknown");
        expect(versionsFor(e).canonical("1.0")).toBeNull();
        continue;
      }
      const v = sample[e] as string;
      expect(compareVersions(e, v, v), e).toBe(0);
      expect(versionsFor(e).canonical(v), e).not.toBeNull();
      expect(compareVersions(e, "not a version", v), e).toBe("unknown");
    }
    expect(compareVersions("npm", "1.9.0", "1.10.0")).toBe(-1);
    expect(compareVersions("pypi", "1.0rc1", "1.0")).toBe(-1);
    expect(compareVersions("cargo", "v1.0.0", "1.0.0")).toBe("unknown");
    expect(compareVersions("golang", "v1.0.0", "v1.0.0-pre")).toBe(1);
  });
  it("refuses over-long versions and over-many numeric components before any work", () => {
    const comparators: [string, Cmp & { parse(s: string): unknown }, string][] = [
      ["semver", semver, "1.0.0"],
      ["golang", golang, "v1.0.0"],
      ["pep440", pep440, "1.0"],
      ["maven", maven, "1.0"],
      ["rubygems", rubygems, "1.0"],
      ["composer", composer, "1.0.0"],
      ["nuget", nuget, "1.0.0"],
    ];
    for (const [name, c, ok] of comparators) {
      const long = `1.0.0-${"a".repeat(VERSION_MAX)}`;
      expect(c.parse(long), name).toBeNull();
      expect(c.compare(long, ok), name).toBe("unknown");
      const many = `1.${Array.from({ length: COMPONENT_MAX }, () => "1").join(".")}`;
      expect(c.parse(many), name).toBeNull();
      expect(c.compare(ok, many), name).toBe("unknown");
      expect(c.compare(undefined as unknown as string, ok), name).toBe("unknown");
    }
  });
});
function fail(): never {
  throw new Error("did not parse");
}
