import { describe, expect, it } from "vitest";
import { startCpuTimer } from "../../testing/__fixtures__/cpu-time.js";
import type { PlatformRaw } from "../inventory.js";
import { versionsFor } from "../versions/index.js";
import { advisory, affect, deb, FILE_B, lang, rec, res } from "./__fixtures__/feed.js";
import { indexFeed, matchAll, matchesBytes, VulnMatch, wantedIdentities } from "./index.js";
import { UPSTREAM_KERNEL } from "./kernel.js";
import { evaluate } from "./osv.js";

// OSV range semantics, the identity classes, confidence, output shape and the bound.

const PY = "purl:pkg:pypi/jinja2";
const pyAt = (version: string) => [res("fn", { packages: [lang("pypi", "Jinja2", version)] })];
const one = (version: string, a: ReturnType<typeof advisory>) => matchAll(pyAt(version), indexFeed([rec(PY, a)]));
const ranges = (r: Parameters<typeof affect>[1], extra: Parameters<typeof affect>[2] = {}) =>
  advisory({ id: "GHSA-h5c8-rqwp-cp95", affects: [affect({ purl: "pkg:pypi/jinja2" }, r, extra)] });

describe("OSV range semantics", () => {
  const pep = versionsFor("pypi");
  it("introduced, fixed, last_affected and limit", () => {
    const f = (v: string, r: Parameters<typeof affect>[1]) =>
      evaluate(pep, v, affect({ purl: "pkg:pypi/x" }, r)).verdict;
    expect(f("3.1.2", [{ introduced: "0", fixed: "3.1.3" }])).toBe("affected");
    expect(f("3.1.3", [{ introduced: "0", fixed: "3.1.3" }])).toBe("unaffected");
    expect(f("2.9", [{ introduced: "3.0", fixed: "3.1.3" }])).toBe("unaffected");
    expect(f("3.0", [{ introduced: "3.0", fixed: "3.1.3" }])).toBe("affected");
    expect(f("3.1.3", [{ introduced: "3.0", last_affected: "3.1.3" }])).toBe("affected");
    expect(f("3.1.4", [{ introduced: "3.0", last_affected: "3.1.3" }])).toBe("unaffected");
    expect(f("3.5", [{ introduced: "3.0", limit: "3.5" }])).toBe("unaffected");
    expect(f("3.4", [{ introduced: "3.0", limit: "3.5" }])).toBe("affected");
    expect(f("9.0", [{ introduced: "3.0" }])).toBe("affected");
    // Two ranges: either holds.
    expect(
      f("2.5", [
        { introduced: "1.0", fixed: "2.0" },
        { introduced: "2.4", fixed: "2.6" },
      ]),
    ).toBe("affected");
  });

  it("explicit versions are equality by the comparator", () => {
    const a = affect({ purl: "pkg:pypi/x" }, [], { versions: ["1.0.0", "1.2"] });
    expect(evaluate(pep, "1.0", a).verdict).toBe("affected");
    expect(evaluate(pep, "1.2.0", a).verdict).toBe("affected");
    expect(evaluate(pep, "1.1", a).verdict).toBe("unaffected");
  });

  it("a version that does not parse is never affected and never not affected", () => {
    const m = one("latest-ish!", ranges([{ introduced: "0", fixed: "3.1.3" }]));
    expect(m.map((x) => [x.status, x.reason])).toEqual([["could_not_tell", "version_not_understood"]]);
    const b = one("3.1.2", ranges([{ introduced: "0", fixed: "zz~top" }]));
    expect(b[0]?.status).toBe("could_not_tell");
    // A definite hit in another range still decides.
    const c = one(
      "3.1.2",
      ranges([
        { introduced: "0", fixed: "zz~top" },
        { introduced: "3.0", fixed: "3.2" },
      ]),
    );
    expect(c[0]?.status).toBe("affected");
  });

  it("names are normalised by the ecosystem's rule before byte equality", () => {
    expect(one("3.1.2", ranges([{ introduced: "0", fixed: "3.1.3" }]))[0]).toMatchObject({
      status: "affected",
      confidence: "confirmed",
      basis: "ecosystem_advisory",
      fixed: "3.1.3",
      installed: "3.1.2",
    });
  });

  it("withdrawn and rejected advisories are excluded, as are lifecycle records", () => {
    const w = advisory({ ...ranges([{ introduced: "0" }]), withdrawn: "2026-02-01T00:00:00Z" });
    expect(one("3.1.2", w)).toEqual([]);
    const rejected = advisory({
      ...ranges([{ introduced: "0" }]),
      id: "CVE-2026-9999",
      source: "nvd",
      withdrawn: "2026-02-01T00:00:00Z",
    });
    expect(one("3.1.2", rejected)).toEqual([]);
    // holds a lifecycle record's affects to carry their end-of-life dates, so the fixture does too.
    const lifecycle = advisory({
      id: "GHSA-h5c8-rqwp-cp95",
      kind: "lifecycle",
      affects: [affect({ purl: "pkg:pypi/jinja2" }, [{ introduced: "0" }], { lifecycle: { eol: "2026-01-01" } })],
    });
    expect(one("3.1.2", lifecycle)).toEqual([]);
  });
});

const plat = (p: Partial<PlatformRaw> & Pick<PlatformRaw, "identity_class" | "name">): PlatformRaw => ({
  resource: "r",
  reported_by: "aws",
  ...p,
});

describe("AWS engines", () => {
  const own = advisory({
    id: "CVE-2026-5000",
    source: "aws_bulletin",
    affects: [affect({ aws_engine: "rds/postgres" }, [{ introduced: "16.0", fixed: "16.6" }])],
  });
  const pg = advisory({
    id: "CVE-2026-5001",
    source: "nvd",
    affects: [affect({ cpe: "postgresql:postgresql" }, [{ introduced: "16.0", fixed: "16.5" }])],
  });
  it("an AWS API version inside an AWS-engine range is confirmed", () => {
    const inv = [
      res("db-1", { platforms: [plat({ identity_class: "aws_engine", name: "rds/postgres", version: "16.4" })] }),
    ];
    const m = matchAll(inv, indexFeed([rec("aws_engine:rds/postgres", own), rec("cpe:postgresql:postgresql", pg)]));
    expect(m.map((x) => [x.advisory, x.basis, x.confidence])).toEqual([
      ["CVE-2026-5000", "aws_engine_advisory", "confirmed"],
      ["CVE-2026-5001", "engine_upstream", "confirmed"],
    ]);
  });
  it("an upstream range on an engine AWS builds itself is unconfirmed", () => {
    const inv = [
      res("db-2", {
        platforms: [plat({ identity_class: "aws_engine", name: "rds/aurora-postgresql", version: "16.4" })],
      }),
    ];
    const m = matchAll(inv, indexFeed([rec("cpe:postgresql:postgresql", pg)]));
    expect(m[0]).toMatchObject({ basis: "aws_built_upstream", confidence: "unconfirmed", target: "engine" });
  });
  it("AWS's own record for the same CVE decides over the upstream range", () => {
    const same = advisory({ ...own, id: "CVE-2026-5001" });
    const inv = [
      res("db-1", { platforms: [plat({ identity_class: "aws_engine", name: "rds/postgres", version: "16.6" })] }),
    ];
    expect(
      matchAll(inv, indexFeed([rec("aws_engine:rds/postgres", same), rec("cpe:postgresql:postgresql", pg)])),
    ).toEqual([]);
  });
  it("a major.minor engine version cannot decide a patch-level bound", () => {
    const redis = advisory({
      id: "CVE-2026-5002",
      source: "nvd",
      affects: [affect({ cpe: "redis:redis" }, [{ introduced: "7.0.0", fixed: "7.1.4" }])],
    });
    const inv = [
      res("c-1", { platforms: [plat({ identity_class: "aws_engine", name: "elasticache/redis", version: "7.1" })] }),
    ];
    expect(matchAll(inv, indexFeed([rec("cpe:redis:redis", redis)]))[0]).toMatchObject({
      status: "could_not_tell",
      reason: "version_too_coarse",
    });
  });
});

describe("Kubernetes components", () => {
  const kubelet = advisory({
    id: "CVE-2026-6000",
    source: "k8s",
    affects: [affect({ k8s: "kubelet" }, [{ introduced: "1.28.0", fixed: "1.28.4" }])],
  });
  const at = (version: string, reported_by: PlatformRaw["reported_by"] = "node") => [
    res("node/n", {
      platforms: [plat({ identity_class: "k8s", name: "k8s/kubelet", version_reported: version, reported_by })],
    }),
  ];
  it("a self-managed kubelet is a confirmed match", () => {
    expect(matchAll(at("v1.28.3"), indexFeed([rec("k8s:kubelet", kubelet)]))[0]).toMatchObject({
      basis: "k8s_advisory",
      confidence: "confirmed",
      target: "k8s",
      installed: "1.28.3",
    });
  });
  it("an EKS build string is the vendor's build of that release, never a SemVer pre-release", () => {
    // Read as SemVer, 1.28.4-eks-abc would sort below 1.28.4 and look affected.
    expect(matchAll(at("v1.28.4-eks-abc1234"), indexFeed([rec("k8s:kubelet", kubelet)]))).toEqual([]);
    expect(matchAll(at("v1.28.3-eks-abc1234"), indexFeed([rec("k8s:kubelet", kubelet)]))[0]).toMatchObject({
      basis: "aws_built_upstream",
      confidence: "unconfirmed",
    });
  });
  it("an EKS control plane's minor version cannot decide a patch range", () => {
    const api = advisory({
      ...kubelet,
      affects: [affect({ k8s: "kube-apiserver" }, [{ introduced: "1.28.0", fixed: "1.28.4" }])],
    });
    const inv = [
      res("eks", { platforms: [plat({ identity_class: "k8s", name: "k8s/control-plane", version: "1.28" })] }),
    ];
    expect(matchAll(inv, indexFeed([rec("k8s:kube-apiserver", api)]))[0]).toMatchObject({
      status: "could_not_tell",
      reason: "version_too_coarse",
    });
  });
});

describe("declared images", () => {
  const php = advisory({
    id: "CVE-2026-7000",
    source: "nvd",
    affects: [affect({ cpe: "php:php" }, [{ introduced: "8.3.0", fixed: "8.3.14" }])],
  });
  const declared = {
    image: "docker.io/library/php",
    cpe: "php:php",
    version: "8.3.6",
    confidence: "likely" as const,
    source: "declared" as const,
  };
  it("a curated official image's tag is a likely match", () => {
    const inv = [res("sha256:img", { digest: `sha256:${"d".repeat(64)}`, declared: [declared] })];
    expect(matchAll(inv, indexFeed([rec("cpe:php:php", php)]))[0]).toMatchObject({
      basis: "declared_image",
      confidence: "likely",
      target: "image",
      digest: `sha256:${"d".repeat(64)}`,
    });
  });
  it("is not used when anything better is known for that digest", () => {
    const inv = [res("sha256:img", { declared: [declared], packages: [deb("php8.3", "8.3.6-0ubuntu0.24.04.2")] })];
    expect(matchAll(inv, indexFeed([rec("cpe:php:php", php)]))).toEqual([]);
  });
});

describe("the record", () => {
  it("carries the feed file and record index, the inventory receipt, and validates", () => {
    const a = ranges([{ introduced: "0", fixed: "3.1.3" }]);
    const m = matchAll(pyAt("3.1.2"), indexFeed([rec(PY, a, FILE_B, 42)]));
    expect(m[0]?.citations).toEqual([{ file_sha256: FILE_B, index: 42 }]);
    expect(m[0]?.receipt).toBe("c".repeat(64));
    for (const x of m) expect(VulnMatch.safeParse(x).success).toBe(true);
    expect(matchesBytes(m).endsWith("\n")).toBe(true);
  });

  it("lists the identities the store must keep, the side doors included", () => {
    const inv = [
      res("a", {
        packages: [deb("python3-urllib3", "1"), lang("pypi", "urllib3", "1", { file_owner: "python3-urllib3" })],
        platforms: [
          plat({
            identity_class: "distro_kernel",
            name: "ubuntu/linux-aws",
            version_reported: "5.15.0-1066",
            reported_by: "node",
          }),
          plat({ identity_class: "aws_engine", name: "rds/aurora-postgresql", version: "16.4" }),
          plat({ identity_class: "k8s", name: "k8s/control-plane", version: "1.30" }),
        ],
      }),
    ];
    expect([...wantedIdentities(inv)].sort()).toEqual(
      [
        "aws_engine:rds/aurora-postgresql",
        "cpe:postgresql:postgresql",
        "distro_kernel:ubuntu/linux-aws",
        "k8s:kube-apiserver",
        "k8s:kube-controller-manager",
        "k8s:kube-scheduler",
        "purl:pkg:deb/ubuntu/python3-urllib3?distro=ubuntu-24.04",
        "purl:pkg:pypi/urllib3",
        UPSTREAM_KERNEL,
      ].sort(),
    );
  });
});

describe("bound", () => {
  it("2 million package rows against a feed in 30 s and 384 MiB", () => {
    const names = 20_000;
    const records = [];
    for (let i = 0; i < names; i += 10) {
      const a = advisory({
        id: `GHSA-${"23456789cfghjmpqrvwx"[i % 20]}${"cfgh"[((i / 20) % 4) | 0]}${"2345"[((i / 80) % 4) | 0]}${"mpqr"[((i / 320) % 4) | 0]}-2222-2222`,
        affects: [affect({ purl: `pkg:npm/p${i}` }, [{ introduced: "0", fixed: "1.5.0" }])],
      });
      records.push(rec(`purl:pkg:npm/p${i}`, a));
    }
    const index = indexFeed(records);
    function* inventory() {
      for (let r = 0; r < 2_000; r++) {
        const packages = [];
        for (let j = 0; j < 1_000; j++) packages.push(lang("npm", `p${(r * 7 + j) % names}`, `1.${j % 9}.0`));
        yield res(`i-${r}`, { packages });
      }
    }
    global.gc?.();
    const before = process.memoryUsage().heapUsed;
    let peak = before;
    const elapsedCpuMs = startCpuTimer();
    let n = 0;
    const sample = () => {
      n++;
      if (n % 100 === 0) peak = Math.max(peak, process.memoryUsage().heapUsed);
    };
    const out = matchAll(
      (function* () {
        for (const x of inventory()) {
          sample();
          yield x;
        }
      })(),
      index,
    );
    const ms = elapsedCpuMs();
    peak = Math.max(peak, process.memoryUsage().heapUsed);
    expect(out.length).toBeGreaterThan(0);
    expect(ms).toBeLessThan(30_000);
    expect(peak - before).toBeLessThan(384 * 1024 * 1024);
  }, 60_000);
});
