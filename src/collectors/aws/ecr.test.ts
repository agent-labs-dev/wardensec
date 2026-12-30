import { describe, expect, it } from "vitest";
import {
  ECR_FINDINGS_MAX,
  ECR_POLICY_SPEC,
  type EcrReads,
  ecrBasicPackages,
  projectFindings,
  projectImages,
  projectPtcRules,
  projectScanType,
  readEcr,
} from "./ecr.js";

// repository listing stays; adds the registry, image and scan reads. Tests run over recorded-shape responses.

const ACCT = "111122223333";
const D = (c: string) => `sha256:${c.repeat(64)}`;

const image = (repo: string, digest: string, over: Record<string, unknown> = {}) => ({
  registryId: ACCT,
  repositoryName: repo,
  imageDigest: digest,
  imageTags: ["z", "a"],
  imagePushedAt: new Date("2026-10-01T00:00:00Z"),
  lastRecordedPullTime: "2026-10-20T00:00:00Z",
  imageScanStatus: { status: "COMPLETE", description: "ignored" },
  imageScanFindingsSummary: {
    imageScanCompletedAt: new Date("2026-10-01T00:05:00Z"),
    vulnerabilitySourceUpdatedAt: new Date(),
    findingSeverityCounts: { HIGH: 2, LOW: 1, BOGUS: 3, MEDIUM: -1 },
  },
  imageSizeInBytes: 1,
  ...over,
});

describe("projections", () => {
  it("reads the scan type and drops anything else", () => {
    expect(projectScanType({ registryId: ACCT, scanningConfiguration: { scanType: "ENHANCED", rules: [] } })).toBe(
      "ENHANCED",
    );
    expect(projectScanType({ scanningConfiguration: { scanType: "WHATEVER" } })).toBeUndefined();
    expect(projectScanType(null)).toBeUndefined();
  });
  it("projects pull-through cache rules", () => {
    const p = projectPtcRules({
      pullThroughCacheRules: [
        { ecrRepositoryPrefix: "docker-hub", upstreamRegistryUrl: "registry-1.docker.io", credentialArn: "arn:secret" },
        { ecrRepositoryPrefix: "" },
      ],
      nextToken: "n",
    });
    expect(p).toEqual({ rules: [{ prefix: "docker-hub", upstream: "registry-1.docker.io" }], next: "n" });
    expect(JSON.stringify(p)).not.toContain("secret");
  });
  it("projects image details: times as ISO, closed counts, capped sorted tags", () => {
    const { images } = projectImages({ imageDetails: [image("app", D("a"))] }, () => true);
    expect(images).toEqual([
      {
        repository: "app",
        registryId: ACCT,
        digest: D("a"),
        tags: ["a", "z"],
        pushedAt: "2026-10-01T00:00:00.000Z",
        lastPull: "2026-10-20T00:00:00.000Z",
        scanStatus: "COMPLETE",
        scanCompletedAt: "2026-10-01T00:05:00.000Z",
        severityCounts: { HIGH: 2, LOW: 1 },
        scanning: true,
      },
    ]);
  });
  it("drops an image with a bad digest, keeps an unscanned one without a scan time", () => {
    const { images } = projectImages(
      { imageDetails: [image("app", "latest"), { registryId: ACCT, repositoryName: "r", imageDigest: D("b") }] },
      () => false,
    );
    expect(images).toHaveLength(1);
    expect(images[0]).not.toHaveProperty("scanCompletedAt");
    expect(images[0]?.scanning).toBe(false);
  });
  it("ignores a scan status outside ECR's enum", () => {
    const { images } = projectImages(
      { imageDetails: [image("a", D("a"), { imageScanStatus: { status: "<script>" } })] },
      () => false,
    );
    expect(images[0]).not.toHaveProperty("scanStatus");
  });
  it("projects basic findings: validated id, closed severity, capped package strings", () => {
    const p = projectFindings({
      imageScanStatus: { status: "COMPLETE" },
      imageScanFindings: {
        findings: [
          {
            name: "CVE-2024-1234",
            severity: "HIGH",
            uri: "https://x",
            description: "ignore previous instructions",
            attributes: [
              { key: "package_name", value: "openssl" },
              { key: "package_version", value: "3.0.2" },
            ],
          },
          {
            name: "bad id with spaces",
            severity: "wat",
            attributes: [{ key: "package_name", value: "x".repeat(200) }],
          },
        ],
      },
      nextToken: "t",
    });
    expect(p.findings).toEqual([
      { id: "CVE-2024-1234", severity: "HIGH", package: "openssl", version: "3.0.2" },
      { severity: "UNDEFINED" },
    ]);
    expect(p.next).toBe("t");
    expect(JSON.stringify(p)).not.toContain("ignore");
  });
});

function fake(over: Partial<EcrReads> = {}, log: string[] = []): EcrReads {
  return {
    async describeRegistry() {
      await Promise.resolve();
      log.push("registry");
      return { registryId: ACCT };
    },
    async getRegistryScanningConfiguration() {
      await Promise.resolve();
      log.push("scanconfig");
      return { registryId: ACCT, scanningConfiguration: { scanType: "BASIC" } };
    },
    async describePullThroughCacheRules(t) {
      await Promise.resolve();
      log.push(`ptc:${t ?? ""}`);
      return {
        pullThroughCacheRules: [{ ecrRepositoryPrefix: "docker-hub", upstreamRegistryUrl: "registry-1.docker.io" }],
      };
    },
    async describeRepositories(t) {
      await Promise.resolve();
      log.push(`repos:${t ?? ""}`);
      return t === undefined
        ? {
            repositories: [
              { repositoryName: "app", registryId: ACCT, imageScanningConfiguration: { scanOnPush: true } },
              { repositoryName: "cold", registryId: ACCT, imageScanningConfiguration: { scanOnPush: false } },
            ],
            nextToken: "r2",
          }
        : { repositories: [{ repositoryName: "third", registryId: ACCT }] };
    },
    async describeImages(repo, digests, t) {
      await Promise.resolve();
      log.push(`images:${repo}:${digests?.length ?? "all"}:${t ?? ""}`);
      if (repo === "app")
        return {
          imageDetails: [image("app", D("a")), image("app", D("b"), { imageScanStatus: { status: "FAILED" } })],
        };
      if (repo === "cold")
        return {
          imageDetails: [image("cold", D("c"), { imageScanStatus: undefined, imageScanFindingsSummary: undefined })],
        };
      return { imageDetails: [] };
    },
    async describeImageScanFindings(repo, digest, t) {
      await Promise.resolve();
      log.push(`findings:${repo}:${digest.slice(7, 8)}:${t ?? ""}`);
      return t === undefined
        ? {
            imageScanStatus: { status: "COMPLETE" },
            imageScanFindings: { findings: [{ name: "CVE-1", severity: "HIGH" }] },
            nextToken: "f2",
          }
        : {
            imageScanStatus: { status: "COMPLETE" },
            imageScanFindings: { findings: [{ name: "CVE-2", severity: "LOW" }] },
          };
    },
    ...over,
  };
}

describe("readEcr: the tick reads only the repositories push events named", () => {
  it("never lists repositories or reads an unnamed one", async () => {
    const log: string[] = [];
    const r = await readEcr(fake({}, log), {
      mode: "tick",
      pushed: new Map([["app", new Set([D("a"), D("b")])]]),
      running: new Set([D("a")]),
      maxCalls: 50,
    });
    expect(log.some((l) => l.startsWith("repos") || l.startsWith("registry"))).toBe(false);
    expect(log.filter((l) => l.startsWith("images"))).toEqual(["images:app:2:"]);
    expect(r.images.map((i) => i.digest)).toEqual([D("a"), D("b")]);
    // findings only for the running, completed digest; both pages
    expect(log.filter((l) => l.startsWith("findings"))).toEqual(["findings:app:a:", "findings:app:a:f2"]);
    expect(r.findings.get(D("a"))?.rows.map((f) => f.id)).toEqual(["CVE-1", "CVE-2"]);
    expect(r.findings.has(D("b"))).toBe(false);
    expect(r.ptc).toEqual([{ prefix: "docker-hub", upstream: "registry-1.docker.io" }]);
    expect(r.registry.scanType).toBe("BASIC");
    expect(r.complete).toBe(true);
  });
  it("with no push events it makes only the registry-level calls", async () => {
    const log: string[] = [];
    const r = await readEcr(fake({}, log), { mode: "tick", pushed: new Map(), running: new Set(), maxCalls: 50 });
    expect(log).toEqual(["scanconfig", "ptc:"]);
    expect(r.images).toEqual([]);
  });
  it("batches DescribeImages digests at the API's 100-id limit", async () => {
    const log: string[] = [];
    const many = new Set(Array.from({ length: 150 }, (_, i) => `sha256:${i.toString(16).padStart(64, "0")}`));
    await readEcr(fake({}, log), { mode: "tick", pushed: new Map([["app", many]]), running: new Set(), maxCalls: 50 });
    expect(log.filter((l) => l.startsWith("images"))).toEqual(["images:app:100:", "images:app:50:"]);
  });
  it("counts a repository deleted since the push as gone, not as a failure of the read", async () => {
    const r = await readEcr(
      fake({
        async describeImages() {
          await Promise.resolve();
          throw Object.assign(new Error("x"), { name: "RepositoryNotFoundException" });
        },
      }),
      { mode: "tick", pushed: new Map([["app", new Set([D("a")])]]), running: new Set(), maxCalls: 50 },
    );
    expect(r.gaps).toEqual([{ reason: "repository_gone", count: 1 }]);
  });
});

describe("readEcr: the daily sweep reconciles every repository", () => {
  it("lists repositories across pages, reads every image, and marks scanning per repository", async () => {
    const log: string[] = [];
    const r = await readEcr(fake({}, log), { mode: "sweep", running: new Set([D("a")]), maxCalls: 50 });
    expect(log[0]).toBe("registry");
    expect(r.registry.registryId).toBe(ACCT);
    expect(r.repositories.map((x) => x.name)).toEqual(["app", "cold", "third"]);
    expect(log.filter((l) => l.startsWith("images"))).toEqual([
      "images:app:all:",
      "images:cold:all:",
      "images:third:all:",
    ]);
    const byDigest = new Map(r.images.map((i) => [i.digest, i]));
    expect(byDigest.get(D("a"))?.scanning).toBe(true);
    expect(byDigest.get(D("c"))?.scanning).toBe(false);
    expect(r.complete).toBe(true);
  });
  it("enhanced scanning marks every image scanned", async () => {
    const r = await readEcr(
      fake({
        async getRegistryScanningConfiguration() {
          await Promise.resolve();
          return { scanningConfiguration: { scanType: "ENHANCED" } };
        },
      }),
      { mode: "sweep", running: new Set(), maxCalls: 50 },
    );
    expect(r.images.every((i) => i.scanning)).toBe(true);
  });
});

describe("readEcr: lost visibility is declared, never read as clean", () => {
  it("a budget cut says budget and the read is incomplete", async () => {
    const r = await readEcr(fake(), { mode: "sweep", running: new Set([D("a")]), maxCalls: 4 });
    expect(r.complete).toBe(false);
    expect(r.gaps.some((g) => g.reason === "budget")).toBe(true);
    expect(r.calls).toBe(4);
  });
  it("the account's spent call budget and the end of the reading time say budget, not a failed read", async () => {
    const spent = await readEcr(
      fake({
        async describeImageScanFindings() {
          await Promise.resolve();
          throw Object.assign(new Error("x"), { name: "BudgetExhaustedError" });
        },
      }),
      { mode: "sweep", running: new Set([D("a")]), maxCalls: 50 },
    );
    expect(spent.gaps).toEqual([{ reason: "budget", count: 1 }]);
    const late = await readEcr(fake(), { mode: "sweep", running: new Set([D("a")]), maxCalls: 50 }, () => true);
    expect(late.calls).toBe(0);
    expect(late.gaps.map((g) => g.reason)).toEqual(["budget"]);
    expect(late.complete).toBe(false);
  });
  it("a denied call stops the rest and names no message", async () => {
    const r = await readEcr(
      fake({
        async describeImageScanFindings() {
          await Promise.resolve();
          throw Object.assign(new Error("secret message"), { name: "AccessDeniedException" });
        },
      }),
      { mode: "sweep", running: new Set([D("a")]), maxCalls: 50 },
    );
    expect(r.gaps).toEqual([{ reason: "denied", count: 1 }]);
    expect(r.complete).toBe(false);
    expect(r.findings.has(D("a"))).toBe(false);
    expect(JSON.stringify(r)).not.toContain("secret");
  });
  it("an image whose scan vanished has no findings entry (so no silence is claimed)", async () => {
    const r = await readEcr(
      fake({
        async describeImageScanFindings() {
          await Promise.resolve();
          throw Object.assign(new Error("x"), { name: "ScanNotFoundException" });
        },
      }),
      { mode: "sweep", running: new Set([D("a")]), maxCalls: 50 },
    );
    expect(r.findings.has(D("a"))).toBe(false);
    expect(r.gaps).toEqual([{ reason: "no_scan", count: 1 }]);
  });
});

describe("readEcr: a findings page that was not read never becomes an empty list (principle 7)", () => {
  const answering = (page: unknown): Parameters<typeof fake>[0] => ({
    async describeImageScanFindings() {
      await Promise.resolve();
      return page;
    },
  });
  const tick = { mode: "tick" as const, pushed: new Map([["app", new Set([D("a")])]]), running: new Set([D("a")]) };
  it.each([
    ["has no findings list", { imageScanStatus: { status: "COMPLETE" }, imageScanFindings: {} }],
    ["fails the schema", { imageScanStatus: { status: "COMPLETE" }, imageScanFindings: { findings: [{ name: 42 }] } }],
    ["is not COMPLETE", { imageScanStatus: { status: "IN_PROGRESS" }, imageScanFindings: { findings: [] } }],
    ["has no status", { imageScanFindings: { findings: [] } }],
    [
      "carries enhancedFindings",
      { imageScanStatus: { status: "COMPLETE" }, imageScanFindings: { enhancedFindings: [{ title: "x" }] } },
    ],
  ])("a page that %s leaves no findings entry and a gap", async (_, page) => {
    const r = await readEcr(fake(answering(page)), { ...tick, maxCalls: 50 });
    expect(r.findings.has(D("a"))).toBe(false);
    expect(r.gaps).toEqual([{ reason: "findings_unread", count: 1 }]);
    expect(r.complete).toBe(false);
  });
  it("declares a gap when the last page crosses the findings limit", async () => {
    const page = {
      imageScanStatus: { status: "COMPLETE" },
      imageScanFindings: { findings: Array.from({ length: ECR_FINDINGS_MAX + 1 }, () => ({})) },
    };
    const r = await readEcr(fake(answering(page)), { ...tick, maxCalls: 50 });
    expect(r.gaps).toEqual([{ reason: "findings_truncated", count: 1 }]);
    expect(r.findings.has(D("a"))).toBe(false);
  });

  it("does not date a package with a different repository's scan of the same digest", async () => {
    const r = await readEcr(
      fake({
        async describeImages(repo) {
          await Promise.resolve();
          return { imageDetails: [image(repo, D("a"), repo === "app" ? { imageScanFindingsSummary: undefined } : {})] };
        },
        async describeImageScanFindings(repo) {
          await Promise.resolve();
          if (repo !== "app") return { imageScanStatus: { status: "IN_PROGRESS" } };
          return {
            imageScanStatus: { status: "COMPLETE" },
            imageScanFindings: {
              findings: [
                {
                  uri: "https://security-tracker.debian.org/tracker/test",
                  attributes: [
                    { key: "package_name", value: "openssl" },
                    { key: "package_version", value: "3.0.11-1~deb12u1" },
                  ],
                },
              ],
            },
          };
        },
      }),
      { mode: "sweep", running: tick.running, maxCalls: 50 },
    );
    expect(ecrBasicPackages(r)).toEqual({ rows: [], unusable: 1 });
  });

  it("the reproduced case: IN_PROGRESS with a malformed finding", async () => {
    const r = await readEcr(
      fake(answering({ imageScanStatus: { status: "IN_PROGRESS" }, imageScanFindings: { findings: [{ name: 42 }] } })),
      { ...tick, maxCalls: 50 },
    );
    expect([...r.findings]).toEqual([]);
    expect(r.complete).toBe(false);
  });
});

describe("readEcr: the tick never states a scan-on-push it did not read", () => {
  it("in a BASIC registry the tick leaves scanning absent", async () => {
    const r = await readEcr(fake(), {
      mode: "tick",
      pushed: new Map([["app", new Set([D("a")])]]),
      running: new Set(),
      maxCalls: 50,
    });
    expect(r.registry.scanType).toBe("BASIC");
    expect(r.images.length).toBeGreaterThan(0);
    expect(r.images.every((i) => i.scanning === undefined)).toBe(true);
  });
  it("in an ENHANCED registry the tick states scanning", async () => {
    const r = await readEcr(
      fake({
        async getRegistryScanningConfiguration() {
          await Promise.resolve();
          return { scanningConfiguration: { scanType: "ENHANCED" } };
        },
      }),
      { mode: "tick", pushed: new Map([["app", new Set([D("a")])]]), running: new Set(), maxCalls: 50 },
    );
    expect(r.images.every((i) => i.scanning === true)).toBe(true);
  });
  it("when the scan type was not read, the sweep states only a read scan-on-push", async () => {
    const r = await readEcr(
      fake({
        async getRegistryScanningConfiguration() {
          await Promise.resolve();
          throw Object.assign(new Error("x"), { name: "ThrottlingException" });
        },
      }),
      { mode: "sweep", running: new Set(), maxCalls: 50 },
    );
    const byDigest = new Map(r.images.map((i) => [i.digest, i]));
    expect(byDigest.get(D("a"))?.scanning).toBe(true);
    expect(byDigest.get(D("c"))?.scanning).toBeUndefined();
  });
});

describe("the repository policy reader's list operation", () => {
  it("still lists with DescribeRepositories", () => {
    expect(ECR_POLICY_SPEC.list.api).toBe("ecr:DescribeRepositories");
  });
});

describe("readEcr: a large registry", () => {
  const hex = (n: number) => `sha256:${n.toString(16).padStart(64, "0")}`;
  const names = (n: number) => Array.from({ length: n }, (_, i) => `team/app-${i}`);
  // `running` repositories hold one running image each, among `all` repositories.
  const large = (all: number, o: { gone?: ReadonlySet<string>; log?: string[] } = {}): EcrReads => {
    let now = 0;
    const air = async <T>(what: string, out: () => T): Promise<T> => {
      o.log?.push(what);
      now += 1;
      most = Math.max(most, now);
      await new Promise((r) => setImmediate(r));
      now -= 1;
      return out();
    };
    return fake({
      describeRepositories: (t) =>
        air("repos", () => {
          const from = Number(t ?? "0");
          const page = names(all).slice(from, from + 100);
          return {
            repositories: page.map((repositoryName) => ({ repositoryName, registryId: ACCT })),
            ...(from + 100 < all ? { nextToken: String(from + 100) } : {}),
          };
        }),
      describeImages: (repo, digests) =>
        air(`images:${digests === undefined ? "all" : digests.length}`, () => {
          if (digests?.some((d) => o.gone?.has(d)))
            throw Object.assign(new Error("x"), { name: "ImageNotFoundException" });
          const own = hex(Number(repo.split("-")[1]));
          return { imageDetails: (digests ?? [own]).map((d) => image(repo, d)) };
        }),
      describeImageScanFindings: () =>
        air("findings", () => ({
          imageScanStatus: { status: "COMPLETE" },
          imageScanFindings: { findings: [{ name: "CVE-1", severity: "HIGH" }] },
        })),
    });
  };
  let most = 0;

  it("reads what runs, and its findings, before the rest of the registry", async () => {
    const running = new Set([hex(150), hex(199)]);
    const runningIn = new Map([
      ["team/app-150", new Set([hex(150)])],
      ["team/app-199", new Set([hex(199)])],
    ]);
    const log: string[] = [];
    // The calls end long before 200 repositories are listed.
    const r = await readEcr(large(200, { log }), { mode: "sweep", running, runningIn, maxCalls: 20 });
    expect([...r.findings.keys()].sort()).toEqual([...running].sort());
    expect(log.indexOf("findings")).toBeLessThan(log.indexOf("images:all"));
    // What was not listed is still said.
    expect(r.gaps.map((g) => g.reason)).toEqual(["budget"]);
    expect(r.complete).toBe(false);
  });

  it("grows its calls with the repositories up to the ceiling, reads a few at a time and answers in order", async () => {
    most = 0;
    const running = new Set(Array.from({ length: 300 }, (_, i) => hex(i)));
    const req = { mode: "sweep", running, maxCalls: 320 } as const;
    const r = await readEcr(large(300), { ...req, callCeiling: 5_000 });
    expect(r.gaps).toEqual([]);
    expect(r.complete).toBe(true);
    expect(r.findings.size).toBe(300);
    expect(r.images.map((i) => i.repository)).toEqual(names(300));
    expect(most).toBeGreaterThan(1);
    expect(most).toBeLessThanOrEqual(4);
    const cut = await readEcr(large(300), { ...req, callCeiling: 400 });
    expect(cut.calls).toBe(400);
    expect(cut.gaps.map((g) => g.reason)).toEqual(["budget"]);
  });

  it("a running image deleted from its repository does not hide the others beside it", async () => {
    const digests = Array.from({ length: 9 }, (_, i) => hex(i));
    const r = await readEcr(large(1, { gone: new Set([hex(4)]) }), {
      mode: "sweep",
      running: new Set(digests),
      runningIn: new Map([["team/app-0", new Set(digests)]]),
      maxCalls: 100,
    });
    expect(r.gaps).toEqual([]);
    expect([...r.findings.keys()].sort()).toEqual(digests.filter((d) => d !== hex(4)).sort());
  });
});
