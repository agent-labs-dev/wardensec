import { describe, expect, it } from "vitest";
import {
  buildImageRecords,
  declaredVersion,
  type ImageMapEntry,
  type PullThroughRule,
  parseImageRef,
  parseTag,
  registryClass,
  scanSilence,
} from "./images.js";
import { IMAGE_REGISTRY_CLASSES, imageRaw } from "./inventory.js";

// Registry class, declared versions of curated official images, and the scan-silence rule, over images the collectors
// read.

const ACCT = "111122223333";
const OTHER = "999988887777";
const D1 = `sha256:${"a".repeat(64)}`;
const D2 = `sha256:${"b".repeat(64)}`;
const D3 = `sha256:${"c".repeat(64)}`;
const ptc: PullThroughRule[] = [
  { prefix: "docker-hub", upstream: "registry-1.docker.io" },
  { prefix: "quay", upstream: "quay.io" },
];
const ctx = { account: ACCT, region: "eu-west-1", ptc };
const map: ImageMapEntry[] = [
  { image: "docker.io/library/php", cpe: "php:php", grammar: { parts: 3, variants: ["apache", "fpm-alpine"] } },
  { image: "docker.io/library/nginx", cpe: "f5:nginx", grammar: { parts: 3 } },
  { image: "docker.io/library/postgres", cpe: "postgresql:postgresql", grammar: { parts: 2 } },
];
const ecrHost = (a: string) => `${a}.dkr.ecr.eu-west-1.amazonaws.com`;
const parsed = (ref: string) => {
  const p = parseImageRef(ref);
  if (p === null) throw new Error(`unparsed ${ref}`);
  return p;
};

describe("registry class", () => {
  it("is a closed set with the five design classes", () => {
    for (const c of ["ecr_private", "ecr_other_account", "ecr_pull_through", "public_other", "unknown"])
      expect(IMAGE_REGISTRY_CLASSES).toContain(c);
  });
  it("classifies each source", () => {
    const cls = (ref: string) => registryClass(parsed(ref), ctx);
    expect(cls(`${ecrHost(ACCT)}/app:1`)).toBe("ecr_private");
    expect(cls(`${ecrHost(OTHER)}/app:1`)).toBe("ecr_other_account");
    expect(cls(`${ecrHost(ACCT)}/docker-hub/library/php:8.2.1`)).toBe("ecr_pull_through");
    expect(cls(`${ecrHost(ACCT)}/docker-hubby/library/php:8.2.1`)).toBe("ecr_private");
    expect(cls(`${ecrHost(OTHER)}/docker-hub/library/php:8.2.1`)).toBe("ecr_other_account");
    expect(cls("php:8.2.1")).toBe("public_other");
    expect(cls("ghcr.io/org/app:1")).toBe("public_other");
    expect(cls("public.ecr.aws/nginx/nginx:1")).toBe("ecr_public");
    expect(cls("registry.corp.example/app:1")).toBe("unknown");
    expect(cls("localhost:5000/app")).toBe("unknown");
    expect(cls("123456789012.dkr.ecr.eu-west-1.amazonaws.com.evil.example/app")).toBe("unknown");
    expect(cls("111122223333.dkr.ecr.eu-west-1.amazonaws.example/app")).toBe("unknown");
  });
  it("matches a pull-through rule only in the region it was read in", () => {
    const east = `${ACCT}.dkr.ecr.us-east-1.amazonaws.com/docker-hub/library/php:8.9.99`;
    const eastCtx = { account: ACCT, region: "us-east-1", ptc };
    const west = `${ecrHost(ACCT)}/docker-hub/library/php:8.9.99`;
    expect(registryClass(parsed(east), eastCtx)).toBe("ecr_pull_through");
    // eu-west-1 has no such rule: that path is a private repository named like the cache.
    expect(registryClass(parsed(west), eastCtx)).toBe("ecr_private");
    expect(declaredVersion(parsed(west), eastCtx, map)).toBeNull();
    expect(declaredVersion(parsed(east), eastCtx, map)?.version).toBe("8.9.99");
  });
  it("does not trust a host that merely contains an account id", () => {
    expect(registryClass(parsed(`${ACCT}.dkr.ecr.eu-west-1.amazonaws.com.attacker.example/x:1`), ctx)).toBe("unknown");
    expect(registryClass(parsed(`x${ACCT}.dkr.ecr.eu-west-1.amazonaws.com/x:1`), ctx)).toBe("unknown");
  });
});

describe("parseImageRef", () => {
  it("splits host, path, tag and digest", () => {
    expect(parseImageRef(`${ecrHost(ACCT)}/team/app:1.2@${D1}`)).toEqual({
      host: ecrHost(ACCT),
      path: "team/app",
      tag: "1.2",
      digest: D1,
    });
    expect(parseImageRef("php:8.2.1")).toEqual({ host: "docker.io", path: "library/php", tag: "8.2.1" });
    expect(parseImageRef("index.docker.io/me/app")).toEqual({ host: "docker.io", path: "me/app" });
    expect(parseImageRef(`php@${D1}`)).toEqual({ host: "docker.io", path: "library/php", digest: D1 });
    expect(parseImageRef("localhost:5000/app:2")).toEqual({ host: "localhost:5000", path: "app", tag: "2" });
  });
  it("refuses a hostile corpus", () => {
    const hostile = [
      "",
      " php:8.2.1",
      "php:8.2.1 ",
      "php:8.2.1\n",
      "php:\u0000",
      "PHP:8",
      "php:",
      "php@sha256:short",
      `php@${D1.toUpperCase()}`,
      "a//b:1",
      "/a:1",
      "a/:1",
      "php:8.2.1:9",
      "php:-8",
      "php:.8",
      `php:${"x".repeat(129)}`,
      `${"a".repeat(600)}:1`,
      "ph‮p:1",
      "ph p:1",
      "php:8;rm -rf /",
      "php:$(id)",
      "../etc:1",
      "a/../b:1",
      "a/./b:1",
    ];
    for (const h of hostile) expect(parseImageRef(h), JSON.stringify(h)).toBeNull();
    expect(parseImageRef(42)).toBeNull();
    expect(parseImageRef(undefined)).toBeNull();
  });
});

describe("parseTag: the image map's exact grammar", () => {
  const three = { parts: 3 as const };
  const withVariants = { parts: 3 as const, variants: ["apache", "fpm-alpine"] };
  it("accepts exactly the grammar", () => {
    expect(parseTag("8.2.1", three)).toEqual({ version: "8.2.1" });
    expect(parseTag("0.0.0", three)).toEqual({ version: "0.0.0" });
    expect(parseTag("8.2.1-apache", withVariants)).toEqual({ version: "8.2.1", variant: "apache" });
    expect(parseTag("16.4", { parts: 2 })).toEqual({ version: "16.4" });
  });
  it("gives none outside it", () => {
    const bad: [string, Parameters<typeof parseTag>[1]][] = [
      ["latest", three],
      ["8", three],
      ["8.2", three],
      ["8.2.1.4", three],
      ["v8.2.1", three],
      ["08.2.1", three],
      ["8.02.1", three],
      ["8.2.1-", withVariants],
      ["8.2.1-apache", three],
      ["8.2.1-rc1", withVariants],
      ["8.2.1-APACHE", withVariants],
      ["8.2.1-apache-extra", withVariants],
      ["8.2.1_apache", withVariants],
      ["8.2.1 ", three],
      ["8.2.", three],
      [".8.2", three],
      ["8..2", three],
      ["8.2.1+build", three],
      ["99999.1.1", three],
      ["8.2.1\u0000", three],
      ["８.2.1", three],
      ["8.2", { parts: 3 }],
      ["16", { parts: 2 }],
      ["16.4.1", { parts: 2 }],
    ];
    for (const [tag, g] of bad) expect(parseTag(tag, g), JSON.stringify(tag)).toBeNull();
  });
});

describe("declared version", () => {
  it("is likely, from a curated official image with a tag in grammar", () => {
    expect(declaredVersion(parsed("php:8.2.1-apache"), ctx, map)).toEqual({
      image: "docker.io/library/php",
      cpe: "php:php",
      version: "8.2.1",
      variant: "apache",
      confidence: "likely",
      source: "declared",
    });
    expect(declaredVersion(parsed("docker.io/library/nginx:1.25.3"), ctx, map)?.version).toBe("1.25.3");
    expect(declaredVersion(parsed("postgres:16.4"), ctx, map)?.cpe).toBe("postgresql:postgresql");
  });
  it("reads an official image through a pull-through cache", () => {
    const d = declaredVersion(parsed(`${ecrHost(ACCT)}/docker-hub/library/nginx:1.25.3`), ctx, map);
    expect(d?.image).toBe("docker.io/library/nginx");
    expect(d?.version).toBe("1.25.3");
  });
  it("gives none for a digest-only ref, an out-of-grammar tag, an unknown image or a look-alike", () => {
    expect(declaredVersion(parsed(`php@${D1}`), ctx, map)).toBeNull();
    expect(declaredVersion(parsed("php:latest"), ctx, map)).toBeNull();
    expect(declaredVersion(parsed("php:8.2"), ctx, map)).toBeNull();
    expect(declaredVersion(parsed("php"), ctx, map)).toBeNull();
    expect(declaredVersion(parsed("mycorp/php:8.2.1"), ctx, map)).toBeNull();
    expect(declaredVersion(parsed("evil.example/library/php:8.2.1"), ctx, map)).toBeNull();
    expect(declaredVersion(parsed(`${ecrHost(ACCT)}/library/php:8.2.1`), ctx, map)).toBeNull();
    expect(declaredVersion(parsed(`${ecrHost(OTHER)}/docker-hub/library/php:8.2.1`), ctx, map)).toBeNull();
    expect(declaredVersion(parsed("ghcr.io/library/php:8.2.1"), ctx, map)).toBeNull();
    expect(declaredVersion(parsed("quay.io/library/php:8.2.1"), ctx, map)).toBeNull();
  });
  it("is never produced for a private image whose repository is named like an official one", () => {
    expect(declaredVersion(parsed(`${ecrHost(ACCT)}/php:8.2.1`), ctx, map)).toBeNull();
  });
  it("accepts a tag next to a digest as the same declaration", () => {
    expect(declaredVersion(parsed(`php:8.2.1@${D1}`), ctx, map)?.version).toBe("8.2.1");
  });
});

describe("scanSilence: basic scanning covers only advisories older than the scan", () => {
  const done = "2026-10-10T12:00:00.000Z";
  it("counts for an advisory first seen before the scan completed", () => {
    expect(scanSilence({ status: "COMPLETE", completedAt: done }, "2026-10-09T00:00:00.000Z")).toEqual({
      counts: true,
    });
  });
  it("does not count for an advisory seen at or after the scan", () => {
    expect(scanSilence({ status: "COMPLETE", completedAt: done }, done)).toEqual({
      counts: false,
      reason: "scanned_before_advisory",
    });
    expect(scanSilence({ status: "COMPLETE", completedAt: done }, "2026-10-11T00:00:00Z")).toEqual({
      counts: false,
      reason: "scanned_before_advisory",
    });
  });
  it("does not count without a finished scan or a valid time", () => {
    expect(scanSilence({ status: "FAILED", completedAt: done }, "2026-10-01T00:00:00Z").counts).toBe(false);
    expect(scanSilence({ status: "IN_PROGRESS" }, "2026-10-01T00:00:00Z")).toEqual({
      counts: false,
      reason: "scan_not_complete",
    });
    expect(scanSilence({ status: "COMPLETE" }, "2026-10-01T00:00:00Z")).toEqual({ counts: false, reason: "no_scan" });
    expect(scanSilence({ status: "COMPLETE", completedAt: "soon" }, "2026-10-01T00:00:00Z")).toEqual({
      counts: false,
      reason: "bad_time",
    });
    expect(scanSilence({ status: "COMPLETE", completedAt: done }, "not a date")).toEqual({
      counts: false,
      reason: "bad_time",
    });
    expect(scanSilence(undefined, "2026-10-01T00:00:00Z")).toEqual({ counts: false, reason: "no_scan" });
  });
});

describe("buildImageRecords", () => {
  const ecr = [
    {
      repository: "app",
      registryId: ACCT,
      digest: D1,
      tags: ["1.0"],
      pushedAt: "2026-10-01T00:00:00.000Z",
      lastPull: "2026-10-20T00:00:00.000Z",
      scanStatus: "COMPLETE",
      scanCompletedAt: "2026-10-01T00:05:00.000Z",
      scanning: true,
    },
    {
      repository: "docker-hub/library/php",
      registryId: ACCT,
      digest: D2,
      tags: ["8.2.1-apache"],
      scanning: false,
    },
  ];
  const tasks = [
    {
      task: "arn:aws:ecs:eu-west-1:111122223333:task/c/t1",
      cluster: "arn:aws:ecs:eu-west-1:111122223333:cluster/c",
      containers: [
        { image: `${ecrHost(ACCT)}/app:1.0`, digest: D1 },
        { image: "nginx:1.25.3", digest: D3 },
        { image: "nginx:1.25.3", digest: "latest" },
      ],
    },
  ];
  const out = buildImageRecords({ account: ACCT, region: "eu-west-1", ptc, map, ecr, tasks });

  it("joins ECR and ECS images by digest and emits rows the inventory accepts", () => {
    const byDigest = new Map(out.records.map((r) => [r.row.digest, r]));
    expect([...byDigest.keys()].sort()).toEqual([D1, D2, D3]);
    const a = byDigest.get(D1);
    expect(a?.row.registry_class).toBe("ecr_private");
    expect(a?.row.scan_completed_at).toBe("2026-10-01T00:05:00.000Z");
    expect(a?.row.running_in).toEqual(["ecs:arn:aws:ecs:eu-west-1:111122223333:task/c/t1"]);
    expect(a?.registry_scanning).toBe(true);
    expect(a?.declared).toBeNull();
    for (const r of out.records) expect(imageRaw(r.row)).not.toBeNull();
  });
  it("derives a declared version only from a curated official image", () => {
    const byDigest = new Map(out.records.map((r) => [r.row.digest, r]));
    expect(byDigest.get(D2)?.row.registry_class).toBe("ecr_pull_through");
    expect(byDigest.get(D2)?.declared?.version).toBe("8.2.1");
    expect(byDigest.get(D3)?.row.registry_class).toBe("public_other");
    expect(byDigest.get(D3)?.declared?.cpe).toBe("f5:nginx");
    expect(byDigest.get(D3)?.row.running_in).toHaveLength(1);
  });
  it("a cache-named path in a region whose rules were not read is a private repository, with no version", () => {
    // ptc was read in us-east-1; the task runs a eu-west-1 image under the same prefix.
    const o = buildImageRecords({
      account: ACCT,
      region: "us-east-1",
      ptc,
      map,
      ecr: [],
      tasks: [
        {
          task: "arn:aws:ecs:eu-west-1:111122223333:task/c/t9",
          cluster: "arn:aws:ecs:eu-west-1:111122223333:cluster/c",
          containers: [{ image: `${ecrHost(ACCT)}/docker-hub/library/php:8.9.99`, digest: D2 }],
        },
      ],
    });
    expect(o.records[0]?.row.registry_class).toBe("ecr_private");
    expect(o.records[0]?.declared).toBeNull();
  });
  it("counts a container with no usable digest and never invents a row", () => {
    expect(out.skipped).toEqual({ no_digest: 1 });
  });
  it("is deterministic and sorted", () => {
    const again = buildImageRecords({ account: ACCT, region: "eu-west-1", ptc, map, ecr: [...ecr].reverse(), tasks });
    expect(again).toEqual(out);
    expect(out.records.map((r) => r.row.digest)).toEqual([D1, D2, D3]);
  });
  it("keeps the later scan when two repositories hold one digest", () => {
    const o = buildImageRecords({
      account: ACCT,
      region: "eu-west-1",
      ptc,
      map,
      ecr: [
        {
          repository: "a",
          registryId: ACCT,
          digest: D1,
          tags: [],
          scanStatus: "COMPLETE",
          scanCompletedAt: "2026-10-01T00:00:00Z",
        },
        {
          repository: "b",
          registryId: ACCT,
          digest: D1,
          tags: [],
          scanStatus: "COMPLETE",
          scanCompletedAt: "2026-10-05T00:00:00Z",
        },
      ],
      tasks: [],
    });
    expect(o.records).toHaveLength(1);
    expect(o.records[0]?.row.scan_completed_at).toBe("2026-10-05T00:00:00Z");
  });
});
