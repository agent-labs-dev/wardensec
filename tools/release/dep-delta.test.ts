import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { BUILDKIT_IMAGE } from "./build.js";
import * as pins from "./builder-pins.js";
import {
  DepDeltaError,
  depDelta,
  packumentTime,
  RELEASE_AGE_FLOOR_DAYS,
  registryTimes,
  registryUrl,
} from "./dep-delta.js";
import { provenance } from "./provenance.js";

// Added, removed and changed packages listed from two lockfile fixtures, with
// version, publication time and integrity; a package younger than 7 days before the tag fails; the toolchain and both
// base images are compared with the previous release's provenance. Publication times are recorded registry vectors.

const PACKUMENTS = JSON.parse(
  readFileSync(new URL("./__fixtures__/registry/packuments.json", import.meta.url), "utf8"),
) as Record<string, unknown>;
const published = (name: string, version: string) => packumentTime(PACKUMENTS[name], version);

const TAG = Date.parse("2026-10-05T00:00:00Z") / 1000;
const COMMIT = "0123456789abcdef0123456789abcdef01234567";
const NODE = `docker.io/library/node:22.22.1-bookworm-slim@sha256:${"4".repeat(64)}`;
const RUNTIME = `gcr.io/distroless/nodejs22-debian12:nonroot@sha256:${"1".repeat(64)}`;
const dockerfile = (node = NODE) => `ARG NODE_IMAGE=${node}\nARG RUNTIME_IMAGE=${RUNTIME}\nFROM \${NODE_IMAGE}\n`;
const integrity = (s: string) => `sha512-${Buffer.from(s.padEnd(64, "=")).toString("base64")}`;

type Pkg = { version: string; integrity?: string; resolved?: string };
function lock(pkgs: Record<string, Pkg>): Buffer {
  const packages: Record<string, unknown> = { "": { name: "fixture", version: "0.0.0" } };
  for (const [path, p] of Object.entries(pkgs)) {
    const name = path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
    packages[path] = {
      version: p.version,
      resolved: p.resolved ?? `https://registry.npmjs.org/${name}/-/${name.split("/").pop()}-${p.version}.tgz`,
      integrity: p.integrity ?? integrity(`${name}@${p.version}`),
    };
  }
  return Buffer.from(JSON.stringify({ name: "fixture", lockfileVersion: 3, packages }, null, 2));
}

const BASE = {
  "node_modules/typescript": { version: "5.9.2" },
  "node_modules/esbuild": { version: "0.25.0" },
  "node_modules/left-pad-fixture": { version: "1.0.0" },
  "node_modules/@scope/util-fixture": { version: "2.0.0" },
};
const SETUP = { "node_modules/@scope/util-fixture": { version: "2.0.0" } };

function prevRelease(root = lock(BASE), setup = lock(SETUP), node = NODE) {
  const lockfiles = [
    { path: "package-lock.json", bytes: root },
    { path: "setup/package-lock.json", bytes: setup },
  ];
  vi.spyOn(pins, "pinnedBuilder").mockReturnValue(null);
  const prov = provenance({
    commit: COMMIT,
    sourceDateEpoch: 1_760_000_000,
    dockerfile: dockerfile(node),
    lockfiles,
    files: [{ name: "release.json", sha256: "a".repeat(64) }],
    images: { "linux/amd64": `sha256:${"1".repeat(64)}`, "linux/arm64": `sha256:${"2".repeat(64)}` },
    builders: [{ id: "ci", digest_set_sha256: "c".repeat(64) }],
  });
  return { provenance: prov, lockfiles };
}

const next = (root: Record<string, Pkg>, setup: Record<string, Pkg> = SETUP, node = NODE) => ({
  lockfiles: [
    { path: "package-lock.json", bytes: lock(root) },
    { path: "setup/package-lock.json", bytes: lock(setup) },
  ],
  dockerfile: dockerfile(node),
});

describe("dependency delta", () => {
  it("is empty, and passes, when nothing changed", () => {
    const d = depDelta({ prev: prevRelease(), next: next(BASE), tagTime: TAG, published });
    expect(d.ok).toBe(true);
    expect(d.packages).toEqual([]);
    expect(d.toolchain).toEqual([]);
    expect(d.text).toBe("dependency-delta packages 0 toolchain 0\nfloor 7 days before 2026-10-05T00:00:00Z ok\nend\n");
  });

  it("lists added, removed and changed packages with version, publication time and integrity", () => {
    const d = depDelta({
      prev: prevRelease(),
      next: next(
        {
          ...BASE,
          "node_modules/left-pad-fixture": { version: "1.1.0" },
          "node_modules/@scope/util-fixture": { version: "2.0.1" },
        },
        {},
      ),
      tagTime: TAG,
      published,
    });
    expect(d.ok).toBe(true);
    expect(
      d.packages.map((p) => [p.kind, p.lockfile, `${p.name}@${p.version}`, p.published, p.problem ?? null]),
    ).toEqual([
      ["added", "package-lock.json", "@scope/util-fixture@2.0.1", "2026-09-20T00:00:00.000Z", null],
      ["removed", "package-lock.json", "@scope/util-fixture@2.0.0", null, null],
      ["added", "package-lock.json", "left-pad-fixture@1.1.0", "2026-09-01T08:30:00.000Z", null],
      ["removed", "package-lock.json", "left-pad-fixture@1.0.0", null, null],
      ["removed", "setup/package-lock.json", "@scope/util-fixture@2.0.0", null, null],
    ]);
    expect(d.text).toContain(
      `added package-lock.json left-pad-fixture@1.1.0 ${integrity("left-pad-fixture@1.1.0")} published 2026-09-01T08:30:00.000Z\n`,
    );
    expect(d.text).toContain(
      `removed setup/package-lock.json @scope/util-fixture@2.0.0 ${integrity("@scope/util-fixture@2.0.0")}\n`,
    );
  });

  it(`fails a package published less than ${RELEASE_AGE_FLOOR_DAYS} days before the tag, naming it`, () => {
    const d = depDelta({
      prev: prevRelease(),
      next: next({ ...BASE, "node_modules/left-pad-fixture": { version: "1.2.0" } }),
      tagTime: TAG,
      published,
    });
    expect(d.ok).toBe(false);
    expect(d.failed.map((p) => [p.name, p.version, p.problem])).toEqual([["left-pad-fixture", "1.2.0", "young"]]);
    expect(d.text).toContain("left-pad-fixture@1.2.0");
    expect(d.text).toContain(" YOUNG\n");
    expect(d.text).toContain("floor 7 days before 2026-10-05T00:00:00Z FAILED 1\n");
    // Exactly seven days old passes; one second younger does not.
    const at = Date.parse("2026-09-30T12:00:00.000Z") / 1000 + RELEASE_AGE_FLOOR_DAYS * 86_400;
    const run = (t: number) =>
      depDelta({
        prev: prevRelease(),
        next: next({ ...BASE, "node_modules/left-pad-fixture": { version: "1.2.0" } }),
        tagTime: t,
        published,
      }).ok;
    expect(run(at)).toBe(true);
    expect(run(at - 1)).toBe(false);
  });

  it("fails what it cannot prove: no publication time, no integrity, or not from the pinned registry", () => {
    const d = depDelta({
      prev: prevRelease(),
      next: next({
        ...BASE,
        "node_modules/never-published-fixture": { version: "1.0.0" },
        "node_modules/no-integrity-fixture": { version: "1.0.0", integrity: "" },
        "node_modules/tarball-fixture": { version: "1.0.0", resolved: "https://example.invalid/t.tgz" },
      }),
      tagTime: TAG,
      published: (name) => (name === "never-published-fixture" ? null : "2020-01-01T00:00:00.000Z"),
    });
    expect(d.ok).toBe(false);
    expect(d.failed.map((p) => [p.name, p.problem])).toEqual([
      ["never-published-fixture", "no-time"],
      ["no-integrity-fixture", "no-integrity"],
      ["tarball-fixture", "not-registry"],
    ]);
  });

  it("refuses the same version with a different integrity hash", () => {
    expect(() =>
      depDelta({
        prev: prevRelease(),
        next: next({ ...BASE, "node_modules/left-pad-fixture": { version: "1.0.0", integrity: integrity("other") } }),
        tagTime: TAG,
        published,
      }),
    ).toThrow(/left-pad-fixture@1\.0\.0: integrity changed/);
  });

  it("refuses previous lockfiles that are not the ones the previous provenance names", () => {
    const prev = prevRelease();
    const other = prevRelease(lock({ ...BASE, "node_modules/left-pad-fixture": { version: "1.1.0" } }));
    const swapped = { provenance: prev.provenance, lockfiles: other.lockfiles };
    expect(() => depDelta({ prev: swapped, next: next(BASE), tagTime: TAG, published })).toThrow(DepDeltaError);
    expect(() => depDelta({ prev: swapped, next: next(BASE), tagTime: TAG, published })).toThrow(
      /package-lock\.json: not the lockfile the previous provenance names/,
    );
  });

  it("compares the toolchain and both base images with the previous provenance; the compiler gets the floor too", () => {
    const d = depDelta({
      prev: prevRelease(),
      next: next(
        { ...BASE, "node_modules/typescript": { version: "5.9.3" } },
        SETUP,
        `docker.io/library/node:22.22.2-bookworm-slim@sha256:${"5".repeat(64)}`,
      ),
      tagTime: TAG,
      published,
    });
    expect(d.toolchain.map((t) => t.item)).toEqual(["NODE_IMAGE", "typescript"]);
    expect(d.text).toContain(`toolchain NODE_IMAGE ${NODE} -> docker.io/library/node:22.22.2-bookworm-slim@sha256:`);
    expect(d.text).not.toContain(`toolchain buildkit`);
    expect(d.packages.map((p) => `${p.kind} ${p.name}@${p.version}`)).toEqual([
      "added typescript@5.9.3",
      "removed typescript@5.9.2",
    ]);
    expect(d.ok).toBe(true);
    expect(BUILDKIT_IMAGE).toContain("@sha256:");
  });

  it("lists every package for a first release and applies the floor to all of them", () => {
    const d = depDelta({ prev: null, next: next(BASE), tagTime: TAG, published });
    expect(d.packages.filter((p) => p.kind === "added")).toHaveLength(5);
    expect(d.toolchain.map((t) => t.item)).toEqual([
      "NODE_IMAGE",
      "RUNTIME_IMAGE",
      "buildkit",
      "emulator",
      "frontend",
      "typescript",
      "esbuild",
    ]);
    // esbuild has no recorded time: a first release cannot prove its age either.
    expect(d.failed.map((p) => `${p.name} ${p.problem}`)).toEqual(["esbuild no-time"]);
  });

  it("refuses a name or version that could break a line of the printout", () => {
    expect(() =>
      depDelta({
        prev: prevRelease(),
        next: next({ ...BASE, "node_modules/bad\nname": { version: "1.0.0" } }),
        tagTime: TAG,
        published,
      }),
    ).toThrow(DepDeltaError);
  });
});

describe("registry times", () => {
  it("reads a version's time from a recorded packument and nothing else", () => {
    expect(packumentTime(PACKUMENTS["left-pad-fixture"], "1.1.0")).toBe("2026-09-01T08:30:00.000Z");
    expect(packumentTime(PACKUMENTS["left-pad-fixture"], "9.9.9")).toBeNull();
    expect(packumentTime(PACKUMENTS["left-pad-fixture"], "created")).toBeNull();
    expect(packumentTime({ time: { "1.0.0": "yesterday" } }, "1.0.0")).toBeNull();
    expect(packumentTime(null, "1.0.0")).toBeNull();
  });

  it("asks only the pinned registry, scoped names encoded, once per package", async () => {
    expect(registryUrl("@scope/util-fixture")).toBe("https://registry.npmjs.org/@scope%2futil-fixture");
    const asked: string[] = [];
    const times = await registryTimes(
      [
        { name: "left-pad-fixture", version: "1.1.0" },
        { name: "left-pad-fixture", version: "1.2.0" },
        { name: "@scope/util-fixture", version: "2.0.1" },
      ],
      (url) => {
        asked.push(url);
        const name = decodeURIComponent(url.slice("https://registry.npmjs.org/".length));
        return Promise.resolve(PACKUMENTS[name] ?? null);
      },
    );
    expect(asked).toEqual([
      "https://registry.npmjs.org/left-pad-fixture",
      "https://registry.npmjs.org/@scope%2futil-fixture",
    ]);
    expect(times).toEqual({
      "left-pad-fixture@1.1.0": "2026-09-01T08:30:00.000Z",
      "left-pad-fixture@1.2.0": "2026-09-30T12:00:00.000Z",
      "@scope/util-fixture@2.0.1": "2026-09-20T00:00:00.000Z",
    });
  });
});
