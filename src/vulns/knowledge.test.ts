import { describe, expect, it } from "vitest";
import { T0, T1 } from "../model/__fixtures__/samples.js";
import {
  authoritativeFor,
  KNOWLEDGE_STATES,
  knowledgeStates,
  NONE_REASONS,
  type ResourceReads,
  reasonLabel,
} from "./knowledge.js";
import { ECOSYSTEMS } from "./purl.js";

// Exactly one knowledge state per running resource per run, computed from the reads, and absence is authoritative only
// for the source that lists that kind of software completely.

const base = (over: Partial<ResourceReads> = {}): ResourceReads => ({
  resource: "i-a",
  kind: "instance",
  region_read: true,
  ...over,
});

const one = (r: ResourceReads) => {
  const out = knowledgeStates([r]);
  expect(out).toHaveLength(1);
  const k = out[0];
  if (k === undefined) throw new Error("no state");
  return k;
};

describe("the closed lists", () => {
  it("names the six states and the closed none reasons", () => {
    expect(KNOWLEDGE_STATES).toEqual(["packages", "sbom", "scanner", "versions", "declared", "none"]);
    expect(NONE_REASONS).toEqual([
      "inspector_off",
      "inspector_not_scanning",
      "ssm_unmanaged",
      "inventory_stale",
      "registry_unscanned",
      "access_denied",
      "budget",
      "read_unfinished",
      "region_unread",
    ]);
  });
});

describe("every state from fixtures", () => {
  it("packages: SSM finished reading the OS package list", () => {
    const k = one(base({ ssm: { read: "complete", ecosystem: "deb", captured_at: T0 } }));
    expect(k).toMatchObject({ state: "packages", at: T0, reported_by: "instance" });
    expect(k.authoritative.ecosystems).toEqual(["deb"]);
  });
  it("sbom: an export's list", () => {
    expect(one(base({ kind: "image", sbom: { read: "complete", exported_at: T0 } }))).toMatchObject({
      state: "sbom",
      at: T0,
    });
  });
  it("scanner: only a scanner's findings, with the latest scan time", () => {
    const k = one(
      base({
        scanners: [
          { source: "inspector", read: "complete", status: "ACTIVE", last_scanned_at: T0 },
          { source: "ecr_basic", read: "complete", status: "ACTIVE", last_scanned_at: T1 },
        ],
      }),
    );
    expect(k).toMatchObject({ state: "scanner", at: T1 });
    expect(k.authoritative.ecosystems).toEqual([]);
  });
  it("versions: platform versions only, with AWS authoritative for what it reports", () => {
    const k = one(
      base({
        kind: "engine",
        versions: [
          { identity_class: "aws_engine", read: "complete", from: "aws" },
          { identity_class: "distro_kernel", read: "complete", from: "node" },
        ],
      }),
    );
    expect(k.state).toBe("versions");
    expect(k.authoritative.platforms).toEqual(["aws_engine"]);
  });
  it("declared: a curated official image's identity only", () => {
    expect(one(base({ kind: "image", declared: true })).state).toBe("declared");
  });
  it("none, with each closed reason", () => {
    const cases: [Partial<ResourceReads>, string][] = [
      [{ region_read: false, ssm: { read: "complete", ecosystem: "deb", captured_at: T0 } }, "region_unread"],
      [{ ssm: { read: "denied" } }, "access_denied"],
      [{ ssm: { read: "unfinished" } }, "read_unfinished"],
      [{ ssm: { read: "budget", ecosystem: "deb", captured_at: T0 } }, "budget"],
      [{ ssm: { read: "stale" } }, "inventory_stale"],
      [{ ssm: { read: "unmanaged" } }, "ssm_unmanaged"],
      [{ scanners: [{ source: "inspector", read: "off" }] }, "inspector_off"],
      [{ kind: "image", registry_scanning: false }, "registry_unscanned"],
      [{}, "read_unfinished"],
    ];
    for (const [over, reason] of cases) expect(one(base(over)), reason).toMatchObject({ state: "none", reason });
  });
  it("none: an Inspector that covers the resource but is not scanning it names the scan status", () => {
    const k = one(base({ scanners: [{ source: "inspector", read: "complete", status: "UNSUPPORTED_OS" }] }));
    expect(k).toMatchObject({ state: "none", reason: "inspector_not_scanning", scan_status: "UNSUPPORTED_OS" });
    const odd = one(base({ scanners: [{ source: "inspector", read: "complete", status: "SOMETHING_NEW\u202e" }] }));
    expect(odd).toMatchObject({ reason: "inspector_not_scanning", scan_status: "OTHER" });
  });
  it("prefers the strongest state when several sources read", () => {
    const k = one(
      base({
        ssm: { read: "complete", ecosystem: "rpm", captured_at: T0 },
        scanners: [{ source: "inspector", read: "complete", status: "ACTIVE", last_scanned_at: T1 }],
        versions: [{ identity_class: "ami", read: "complete", from: "aws" }],
      }),
    );
    expect(k.state).toBe("packages");
    expect(k.authoritative).toEqual({ ecosystems: ["rpm"], platforms: ["ami"] });
  });
});

describe("a resource never read is never 'packages'", () => {
  it("holds for every SSM outcome but a finished read with a capture time", () => {
    for (const read of ["unfinished", "denied", "budget", "stale", "unmanaged"] as const) {
      const k = one(base({ ssm: { read, ecosystem: "deb", captured_at: T0 } }));
      expect(k.state, read).not.toBe("packages");
      expect(k.authoritative.ecosystems, read).toEqual([]);
    }
    expect(one(base({ ssm: { read: "complete", ecosystem: "deb" } })).state).not.toBe("packages");
    expect(one(base({ ssm: { read: "complete", captured_at: T0 } })).state).not.toBe("packages");
    expect(one(base({ region_read: false, ssm: { read: "complete", ecosystem: "deb", captured_at: T0 } })).state).toBe(
      "none",
    );
  });
});

describe("authority", () => {
  it("SSM is never authoritative for a language ecosystem", () => {
    const k = one(base({ ssm: { read: "complete", ecosystem: "deb", windows: true, captured_at: T0 } }));
    for (const e of ["maven", "npm", "pypi", "golang", "cargo", "gem", "composer", "nuget"] as const) {
      expect(authoritativeFor(k, e)).toBe(false);
    }
    expect(authoritativeFor(k, "deb")).toBe(true);
    expect(authoritativeFor(k, "windows")).toBe(true);
    expect(authoritativeFor(k, "rpm")).toBe(false);
  });
  it("SBOMs and scanners are authoritative for nothing", () => {
    const k = one(
      base({
        kind: "image",
        sbom: { read: "complete", exported_at: T0 },
        scanners: [{ source: "ecr_basic", read: "complete", status: "ACTIVE", last_scanned_at: T0 }],
      }),
    );
    for (const e of ECOSYSTEMS) expect(authoritativeFor(k, e)).toBe(false);
    expect(k.authoritative.platforms).toEqual([]);
  });
  it("a version a node reports is never authoritative", () => {
    const k = one(base({ versions: [{ identity_class: "k8s", read: "complete", from: "node" }] }));
    expect(k.authoritative.platforms).toEqual([]);
    expect(k.reported_by).toBe("node");
  });
});

describe("one state per resource per run, deterministic", () => {
  it("merges duplicate reads of one resource conservatively and sorts by resource", () => {
    const out = knowledgeStates([
      base({ resource: "i-b" }),
      base({ resource: "i-a", ssm: { read: "complete", ecosystem: "deb", captured_at: T0 } }),
      base({ resource: "i-a", ssm: { read: "unfinished" } }),
    ]);
    expect(out.map((k) => k.resource)).toEqual(["i-a", "i-b"]);
    expect(out[0]?.state).not.toBe("packages");
  });
  it("gives byte-identical output for any input order", () => {
    const input = [
      base({ resource: "i-c", scanners: [{ source: "inspector", read: "complete", status: "NO_INVENTORY" }] }),
      base({ resource: "i-a", ssm: { read: "complete", ecosystem: "apk", captured_at: T0 } }),
      base({ resource: "i-b", kind: "image", declared: true }),
    ];
    expect(JSON.stringify(knowledgeStates(input))).toBe(JSON.stringify(knowledgeStates([...input].reverse())));
  });
});

describe("a scanner listing that stopped on a budget", () => {
  it("is 'could not tell: budget', never a clean answer", () => {
    const [k] = knowledgeStates([
      { resource: "i-1", kind: "instance", region_read: true, scanners: [{ source: "inspector", read: "budget" }] },
    ]);
    expect(k?.state).toBe("none");
    expect(k && reasonLabel(k)).toBe("budget");
  });
});
