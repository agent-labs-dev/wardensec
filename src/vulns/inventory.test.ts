import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ACCOUNT, REGION, RUN_ID, T0 } from "../model/__fixtures__/samples.js";
import { EVIDENCE_KINDS, KIND_COLLECTOR, sha256Hex } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../normalise/evidence.js";
import { HandleTable } from "../normalise/handles.js";
import { KIND_SPECS } from "../normalise/kinds.js";
import {
  contentHash,
  IMAGE_REGISTRY_CLASSES,
  InventoryStore,
  imageRaw,
  isImageDigest,
  isStrictAwsVersion,
  PACKAGE_REPORTERS,
  PACKAGE_SOURCES,
  type PackageRow,
  PLATFORM_IDENTITY_CLASSES,
  packageRaw,
  platformRaw,
} from "./inventory.js";

// The three inventory kinds, built by code from a source's rows, normalised through KIND_SPECS like every other kind,
// with every third-party string a handle.

const keyed = keyedHasher();
function ctx(): NormaliseContext {
  return {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: REGION,
    observed_at: T0,
    source: { api: "ssm:GetInventory", page: 1, response_sha256: sha256Hex("p") },
    keyed,
    handles: new HandleTable({ rng: seededRng(7) }),
  };
}

const HOSTILE = '%s%n{{.Env}}\u202elabel="x"} 1 $(id)';

function row(over: Partial<PackageRow> = {}): PackageRow {
  return {
    resource: "i-0123456789abcdef0",
    ecosystem: "deb",
    distro: "ubuntu-24.04",
    name: "openssl",
    version: "3.0.13-0ubuntu3.4",
    source: "ssm",
    captured_at: T0,
    reported_by: "instance",
    ...over,
  };
}

describe("the sw.* evidence kinds", () => {
  it("are registered, specified and vouched for by the vulns receipts rather than a collector receipt", () => {
    for (const k of ["sw.package", "sw.platform", "sw.image"] as const) {
      expect(EVIDENCE_KINDS).toContain(k);
      expect(KIND_SPECS[k]).toBeDefined();
      expect(KIND_COLLECTOR[k]).toBeNull();
    }
  });

  it("closes every enum the design names", () => {
    expect(PACKAGE_SOURCES).toEqual(["inspector", "ecr_basic", "ssm", "sbom", "declared"]);
    expect(PACKAGE_REPORTERS).toEqual(["instance", "node", "aws", "scanner"]);
    expect(PLATFORM_IDENTITY_CLASSES).toEqual(["k8s", "aws_engine", "cpe", "distro_kernel", "os", "ami"]);
    expect(IMAGE_REGISTRY_CLASSES.length).toBeGreaterThan(0);
  });
});

describe("sw.package", () => {
  it("normalises to keyed hashes and handles; the name and version never reach material as text", () => {
    const raw = packageRaw(row({ name: HOSTILE, version: HOSTILE }));
    expect(raw).not.toBeNull();
    const r = normaliseEvidence("sw.package", raw, ctx());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const text = JSON.stringify(r.record.material) + JSON.stringify(r.record.volatile);
    expect(text).not.toContain("%s");
    expect(text).not.toContain("{{");
    expect(text).not.toContain("label=");
    const purl = r.record.material.purl as Record<string, unknown>;
    expect(purl.ecosystem).toBe("deb");
    expect(purl.distro).toBe("ubuntu-24.04");
    expect(purl.name_h).toMatch(/^[0-9a-f]{32}$/);
    expect(purl.version_h).toMatch(/^[0-9a-f]{32}$/);
    expect(r.record.material.source).toBe("ssm");
    expect(r.record.material.reported_by).toBe("instance");
    expect(r.record.untrusted["material.purl.name"]).toMatch(/^STR#[0-9]+$/);
  });

  it("hashes the normalised name, so two spellings of one PyPI package join", () => {
    const a = normaliseEvidence(
      "sw.package",
      packageRaw(row({ ecosystem: "pypi", distro: undefined, name: "Py_YAML" })),
      ctx(),
    );
    const b = normaliseEvidence(
      "sw.package",
      packageRaw(row({ ecosystem: "pypi", distro: undefined, name: "py.yaml" })),
      ctx(),
    );
    expect(a.ok && b.ok).toBe(true);
    if (!a.ok || !b.ok) return;
    expect((a.record.material.purl as Record<string, unknown>).name_h).toBe(
      (b.record.material.purl as Record<string, unknown>).name_h,
    );
    expect(a.record.eid).toBe(b.record.eid);
  });

  it("keeps repository_url and the file-owner package as handles when given", () => {
    const r = normaliseEvidence(
      "sw.package",
      packageRaw(
        row({ ecosystem: "pypi", distro: undefined, repository_url: "https://x.invalid", file_owner: "python3-x" }),
      ),
      ctx(),
    );
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const purl = r.record.material.purl as Record<string, unknown>;
    expect(purl.repository_url_h).toMatch(/^[0-9a-f]{32}$/);
    expect(purl.file_owner_h).toMatch(/^[0-9a-f]{32}$/);
    expect(JSON.stringify(r.record.material)).not.toContain("x.invalid");
  });

  it("refuses rows outside the closed enums or the caps", () => {
    expect(packageRaw(row({ source: "shell" as never }))).toBeNull();
    expect(packageRaw(row({ reported_by: "me" as never }))).toBeNull();
    expect(packageRaw(row({ name: "" }))).toBeNull();
    expect(packageRaw(row({ version: "1".repeat(200) }))).toBeNull();
  });
});

describe("sw.platform", () => {
  it("keeps a version from an AWS API as a token when it passes the strict grammar", () => {
    for (const v of ["16.4", "6.2.6", "8.0.mysql_aurora.3.05.2", "python3.12", "eks.12", "OpenSearch_2.11"]) {
      expect(isStrictAwsVersion(v)).toBe(true);
    }
    const r = normaliseEvidence(
      "sw.platform",
      platformRaw({
        resource: "arn:aws:rds:us-east-1:123456789012:db:a",
        identity_class: "aws_engine",
        name: "rds/postgres",
        version: "16.4",
        reported_by: "aws",
      }),
      ctx(),
    );
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.record.material.version).toBe("16.4");
    expect(r.record.material.version_reported_h).toBeUndefined();
  });

  it("carries a version a node or instance reported as an untrusted handle, never a token", () => {
    const r = normaliseEvidence(
      "sw.platform",
      platformRaw({
        resource: "node-a",
        identity_class: "distro_kernel",
        name: "ubuntu/linux-aws",
        version: "5.15.0-1066-aws",
        reported_by: "node",
      }),
      ctx(),
    );
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.record.material.version).toBeUndefined();
    expect(r.record.material.version_reported_h).toMatch(/^[0-9a-f]{32}$/);
    expect(r.record.material.reported_by).toBe("node");
  });

  it("drops an AWS version that fails the grammar to a handle, and refuses names that are not tokens", () => {
    for (const v of ["", "16.4 ", "1..2", ".1", "a", "16.4\n", "x".repeat(65)])
      expect(isStrictAwsVersion(v)).toBe(false);
    const raw = platformRaw({
      resource: "r",
      identity_class: "aws_engine",
      name: "rds/postgres",
      version: "16.4;drop",
      reported_by: "aws",
    });
    expect(raw?.version).toBeUndefined();
    expect(raw?.version_reported).toBe("16.4;drop");
    expect(
      platformRaw({ resource: "r", identity_class: "os", name: "a b", version: "1", reported_by: "aws" }),
    ).toBeNull();
    expect(
      platformRaw({ resource: "r", identity_class: "bios" as never, name: "a", version: "1", reported_by: "aws" }),
    ).toBeNull();
  });
});

describe("sw.image", () => {
  const DIGEST = `sha256:${"ab".repeat(32)}`;
  it("keeps a valid digest literal and the ref as a handle", () => {
    expect(isImageDigest(DIGEST)).toBe(true);
    for (const bad of [`sha256:${"AB".repeat(32)}`, `sha256:${"ab".repeat(31)}`, `md5:${"ab".repeat(32)}`, ""]) {
      expect(isImageDigest(bad)).toBe(false);
    }
    const raw = imageRaw({
      digest: DIGEST,
      ref: `repo.invalid/${HOSTILE}:latest`,
      registry_class: "ecr_private",
      pushed_at: T0,
      last_pull: T0,
      scan_status: "COMPLETE",
      scan_completed_at: T0,
      running_in: ["pod-b", "pod-a"],
    });
    expect(raw).not.toBeNull();
    const r = normaliseEvidence("sw.image", raw, ctx());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.record.material.digest).toBe(DIGEST);
    expect(r.record.material.registry_class).toBe("ecr_private");
    expect(JSON.stringify(r.record.material)).not.toContain("repo.invalid");
    expect((r.record.material.running_in_h as unknown[]).length).toBe(2);
  });

  it("refuses an image without a trusted digest", () => {
    expect(imageRaw({ digest: "latest", ref: "x", registry_class: "ecr_private", running_in: [] })).toBeNull();
  });
});

describe("InventoryStore", () => {
  it("stores one package list per content hash, so hosts from one image share it", () => {
    const store = new InventoryStore();
    const rows = [row(), row({ name: "bash", version: "5.2.21-2ubuntu4" })];
    store.add("i-a", rows);
    store.add(
      "i-b",
      [...rows].reverse().map((r) => ({ ...r, resource: "i-b" })),
    );
    store.add("i-c", [row({ resource: "i-c", name: "zsh", version: "5.9" })]);
    expect(store.listCount).toBe(2);
    expect(store.rowsStored).toBe(3);
    expect(store.hashOf("i-a")).toBe(store.hashOf("i-b"));
    expect(store.hashOf("i-a")).not.toBe(store.hashOf("i-c"));
    expect(store.rowsFor("i-b")?.length).toBe(2);
  });

  it("content hash ignores order, resource and capture time, but not versions", () => {
    const a = [row(), row({ name: "bash" })];
    expect(contentHash(a)).toBe(
      contentHash([...a].reverse().map((r) => ({ ...r, resource: "x", captured_at: "2026-01-01T00:00:00Z" }))),
    );
    expect(contentHash(a)).not.toBe(contentHash([row({ version: "3.0.13-0ubuntu3.5" }), row({ name: "bash" })]));
  });
});

describe("quarantine of untrusted text in src/vulns", () => {
  it("no module logs, labels or pattern-matches with a regular expression", () => {
    const dir = new URL("./", import.meta.url);
    const files = readdirSync(dir).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"));
    expect(files.length).toBeGreaterThanOrEqual(5);
    for (const f of files) {
      const src = readFileSync(new URL(f, dir), "utf8");
      expect(src, f).not.toMatch(/from "\.\.\/log\.js"|from "\.\.\/obs\//);
      expect(src, f).not.toMatch(/console\.(log|info|warn|error)/);
      expect(src, f).not.toMatch(/new RegExp|\/[^/\n*]+\/[gimsuy]*\.(test|exec)\(|\.match\(|\.replace\(\//);
    }
  });
});

describe("sw.package fixed_version", () => {
  it("is a handle, never material text, and a control character refuses the row", () => {
    const raw = packageRaw(row({ source: "inspector", reported_by: "scanner", fixed_version: HOSTILE }));
    expect(raw?.fixed_version).toBe(HOSTILE);
    const r = normaliseEvidence("sw.package", raw, ctx());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(JSON.stringify(r.record.material)).not.toContain("label=");
    expect(packageRaw(row({ fixed_version: "1.0\u0000" }))).toBeNull();
    expect(packageRaw(row({ fixed_version: "1".repeat(129) }))).toBeNull();
  });
});
