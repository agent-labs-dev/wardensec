// Fixture feed records and inventories for the matcher's tests. Every advisory passes the install's own schema
// (src/advisories/format.ts), so a fixture cannot hold a record the feed could not carry.

import { type Advisory, Advisory as AdvisorySchema, type Affect } from "../../../advisories/format.js";
import type { Component, FeedRecord, ResourceInventory } from "../index.js";

export const FILE_A = "a".repeat(64);
export const FILE_B = "b".repeat(64);

type Range = Affect["ranges"][number];

export function affect(target: Affect["target"], ranges: Range[], extra: Partial<Affect> = {}): Affect {
  return { target, ranges, fixed_sources: [], ...extra };
}

export function advisory(p: Partial<Advisory> & Pick<Advisory, "id" | "affects">): Advisory {
  const a: Advisory = {
    aliases: [],
    kind: "vuln",
    published: "2026-01-01T00:00:00Z",
    modified: "2026-01-02T00:00:00Z",
    first_in_feed: "2026-01-02T00:00:00Z",
    title: "fixture",
    impact: "unknown",
    cwe: [],
    exploitation: { refs: [] },
    source: "osv",
    licence: "cc-by-4.0",
    ...p,
  };
  return AdvisorySchema.parse(a);
}

let next = 0;
export function rec(identity: string, a: Advisory, file = FILE_A, index = next++): FeedRecord {
  return { identity, advisory: a, cite: { file_sha256: file, index } };
}

export function res(resource: string, p: Partial<ResourceInventory> = {}): ResourceInventory {
  return { resource, receipt: "c".repeat(64), packages: [], platforms: [], ...p };
}

export function deb(
  name: string,
  version: string,
  distro = "ubuntu-24.04",
  extra: Partial<Extract<Component, { kind: "package" }>> = {},
): Component {
  return {
    kind: "package",
    purl: { ecosystem: "deb", distro, name, version },
    source: "ssm",
    reported_by: "instance",
    ...extra,
  };
}

export function lang(
  ecosystem: "pypi" | "npm" | "maven" | "golang" | "gem" | "cargo" | "composer" | "nuget",
  name: string,
  version: string,
  extra: { path?: string; hash?: string; file_owner?: string; repository_url?: string } = {},
): Component {
  const { path, hash, file_owner, repository_url } = extra;
  return {
    kind: "package",
    purl: {
      ecosystem,
      name,
      version,
      ...(file_owner === undefined ? {} : { file_owner }),
      ...(repository_url === undefined ? {} : { repository_url }),
    },
    ...(path === undefined ? {} : { path }),
    ...(hash === undefined ? {} : { hash }),
    source: "sbom",
    reported_by: "scanner",
  };
}
