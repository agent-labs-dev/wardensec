import type { AccountId } from "../model/primitives.js";
import type { SelfSignal } from "../rules/types.js";
import { packageWants } from "../vulns/match/distro.js";
import type { FeedRecord } from "../vulns/match/index.js";
import {
  componentsOfSbom,
  SELF_PROFILES,
  type SelfVulnView,
  selfVulnerabilities,
  selfVulnerableSignal,
  selfWorkload,
  viewOf,
} from "../vulns/self.js";
import type { VerifiedStocked } from "./vuln-chain.js";

// Warden's own vulnerabilities in the run: the adopted release's software list, read by the hash its verified
// release.txt names, matched against the same verified knowledge the estate was matched against, every workload running
// the release's one image.

/** The most a release's SPDX list may be. */
export const SELF_SBOM_MAX_BYTES = 32 * 1024 * 1024;
export const SELF_SBOM_FILE = "sbom.spdx.json";

export interface SelfList {
  release: VerifiedStocked;
  sbom: unknown;
  /** The feed identities the list's components are matched by. */
  identities: Set<string>;
}

/** The release's own list, or null when the release names none or it does not read. */
export async function readSelfList(release: VerifiedStocked | undefined): Promise<SelfList | null> {
  if (release === undefined) return null;
  try {
    const bytes = await release.files.bytes(SELF_SBOM_FILE, SELF_SBOM_MAX_BYTES);
    if (bytes === null) return null;
    const sbom: unknown = JSON.parse(Buffer.from(bytes).toString("utf8"));
    const identities = new Set<string>();
    for (const c of componentsOfSbom(sbom).components) packageWants(c, identities);
    return { release, sbom, identities };
  } catch {
    return null;
  }
}

export interface SelfRun {
  view: SelfVulnView;
  signal: SelfSignal | null;
}

export function runSelf(i: {
  list: SelfList | null;
  records: readonly FeedRecord[];
  hub: AccountId;
  first_seen_running: string;
}): SelfRun | null {
  if (i.list === null || i.records.length === 0) return null;
  const image = i.list.release.image;
  const workloads = Object.keys(SELF_PROFILES)
    .map((name) => selfWorkload(name, image))
    .filter((w): w is NonNullable<typeof w> => w !== null);
  const r = selfVulnerabilities({
    release: { version: i.list.release.version, sbom: i.list.sbom, workloads },
    records: i.records,
    // Newer releases are not read by the scanner yet: nothing here can say a release fixes one (open item).
    newer: [],
    first_seen_running: i.first_seen_running,
  });
  return { view: viewOf(r), signal: selfVulnerableSignal(r, i.hub) };
}
