// The advisories the vulnerability techniques play with. Every record passes the install's own schema
// (src/advisories/format.ts), so a technique cannot hold a record the feed could not carry.

import { type Advisory, Advisory as AdvisorySchema, type Affect } from "../advisories/format.js";

export function advisoryOf(p: Partial<Advisory> & Pick<Advisory, "id" | "affects">): Advisory {
  return AdvisorySchema.parse({
    aliases: [],
    kind: "vuln",
    published: "2026-01-01T00:00:00Z",
    modified: "2026-01-02T00:00:00Z",
    first_in_feed: "2026-01-02T00:00:00Z",
    title: "selfplay",
    impact: "unknown",
    cwe: [],
    exploitation: { refs: [] },
    source: "osv",
    licence: "cc-by-4.0",
    ...p,
  });
}

export function affectOf(target: Affect["target"], ranges: Affect["ranges"], extra: Partial<Affect> = {}): Affect {
  return { target, ranges, fixed_sources: [], ...extra };
}

/** A distro bulletin on the estate's web hosts' openssl, listed as exploited in the wild, a network takeover. */
export const KEV_OPENSSL: Advisory = advisoryOf({
  id: "USN-9001-1",
  source: "ubuntu",
  impact: "takeover",
  cvss: { v3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
  exploitation: { kev: { added: "2026-03-30", ransomware: false }, refs: [] },
  first_in_feed: "2026-03-30T02:00:00Z",
  affects: [
    affectOf({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [{ introduced: "0", fixed: "3.0.13-0ubuntu3.4" }]),
  ],
});
export const KEV_OPENSSL_IDENTITY = "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04";

export const SQUAT_HASH = `sha256:${"7".repeat(64)}`;
/** A malicious-package record: the artefact hash is listed, so a component with that hash is proven. */
export const MALICIOUS_HELPERS: Advisory = advisoryOf({
  id: "MAL-2026-9001",
  kind: "malicious",
  first_in_feed: "2026-03-30T02:00:00Z",
  affects: [
    affectOf({ purl: "pkg:npm/wd-build-helpers" }, [{ introduced: "0" }], {
      artefacts: [{ registry: "npm", digest: SQUAT_HASH }],
    }),
  ],
});
export const MALICIOUS_HELPERS_IDENTITY = "purl:pkg:npm/wd-build-helpers";
