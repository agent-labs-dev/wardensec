import type { VerifiedRelease } from "../../release/verify.js";

// The gate's `status`. Which release is running is computed, never read
// from a tag: the set of releases whose image index or platform manifests equal the `imageID` of the namespace's pods,
// intersected with the vendor-verified releases stocked in the bucket. One release: that is the running release. Two: a
// rollout is in progress. None, or a pod whose image no verified release names: IMAGE_UNVERIFIED. The stacks'
// `wardensec:release-sha256` tags are advisory: one that disagrees with the computed release is INSTALL_TAG_DRIFT, a
// notice that never halts a plan. Everything here is the gate's own words: digests and stack names it validated, never
// a pod's or a tag's text.

export type Hex64 = string;

/** Status notices, a closed list. They are reported; they never refuse an operation. */
export const STATUS_NOTICES = Object.freeze(["IMAGE_UNVERIFIED", "INSTALL_TAG_DRIFT"] as const);
export type StatusNotice = { code: (typeof STATUS_NOTICES)[number]; detail: string };

/** A vendor-verified release stocked in the bucket, as far as images go. */
export interface StockedRelease {
  readonly release_sha256: Hex64;
  /** `sha256:<hex>` of the image index. */
  readonly index: string;
  /** `sha256:<hex>` of each platform manifest. */
  readonly platforms: readonly string[];
}

export function stockedOf(r: VerifiedRelease): StockedRelease {
  return Object.freeze({
    release_sha256: r.release_sha256,
    index: r.text.image.index,
    platforms: Object.freeze(Object.values(r.text.image.platforms).map((p) => p.manifest)),
  });
}

export type Running =
  | { readonly state: "one"; readonly release_sha256: Hex64 }
  | { readonly state: "rollout"; readonly releases: readonly [Hex64, Hex64] }
  | { readonly state: "unverified"; readonly releases: readonly Hex64[]; readonly unmatched: number };

const DIGEST = /(sha256:[0-9a-f]{64})$/;

/** The digest a pod's `imageID` ends in, or null (an empty imageID: the container has not started). */
function digestOf(imageId: string): string | null | "malformed" {
  if (imageId === "") return null;
  const m = DIGEST.exec(imageId);
  return m === null ? "malformed" : (m[1] as string);
}

/** The running release from the namespace's pods' `imageID`s and the stocked verified releases. */
export function runningRelease(imageIds: readonly string[], stocked: readonly StockedRelease[]): Running {
  const releases = new Set<Hex64>();
  let unmatched = 0;
  let seen = 0;
  for (const id of imageIds) {
    const d = digestOf(id);
    if (d === null) continue;
    seen++;
    const named = d === "malformed" ? [] : stocked.filter((s) => s.index === d || s.platforms.includes(d));
    if (named.length === 0) unmatched++;
    for (const s of named) releases.add(s.release_sha256);
  }
  const list = [...releases].sort();
  if (unmatched > 0 || seen === 0 || list.length === 0 || list.length > 2) {
    return { state: "unverified", releases: list, unmatched };
  }
  if (list.length === 1) return { state: "one", release_sha256: list[0] as Hex64 };
  return { state: "rollout", releases: [list[0] as Hex64, list[1] as Hex64] };
}

/** The status notices for the running release and the live stacks' tags. */
export function statusNotices(
  running: Running,
  stacks: readonly { readonly name: string; readonly tags: Readonly<Record<string, string>> }[],
): StatusNotice[] {
  const out: StatusNotice[] = [];
  if (running.state === "unverified") {
    const why =
      running.unmatched > 0
        ? `${running.unmatched} pod image(s) no verified release names`
        : running.releases.length > 2
          ? `${running.releases.length} releases run at once`
          : "no pod runs a verified release";
    out.push({ code: "IMAGE_UNVERIFIED", detail: why });
    return out;
  }
  const allowed = new Set(running.state === "one" ? [running.release_sha256] : running.releases);
  for (const s of stacks) {
    if (!/^wardensec-[a-z-]{1,40}$/.test(s.name)) continue;
    const tag = s.tags["wardensec:release-sha256"] ?? s.tags["wardensec:release"];
    if (tag === undefined || !allowed.has(tag)) {
      out.push({
        code: "INSTALL_TAG_DRIFT",
        detail: `${s.name}: its release tag is not the running release`,
      });
    }
  }
  return out;
}
