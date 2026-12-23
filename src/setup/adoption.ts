import { releaseCommand } from "../release/command.js";
import { shownVersion } from "../release/shown.js";
import type { ActId } from "./act.js";
import { ACT } from "./act-record.js";

// after the first signature a release moves only on a signed release.adopt, and the install service plans
// only the adopted release. Setup says so, in these words, everywhere.

export interface ReleaseName {
  readonly version: string;
  readonly release_sha256: string;
}

export interface AdoptionWait {
  readonly adopted: ReleaseName;
  readonly loaded: ReleaseName;
}

/** Planned per release (every stack after genesis, A04, A11): they wait for the adoption. */
export const RELEASE_ACTS: ReadonlySet<ActId> = new Set([
  ACT.capabilities,
  ACT.cluster,
  ACT.ecsNetwork,
  ACT.hub,
  ACT.newCode,
  ACT.gateLearnsHub,
  ACT.watchers,
  ACT.address,
  ACT.frontDoor,
  ACT.deploy,
  ACT.ecsDeploy,
  ACT.defend,
  ACT.defendHands,
  ACT.defendClusters,
]);

const clean = (raw: string): string => raw.replace(/[^\x20-\x7e]/g, "?").slice(0, 64);
export const shortRelease = (r: ReleaseName): string =>
  `${clean(shownVersion(r.version))} (${clean(r.release_sha256).slice(0, 8)})`;

/** The console's own page, named without a host this process does not hold. */
export const releasesPage = (version: string): string =>
  `your console's Install › Version page, where approvers sign release.adopt for ${clean(shownVersion(version))}`;

export function adoptionWait(adopted: ReleaseName | null, loaded: ReleaseName | null): AdoptionWait | null {
  if (adopted === null || loaded === null || adopted.release_sha256 === loaded.release_sha256) return null;
  return { adopted, loaded };
}

export const WAITS = "waits on release adoption";
// The fold names no release seq, so setup cannot tell which is newer; this keeps a downgrade unsigned.
const OLDER = "If your environment's release is the newer one, adopt nothing: run setup with that release instead.";

/** The upgrade's own command for a release. */
const upgradeCommand = (version: string, args: readonly string[] = []): string =>
  releaseCommand("upgrade", undefined, args, clean(shownVersion(version)));
export const upgrades = (release: string): string => `moves by \`${upgradeCommand(release)}\``;
// Setup cannot see whether the launcher read a bundle; without one the launcher reads the website's index instead.
const BUNDLE_TOO = "               If you loaded the release from a bundle, add --bundle <file> to each.";
export const upgradeWhy = (read: string, release: string): string =>
  `After the first signature setup does not move the scanner; \`${upgradeCommand(release)}\` does. Read just now: ${read}`;
export const upgradeNext = (release: string): readonly string[] => [
  "NEXT: the scanner does not run this release yet",
  `  read it:     \`${upgradeCommand(release, ["--plan"])}\` shows the move`,
  `  make it:     \`${upgradeCommand(release)}\`, one card`,
];
export const upgradeRefusal = (release: string): string =>
  `A11 does not move the scanner after the first signature: \`${upgradeCommand(release)}\` does. \`${upgradeCommand(release, ["--plan"])}\` shows the move and the same command without --plan makes it. Nothing was applied.`;
export const ADOPTION_UNREAD =
  "The adopted release was not read just now, so the install service may refuse a step planned for this release.";

export function adoptionBanner(w: AdoptionWait): string[] {
  return [
    `THIS RELEASE IS NOT ADOPTED YET. Setup runs ${shortRelease(w.loaded)}; your environment runs ${shortRelease(w.adopted)}.`,
    "After the first signature a release moves only when approvers adopt it. The install service plans for the adopted",
    `release only, so the steps marked "${WAITS}" wait for that signature.`,
    `  adopt it:    ${releasesPage(w.loaded.version)}.`,
    `  then:        \`${upgradeCommand(w.loaded.version, ["--plan"])}\` shows each move; without --plan it makes them.`,
    BUNDLE_TOO,
    OLDER,
    "",
  ];
}

export function adoptionNext(w: AdoptionWait): string[] {
  return [
    `NEXT: release adoption — ${shortRelease(w.loaded)} waits for approvers`,
    `  where:       ${releasesPage(w.loaded.version)}`,
    `  then:        \`${upgradeCommand(w.loaded.version, ["--plan"])}\`, then the same without --plan`,
    BUNDLE_TOO,
  ];
}

/** Ahead of what its own row read just now. */
export const waitingWhy = (id: ActId, w: AdoptionWait, read: string): string =>
  `${id} ${WAITS}: it is planned for the adopted release, ${shortRelease(w.adopted)}, and setup runs ${shortRelease(w.loaded)}. Read just now: ${read}`;

/** `show`, when the install service will not plan an unadopted release. */
export const adoptionRefusal = (id: ActId, w: AdoptionWait): string =>
  `${id} ${WAITS}. Setup runs ${shortRelease(w.loaded)}; your environment runs ${shortRelease(w.adopted)}, and the install service plans for the adopted release only. Approvers adopt it on ${releasesPage(w.loaded.version)}; then \`${upgradeCommand(w.loaded.version)}\` moves the stacks to it. ${OLDER}`;
