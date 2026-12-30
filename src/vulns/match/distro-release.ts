// The one mapping from a collector's distro token to the feed's words for that release. Collectors keep the token the
// host or scanner gave ("rhel-9.3", "debian-12.5"); it becomes a feed identity only here.

import { isOsEcosystem, type PurlIdentity } from "../purl.js";

export interface FeedDistro {
  /** The purl namespace the feed files the release under. */
  readonly ns: string;
  /** The `distro` qualifier the feed uses. */
  readonly release: string;
  /** The feed publishes this release. */
  readonly covered: boolean;
  /** A rebuild of the vendor the feed describes: that vendor's word is evidence here, not the distro's own. */
  readonly rebuild: boolean;
  /** The release suffix ("el9_2") an extended-support build of this minor carries, for a minor that had such support. */
  readonly extended?: string;
}

/** The deb and apk releases the feed publishes. The feed builder's own lists are held to these by a test. */
export const COVERED_DEB_APK: readonly string[] = [
  "alpine-3.20",
  "alpine-3.21",
  "alpine-3.22",
  "alpine-3.23",
  "alpine-3.24",
  "debian-12",
  "debian-13",
  "ubuntu-16.04",
  "ubuntu-18.04",
  "ubuntu-20.04",
  "ubuntu-22.04",
  "ubuntu-24.04",
  "ubuntu-25.10",
  "ubuntu-26.04",
];
const DEB_APK: ReadonlySet<string> = new Set(COVERED_DEB_APK);
const AMZN_MAJORS: ReadonlySet<string> = new Set(["2", "2023"]);
const RHEL_MAJORS: ReadonlySet<string> = new Set(["8", "9", "10"]);

// The RHEL minors Red Hat kept on an extended update stream. A fix there carries a lower version than the main stream's.
const EXTENDED_MINORS: ReadonlySet<string> = new Set([
  "8.1",
  "8.2",
  "8.4",
  "8.6",
  "8.8",
  "9.0",
  "9.2",
  "9.4",
  "9.6",
  "9.8",
  "10.0",
  "10.2",
]);

export function feedDistroOf(token: string): FeedDistro {
  const dash = token.indexOf("-");
  const id = token.slice(0, dash);
  const [major = "", minor] = token.slice(dash + 1).split(".");
  const known = (ns: string, release: string, rebuild = false): FeedDistro => ({ ns, release, covered: true, rebuild });
  const raw = (ns = id): FeedDistro => ({ ns, release: token, covered: false, rebuild: false });
  switch (id) {
    case "ubuntu":
      return DEB_APK.has(token) ? known(id, token) : raw();
    case "debian": {
      const release = `debian-${major}`;
      return DEB_APK.has(release) ? known(id, release) : { ...raw(), release };
    }
    case "alpine": {
      const release = `alpine-${major}.${minor ?? ""}`;
      return DEB_APK.has(release) ? known(id, release) : raw();
    }
    case "amzn":
      return AMZN_MAJORS.has(major) ? known(id, `amzn-${major}`) : raw();
    case "rhel": {
      if (!RHEL_MAJORS.has(major)) return raw("redhat");
      const distro = known("redhat", `rhel-${major}`);
      return minor !== undefined && EXTENDED_MINORS.has(`${major}.${minor}`)
        ? { ...distro, extended: `el${major}_${minor}` }
        : distro;
    }
    case "rocky":
    case "almalinux":
      return RHEL_MAJORS.has(major) ? known("redhat", `rhel-${major}`, true) : raw();
    // The feed has Bottlerocket's advisories, but no collector lists its packages yet: a match may stand, an absence
    // says nothing.
    case "bottlerocket":
      return { ns: id, release: id, covered: false, rebuild: false };
    default:
      return raw();
  }
}

/** Whether the feed speaks for this release itself, so that a complete list with no match says "not affected". */
export function speaksFor(token: string | undefined): boolean {
  if (token === undefined) return false;
  const d = feedDistroOf(token);
  return d.covered && !d.rebuild;
}

type OsRow = { readonly purl: Pick<PurlIdentity, "ecosystem" | "distro"> };

/** Whether there are OS packages here and the feed speaks for the release of every one of them. */
export function osReleasesCovered(rows: Iterable<OsRow>): boolean {
  const seen = new Set<string | undefined>();
  for (const { purl } of rows) if (isOsEcosystem(purl.ecosystem)) seen.add(purl.distro);
  return seen.size > 0 && [...seen].every(speaksFor);
}

/** Whether an rpm's version was built for the extended update stream `extended` names ("8.7p1-30.el9_2.4", "el9_2"). */
export function builtForExtended(version: string, extended: string): boolean {
  const release = version.slice(version.lastIndexOf("-") + 1);
  return release.split(".").includes(extended);
}
