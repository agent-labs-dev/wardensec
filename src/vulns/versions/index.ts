// The ecosystem table: which comparator orders which purl ecosystem. A version is compared only by its own ecosystem's
// comparator; one that does not parse is "unknown", never a comparison.

import type { Ecosystem } from "../purl.js";
import { apk } from "./apk.js";
import type { Comparison, VersionComparator } from "./common.js";
import { composer } from "./composer.js";
import { dpkg } from "./dpkg.js";
import { golang } from "./golang.js";
import { maven } from "./maven.js";
import { nuget } from "./nuget.js";
import { pep440 } from "./pep440.js";
import { rpm } from "./rpm.js";
import { rubygems } from "./rubygems.js";
import { semver, semverStrict } from "./semver.js";

export { apk, composer, dpkg, golang, maven, nuget, pep440, rpm, rubygems, semver, semverStrict };

// A comparator with its parsed type erased: what a caller holding only an ecosystem needs.
export interface EcosystemVersions {
  // The canonical re-printing, or null when the string is not a version of this ecosystem.
  canonical(s: string): string | null;
  compare(a: string, b: string): Comparison;
}

function erase<P>(c: VersionComparator<P>): EcosystemVersions {
  return {
    canonical(s) {
      const p = c.parse(s);
      return p === null ? null : c.print(p);
    },
    compare: (a, b) => c.compare(a, b),
  };
}

const NONE: EcosystemVersions = { canonical: () => null, compare: () => "unknown" };

const TABLE: Readonly<Record<Ecosystem, EcosystemVersions>> = {
  deb: erase(dpkg),
  rpm: erase(rpm),
  apk: erase(apk),
  windows: NONE,
  npm: erase(semver),
  pypi: erase(pep440),
  maven: erase(maven),
  golang: erase(golang),
  cargo: erase(semverStrict),
  gem: erase(rubygems),
  composer: erase(composer),
  nuget: erase(nuget),
};

export function versionsFor(ecosystem: Ecosystem): EcosystemVersions {
  return TABLE[ecosystem];
}

export function compareVersions(ecosystem: Ecosystem, a: string, b: string): Comparison {
  return TABLE[ecosystem].compare(a, b);
}
