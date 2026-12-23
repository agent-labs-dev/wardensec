// Go module versions: SemVer 2 with a mandatory "v" in the module graph, the "v1" and "v1.2" shorthands,
// "+incompatible" and other build suffixes ignored, and pseudo-versions (v0.0.0-20191109021931-daa7c04131f5,
// v1.2.4-0.20191109021931-daa7c04131f5, v1.2.3-pre.0.2019...-hash) ordered as the pre-releases they are: Go orders them
// by the same rule, and the fixed-width timestamp makes the byte order the time order.

import { comparatorOf } from "./common.js";
import { compareSemVer, parseSemVer, printSemVer, type SemVer } from "./semver.js";

export const golang = comparatorOf<SemVer>(
  (s) => parseSemVer(s, { v: 1, short: true }),
  (v) => `v${printSemVer(v)}`,
  compareSemVer,
);
