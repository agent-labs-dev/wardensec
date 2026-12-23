import { type ActSpec, MINUTE } from "./spec.js";

export const A16: ActSpec = {
  id: "A16",
  title: "The first run",
  kind: "local",
  purpose:
    "The first run starts itself: the scanner's tick finds no run since the latest grid point and runs. Watch it, read the digest and the board. The install is not done until evidence arrives.",
  cardNotes: [
    "Nothing to start by hand: the scheduled scan fires every two minutes once A11 has deployed the scanner, and the first tick runs because no run has answered the schedule yet.",
    "A run is bounded by its Job's one-hour deadline; how long a first run takes for an environment of this size is measured in the first cloud run and is not claimed before then.",
  ],
  needs: ["A11"],
  because: ["there is nothing to run until the scanner is deployed"],
  optional: false,
  verifiedBy: "R13",
  typicalMs: 15 * MINUTE,
};
