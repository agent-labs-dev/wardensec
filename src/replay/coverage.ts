import type { ReplayCoverage } from "./scenario.js";

// The number the board shows for this build (DESIGN): pinned here, proved by src/replay/replay.test.ts against the
// scenario every build, so the board never claims a step the engine did not catch in the same commit.
export const REPLAY_COVERAGE: ReplayCoverage = {
  scenario: "stolen-key",
  detected: 12,
  total: 14,
  gaps: ["signing-brute-force", "identity-pool-brute-force"],
};
