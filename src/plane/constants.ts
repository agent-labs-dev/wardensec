// Plane constants (resilience design, plane module). The numbers and names that the scanner, the hub template and the
// Witness must agree on live here once.

// How long past its due point a full run may finish before it counts as late, in seconds (45 minutes).
export const RUN_LATE_GRACE_S = 2700;

// How long after Defend came on an absent Defend piece reads as its deployment, not as drift: the run's self-checks and
// the console's health read judge the set-up by this one window.
export const DEFEND_DEPLOY_WINDOW_MS = 2 * 3_600_000;
