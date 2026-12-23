// What case a match may open: only a corroborated, unheld malicious package with artefact evidence, as Suspected.

import type { Basis } from "./match/confidence.js";

export function mayOpenCase(m: { basis: Basis }, ctx: { corroborated: boolean; held: boolean }): "none" | "suspected" {
  const artefact =
    m.basis === "malicious_artefact_hash" || m.basis === "malicious_registry" || m.basis === "malicious_squat_version";
  return artefact && ctx.corroborated && !ctx.held ? "suspected" : "none";
}
