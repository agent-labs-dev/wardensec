import { type BootstrapCloseRefusal, bootstrapCloseRecovery } from "../applier/bootstrap-close-refusal.js";

import { latestBaseUpdateCommand } from "../release/command.js";

export const bootstrapCloseObservationKey = "gate/derived/observations/bootstrap-close.json";

export function bootstrapCloseSentence(refusal: BootstrapCloseRefusal): string {
  const state = refusal.unchanged ? "still refused, unchanged" : "refused";
  const since = new Date(refusal.since).toISOString();
  if (refusal.configured !== undefined && refusal.installation !== undefined)
    return `Bootstrap closure is ${state} since ${since}, cause ${refusal.code}, because the applier ${refusal.legacy ? "is older than this release and " : ""}is configured for ${refusal.configured.toUpperCase()} and the installation uses ${refusal.installation.toUpperCase()}. Resume from the administrator session with \`${latestBaseUpdateCommand()}\`.`;
  return `Bootstrap closure is ${state} since ${since}, cause ${refusal.code}, and ${bootstrapCloseRecovery[refusal.code]}.`;
}
