import type { HubFacts, InstallParam, ReleaseFacts } from "./kernel/genesis.js";

export interface GenesisInstall {
  /** FirstOperatorEmail, lower-cased. Only this signed-in person sees the genesis form or may post it. */
  readonly founderEmail: string;
  readonly hub?: HubFacts;
  readonly hubAccountId: string;
  readonly authorityBucket: string;
  readonly generation: number;
  readonly release: ReleaseFacts;
  /** The keeper-parameter snapshot genesis signs (`install.params`). */
  readonly params: readonly InstallParam[];
  readonly acceptedGaps: readonly string[];
}
