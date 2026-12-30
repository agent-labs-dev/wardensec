import type { PairingInstall } from "../authority/genesis-pairing.js";
import type { GenesisDeployment } from "../authority/kernel/genesis-deployment.js";
import { readParamsManifest } from "../authority/kernel/kinds/install-params.js";
import { manifestJson } from "../authority/kernel/kinds/release-adopt.js";
import { OWN_FOLD_RULES } from "../authority/kernel/trust.js";
import { draftGenesis, type GenesisDraftInput } from "../console/authority/genesis.js";
import { GATE_STACK_NAMES } from "../gate/api.js";
import { PRE_GENESIS_STACKS } from "../gate/mode.js";
import { plannedParams, preGenesisRead } from "../gate/planned-params.js";
import { SETTLED_STATUSES } from "../gate/stack-status.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { readExecutedStack } from "../install/context.js";
import { installParamsSnapshot } from "../install/params-snapshot.js";
import { GLOBAL_REGION, sha256Hex } from "../model/primitives.js";
import { BUILT_IN_ROOT_SHA256 } from "../release/root-pin.js";
import type { ReleaseText } from "../release/text.js";
import type { setupPairingMailbox } from "./pairing-aws.js";

/** The console supplies its authenticated identity, installed parameter snapshot and form choices.
 * Setup supplies the context, licence, measured deployment, fresh nonce, deadline and keeper ID. */
export async function issueFoundingDraft(
  at: PairingInstall,
  release: Pick<ReleaseText, "release" | "seq">,
  paramsSha256: string,
  license: string | null,
  deployment: GenesisDeployment | null,
  mailbox: Pick<ReturnType<typeof setupPairingMailbox>, "candidate" | "publishDraft">,
  now: () => number,
  sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
) {
  while (now() < at.deadline) {
    const bytes = await mailbox.candidate("inputs");
    if (!bytes) {
      await sleep(500);
      continue;
    }
    if (bytes.length > 65536) return null;
    const input = JSON.parse(Buffer.from(bytes).toString("utf8")) as GenesisDraftInput;
    if (
      !("pairedCommitment" in input) ||
      input.pairedCommitment !== at.commitment ||
      input.install.founderEmail.toLowerCase() !== at.owner.toLowerCase() ||
      !/^[0-9a-f]{64}$/.test(input.emailHmac) ||
      sha256Hex(JSON.stringify(input.install.params)) !== paramsSha256 ||
      input.install.acceptedGaps.length !== 0 ||
      !input.carry ||
      (input.carry.defend !== undefined && (deployment === null || license === null))
    )
      return null;
    const { policy, invite, defend } = input.carry;
    if (
      defend !== undefined &&
      (defend === null ||
        typeof defend !== "object" ||
        !("release_keyset_sha256" in defend) ||
        defend.release_keyset_sha256 !== BUILT_IN_ROOT_SHA256)
    )
      return null;
    const made = draftGenesis(
      {
        display: input.display,
        emailHmac: input.emailHmac,
        pairedCommitment: at.commitment,
        deadline: at.deadline,
        consoleOrigin: at.consoleOrigin,
        signingHostname: new URL(at.signingOrigin).hostname,
        instanceId: at.instanceId,
        install: {
          founderEmail: at.owner,
          authorityBucket: at.bucket,
          generation: at.generation,
          hubAccountId: at.account,
          ...(input.install.hub === undefined ? {} : { hub: input.install.hub }),
          params: input.install.params,
          acceptedGaps: input.install.acceptedGaps,
          release: {
            // release.txt's name without the "v", as the console lists it (src/console/stocked-releases.ts). The
            // kernel reads digits only, and refuses the whole record otherwise.
            version: release.release.replace(/^v/, ""),
            seq: release.seq,
            release_sha256: at.releaseSha256,
            kernel_sha256: at.kernelSha256,
            // The founding release's own declared fold rules: its kernel, named just above, turns them on.
            fold_rules: OWN_FOLD_RULES,
          },
        },
        carry: {
          license,
          ...(invite === undefined ? {} : { invite }),
          ...(policy === undefined ? {} : { policy }),
          ...(defend === undefined ? {} : { defend, defendDeployment: JSON.parse(JSON.stringify(deployment)) }),
        },
      },
      new Date(now()),
    );
    if (!made.ok || now() >= at.deadline) return null;
    await mailbox.publishDraft(sha256Hex(bytes), made.draft);
    return made.draft;
  }
  return null;
}

/** EKS puts the parameters in the chart. Reconstruct its snapshot from the verified manifest and stack reads. */
export async function eksFoundingSnapshot(
  bytes: Uint8Array | null,
  manifestHash: string | undefined,
  aws: ReadOnlyAws,
): Promise<string | null> {
  if (!bytes || sha256Hex(bytes) !== manifestHash) return null;
  const manifest = readParamsManifest(manifestJson(bytes));
  const stacks = [];
  for (const stack of PRE_GENESIS_STACKS) {
    const name = GATE_STACK_NAMES[stack];
    const live = await readExecutedStack(aws, name, stack === "hubGlobal" ? GLOBAL_REGION : undefined);
    if (!live) {
      if (stack === "hubGlobal") continue;
      return null;
    }
    if (!SETTLED_STATUSES.has(live.status)) return null;
    stacks.push(preGenesisRead(stack, name, `${name}.yaml`, live.parameters));
  }
  const planned = plannedParams(manifest, stacks);
  const snapshot = planned.ok ? installParamsSnapshot(planned.params) : undefined;
  return snapshot === undefined ? null : sha256Hex(snapshot);
}
