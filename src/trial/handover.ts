import { z } from "zod";
import { quoteCommandArgument, releaseCommand } from "../release/command.js";
import { RELEASE_NAME } from "../release/index.js";

export const HANDOVER_REGION = "[a-z]{2}(-[a-z]+)+-[0-9]";
export const HANDOVER_ACCOUNT = "[0-9]{12}";
export const HANDOVER_CLUSTER = "[A-Za-z0-9][A-Za-z0-9_-]{0,99}";
export const HANDOVER_PARTITIONS = ["aws", "aws-cn", "aws-us-gov"] as const;

const textArgument = z
  .string()
  .min(1)
  .max(4096)
  .regex(/^[^\p{Cc}\p{Cf}]+$/u);
const clusterName = z.string().regex(new RegExp(`^${HANDOVER_CLUSTER}$`));

export const InstallHandover = z.strictObject({
  account: z.string().regex(new RegExp(`^${HANDOVER_ACCOUNT}$`)),
  partition: z.enum(HANDOVER_PARTITIONS),
  region: z.string().regex(new RegExp(`^${HANDOVER_REGION}$`)),
  root: z.string().regex(/^[a-f0-9]{64}$/),
  release: z.string().regex(RELEASE_NAME),
  profile: textArgument.optional(),
  bundle: textArgument.optional(),
  early: z.boolean().optional(),
  hosting: z.enum(["ecs", "eks"]).optional(),
  clusterHint: clusterName.optional(),
});

export type InstallHandover = z.input<typeof InstallHandover>;

/** Render the terminal handoff from confirmed scope and verified release selection. */
export function installHandoverCommand(input: InstallHandover): string {
  const handover = InstallHandover.parse(input);
  const args = [
    "--expect-account",
    handover.account,
    "--expect-partition",
    handover.partition,
    "--region",
    handover.region,
    ...(handover.bundle === undefined ? [] : ["--bundle", handover.bundle]),
    ...(handover.early === true ? ["--now"] : []),
    ...(handover.hosting === undefined ? [] : ["--hosting", handover.hosting]),
    ...(handover.hosting === "eks" && handover.clusterHint !== undefined
      ? ["--hint-cluster", handover.clusterHint]
      : []),
  ];
  const command = releaseCommand("setup", undefined, args.map(quoteCommandArgument), handover.release, handover.root);
  const { profile } = handover;
  return profile === undefined
    ? command
    : command.replace(/^warden /, () => `warden --profile=${quoteCommandArgument(profile)} `);
}
