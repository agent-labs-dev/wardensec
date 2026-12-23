import { flagPrefix } from "../names.js";
import type { PolicyDoc } from "../policy-eval.js";
import { PARAM_SLOTS, pullAndLogPolicy, REPOSITORY_SLOT } from "./executor.js";
import { type ModuleNames, POD_EXEC_ROLE } from "./names.js";
import { type Json, moduleRole, type PieceTemplate, subbed } from "./piece.js";

// R9 `Proof-PodExec`, the pod execution role of a proof Fargate profile: EKS Fargate assumes it to pull the executor
// image and ship the pod's log. The pod's own AWS identity is the foothold ServiceAccount's mirror, never R9. It is
// trusted only from a profile named with a run's flag prefix, the only profiles the run session may create.

/** Every proof Fargate profile in this account and Region, on any cluster: `fargateprofile/<cluster>/wdp-<run>-…/<id>`. */
export const proofProfiles = (n: ModuleNames): string =>
  `arn:aws:eks:${n.region}:${n.account}:fargateprofile/*/${flagPrefix("aaaaaa").replace("aaaaaa", "*")}*/*`;

export function podExecTrust(n: ModuleNames): PolicyDoc {
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "ProofFargateProfiles",
        Effect: "Allow",
        Principal: { Service: "eks-fargate-pods.amazonaws.com" },
        Action: "sts:AssumeRole",
        Condition: { StringEquals: { "aws:SourceAccount": n.account }, ArnLike: { "aws:SourceArn": proofProfiles(n) } },
      },
    ],
  };
}

export const podExecPolicy = (n: ModuleNames, repository: string): PolicyDoc => pullAndLogPolicy(n, repository);

export function podExecPiece(n: ModuleNames): PieceTemplate {
  const resources: Record<string, Json> = {
    ProofPodExecRole: moduleRole(POD_EXEC_ROLE, podExecTrust(n), "pull", podExecPolicy(n, REPOSITORY_SLOT)),
  };
  return { parameters: {}, resources: subbed(resources, n, PARAM_SLOTS) as Record<string, Json> };
}
