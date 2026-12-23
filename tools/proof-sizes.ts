import { maxOrder, order, PARTIAL, WHOLE } from "../src/proof/__fixtures__/scope.js";
import { arenaTemplate, runSessionFor } from "../src/proof/arena.js";
import { renderBoundary } from "../src/proof/boundary.js";
import { attestorPolicy } from "../src/proof/module/attestor.js";
import { executorPolicy, pullAndLogPolicy } from "../src/proof/module/executor.js";
import { estateNames, MAX_IDENTITY_POLICY, moduleNames } from "../src/proof/module/names.js";
import { refereePolicy } from "../src/proof/module/referee.js";
import { runSessionPolicy } from "../src/proof/module/run-session.js";
import { runSessionReachPolicy } from "../src/proof/module/run-session-reach.js";
import { moduleRunnerPolicy } from "../src/proof/module/template.js";
import { policyText, renderFootholdSession, SESSION_POLICY_MAX } from "../src/proof/session.js";
import { CAPS, type SizedDoc } from "./policy-docs.js";

// The Proof run's documents at 1, 50 and 150 accounts, over the whole organisation and over the largest partial scope
// (ten OUs, eight excluded accounts), for the fixture order and for the order's maxima (every foothold and cluster an
// order may name, ten policies each): the boundary under the managed-policy cap, and both session policies under
// AWS's 2,048-character plaintext limit for a session policy. The text measured is the exact text a run passes. The
// module stack's own policies (module/template.ts) do not grow with the estate: R1b's identity policy under the
// managed-policy cap and R1's, R2's, the executor pull role's, R9's, R7's and R8's inline policies under the inline
// cap, measured in the longest Region name with the longest parameters and the longest names the install's log groups
// may carry.

export const PROOF_ACCOUNTS = [1, 50, 150] as const;

/** The longest commercial Region name, so a hub anywhere fits. */
export const LONGEST_REGION = "ap-southeast-5";

export function sizedProofDocs(): SizedDoc[] {
  const out: SizedDoc[] = [];
  const m = moduleNames("111111111111", LONGEST_REGION);
  const sizedModule = (logicalId: string, doc: unknown, cap: number, type: string) =>
    out.push({
      template: "proof-module",
      logicalId,
      path: "PolicyDocument",
      type,
      cap,
      size: policyText(doc as never).length,
      doc,
    });
  sizedModule("ProofRunSessionPolicy", runSessionPolicy(m), MAX_IDENTITY_POLICY, "AWS::IAM::ManagedPolicy");
  sizedModule("ProofRunSessionReachPolicy", runSessionReachPolicy(m), MAX_IDENTITY_POLICY, "AWS::IAM::ManagedPolicy");
  sizedModule("ProofRunnerRole", moduleRunnerPolicy(m), CAPS.inlineRolePolicy, "AWS::IAM::Role");
  // R2 with the longest model ARN its parameter admits; the pull role and R9 with the longest repository name.
  const longestModel = `arn:aws:bedrock:${LONGEST_REGION}:111111111111:application-inference-profile/${"a".repeat(128)}`;
  const longestRepo = "a".repeat(256);
  sizedModule(
    "ProofExecutorRole",
    executorPolicy({ repository: longestRepo, modelArn: longestModel, calls: m.callsObjectArn }),
    CAPS.inlineRolePolicy,
    "AWS::IAM::Role",
  );
  sizedModule("ProofExecutorPullRole", pullAndLogPolicy(m, longestRepo), CAPS.inlineRolePolicy, "AWS::IAM::Role");
  sizedModule("ProofPodExecRole", pullAndLogPolicy(m, longestRepo), CAPS.inlineRolePolicy, "AWS::IAM::Role");
  const e = estateNames(m, {
    install: "abcdefgh",
    trailLogGroup: "t".repeat(512),
    clusterAuditLogGroup: `/aws/eks/${"c".repeat(100)}/cluster`,
  });
  const key = `arn:aws:kms:${LONGEST_REGION}:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
  sizedModule("ProofRefereeRole", refereePolicy(m, e), CAPS.inlineRolePolicy, "AWS::IAM::Role");
  sizedModule("ProofAttestorRole", attestorPolicy(m, e, key), CAPS.inlineRolePolicy, "AWS::IAM::Role");
  for (const n of PROOF_ACCOUNTS)
    for (const [label, o] of [
      ["whole", order(n, WHOLE)],
      ["partial", order(n, PARTIAL)],
      ["whole-max", maxOrder(n, WHOLE)],
      ["partial-max", maxOrder(n, PARTIAL)],
    ] as const) {
      const at = `${n}-accounts-${label}`;
      const add = (logicalId: string, doc: unknown, cap: number, type: string) =>
        out.push({ template: "proof", logicalId, path: at, type, cap, size: policyText(doc as never).length, doc });
      add("wardensec-proof-boundary", renderBoundary(o), CAPS.managedPolicy, "AWS::IAM::ManagedPolicy");
      add("foothold-session", renderFootholdSession(o, o.window), SESSION_POLICY_MAX, "SessionPolicy");
      add("run-session", runSessionFor(o), SESSION_POLICY_MAX, "SessionPolicy");
      // Rendering the template proves it renders; its own size check runs inside arenaTemplate.
      arenaTemplate(o);
    }
  return out;
}
