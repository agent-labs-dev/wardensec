import { createHash } from "node:crypto";
import { boundOutcomeIndex, outcomeIndexKey, outcomeKey, parseOutcome, readStackOutcome } from "../applier/outcome.js";
import { readBody } from "../authority/kernel/body.js";
import { isSha256 } from "../authority/kernel/kinds/read.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import type { AdoptionJournalView } from "../gate/journal.js";
import { approvedScopeLists, scopeUnion } from "../install/approval-scopes.js";
import { ROOT_TRUST_HINT, releaseCommand } from "../release/command.js";

const LOCAL_STACKS = new Set([
  "wardensec-defend",
  "wardensec-hub",
  "wardensec-member-defend",
  "wardensec-cluster",
  "wardensec-gate",
  "wardensec-ecs",
  "wardensec-edge",
  "wardensec-address",
]);

export type ConsoleDeploymentEvidence = "settled" | "recorded" | "unverified" | "partial";

export async function consoleDeploymentEvidence(
  approval: string,
  scope: { account: string; region: string },
  get: (key: string) => Promise<Uint8Array | null>,
  cfn: Pick<CloudFormationClient, "describeStackEvents">,
  staged: boolean,
  signed: { body: (approval: string) => Promise<string | null>; now: number },
): Promise<ConsoleDeploymentEvidence> {
  if (!isSha256(approval)) return "unverified";
  const load = async (digest: string) => {
    const bytes = await get(outcomeIndexKey(digest));
    const text = await signed.body(digest);
    if (!bytes || !text || createHash("sha256").update(text).digest("hex") !== digest) return null;
    const parsed = readBody(text);
    if (!parsed.ok) return null;
    try {
      const index = boundOutcomeIndex(bytes, digest, parsed.body);
      const phase =
        typeof parsed.body.expires === "string" && Date.parse(parsed.body.expires) <= signed.now ? "expiry" : "apply";
      return {
        preparation: index.preparation,
        intents: scopeUnion(approvedScopeLists(parsed.body, index.scopes, phase)),
      };
    } catch {
      return null;
    }
  };
  const index = await load(approval);
  if (!index || (staged && index.preparation === null) || index.preparation === approval) return "unverified";
  const batches = [{ record: approval, index }];
  if (index.preparation !== null) {
    const preparation = await load(index.preparation);
    if (!preparation || preparation.preparation !== null) return "unverified";
    batches.unshift({ record: index.preparation, index: preparation });
  }
  const prefix = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/`;
  let verified = 0;
  let notApplied = 0;
  let incomplete = false;
  for (const {
    record,
    index: { intents },
  } of batches) {
    for (const intent of intents) {
      const bytes = await get(outcomeKey(record, intent));
      const outcome = bytes === null ? null : parseOutcome(bytes, record, intent);
      if (!outcome || outcome.result === "attempted") return "unverified";
      const name = outcome.resource.slice(prefix.length).split("/")[0];
      if (
        outcome.operation !== "stack" ||
        outcome.token === null ||
        !outcome.resource.startsWith(prefix) ||
        !name ||
        !LOCAL_STACKS.has(name)
      ) {
        incomplete = true;
        continue;
      }
      const current = await readStackOutcome(cfn, outcome.resource, name, outcome.token).catch(() => "pending");
      if (current === "rolled-back" || current === "failed") notApplied++;
      else if (current === "applied") verified++;
      else incomplete = true;
    }
  }
  if (incomplete) return "recorded";
  if (notApplied > 0) return verified > 0 ? "partial" : "unverified";
  return verified > 0 ? "settled" : "unverified";
}

export async function verifyConsoleDelivery(
  view: AdoptionJournalView | null,
  current: { readonly body_sha256: string | null; readonly release_sha256: string } | null,
  read?: (approval: string) => Promise<ConsoleDeploymentEvidence>,
  organizationScoped = false,
) {
  if (view === null || !["delivered", "watching", "settled", "rolled_back"].includes(view.adoption.phase)) return view;
  const next = organizationScoped
    ? "Ask the installation administrator to review the running workloads and stack events."
    : `Run ${releaseCommand("upgrade")} to verify the current deployment. ${ROOT_TRUST_HINT}`;
  if (view.lastVerified === true)
    return {
      ...view,
      adoption: { ...view.adoption, phase: "applying" as const, code: null },
      proofDetail: `Showing the last verified delivery time. ${next}`,
    };
  const approval = view.adoption.record_sha256;
  const evidence =
    approval !== null &&
    approval === current?.body_sha256 &&
    view.adoption.release_sha256 === current.release_sha256 &&
    view.adoption.phase !== "rolled_back"
      ? await read?.(approval).catch(() => "unverified")
      : "unverified";
  return {
    ...view,
    adoption: { ...view.adoption, phase: "applying" as const, code: null },
    proofDetail:
      evidence === "settled"
        ? `Approved stack operations are verified. Workload delivery is not verified here. ${next}`
        : `Delivery was recorded by the Gate. It is not verified here. ${next}`,
  };
}
