import { strandedCertificateLines } from "../footprint/stranded-certificate.js";
import type { Act } from "./act.js";
import type { ActOutcome } from "./execute.js";
import { divergenceLines } from "./plan.js";
import { formatSetupRefusal } from "./refusal.js";
import { verifySentence } from "./verify.js";
import { stuckRollbackLines } from "./watch.js";

// A stack in one of these cannot be updated and cannot take another create: CloudFormation requires it to be deleted
// first.
export const NEEDS_DELETING: ReadonlySet<string> = new Set(["ROLLBACK_COMPLETE", "CREATE_FAILED", "DELETE_FAILED"]);

/** Only a stack whose create failed is deleted. One whose update failed still holds what it held before. */
function rollbackNext(stackId: string, status: string, region: string): string[] {
  if (status === "UPDATE_ROLLBACK_COMPLETE")
    return [
      "CloudFormation put the stack back to what it was before this step. Do not delete it.",
      "Fix the cause, then run the same command again. It sends the same approved change as a new change set.",
    ];
  if (status === "UPDATE_ROLLBACK_FAILED") return stuckRollbackLines(stackId, region);
  if (!NEEDS_DELETING.has(status)) return [`Open Events for ${stackId} in CloudFormation to see why rollback failed.`];
  return [
    "This stack name cannot be reused. Deleting it is yours to run, not Warden's:",
    `  aws cloudformation delete-stack --stack-name ${stackId} --region ${region}`,
  ];
}

/** What one step did, in sentences. */
export function outcomeLines(act: Act, outcome: ActOutcome): string[] {
  const region = act.stack?.region ?? "";
  switch (outcome.state) {
    case "done":
      return [
        `${act.id} is done and ${act.verifiedBy} agrees, read from the environment rather than from AWS's answer.`,
      ];
    case "already":
      return [`${act.id} was already as you asked. Nothing was executed; ${act.verifiedBy} verified the environment.`];
    case "already_unverified":
      return [
        `${act.id} is NOT verified. CloudFormation reported no change, so nothing was executed — and ${act.verifiedBy}`,
        "did not then read an environment that says this step is done. Those are two separate readings and only one of them",
        "happened.",
        verifySentence(act, outcome.verdict),
        "Nothing was executed, nothing is undone and nothing is retried. Run this again once the reason above is",
        "settled: it re-reads the environment.",
      ];
    case "not_executed":
      return [
        `${act.id} was NOT executed. CloudFormation's own change list was read and you stopped there, which is the`,
        "whole reason it is shown.",
        `${outcome.dropped} Nothing in your account was created or modified by this step.`,
      ];
    case "not_declared":
      return [
        `${act.id} STOPPED: CloudFormation reported ${outcome.gate.findings.length} change(s) this step did not declare.`,
        `Nothing was executed. ${outcome.dropped}`,
      ];
    case "change_list_refused":
      return [
        `${act.id} stopped. ${outcome.reason} Nothing was executed.`,
        outcome.dropped,
        "Run `warden setup plan` to review what remains. Share the resource name and run log with support.",
      ];
    case "changes_unread":
      return [
        `${act.id} STOPPED: CloudFormation's change list runs past ${outcome.pages} pages and Warden did not read all`,
        "of it. A change list read in part cannot gate the words on the step summary, so nothing was executed.",
        `Change set ${outcome.changeSetId} exists and has executed nothing. Read it in the CloudFormation console.`,
      ];
    case "replanned":
      return [
        `${act.id} STOPPED: the plan changed between the step summary you read and this call, so your approval does not cover`,
        "what was about to run. Nothing was executed.",
        `approved      ${outcome.approved}`,
        `about to run  ${outcome.about}`,
        "Read the step again and approve the plan in front of you.",
      ];
    case "sdk_missing":
      return [
        `${act.id} could not start: ${outcome.service}:${outcome.action} needs an AWS SDK package this image does not`,
        `carry — ${outcome.detail}.`,
        "This is an image problem, not a problem with your AWS setup. Nothing has been created, modified or deleted",
        "and there is nothing to clean up. Use an image whose setup tree carries the package named above.",
      ];
    case "rolled_back": {
      const cause = outcome.cause;
      const rollbackFailed = outcome.status.endsWith("ROLLBACK_FAILED");
      return [
        rollbackFailed
          ? `${act.id} failed. CloudFormation rollback did not finish (${outcome.status}).`
          : `${act.id} failed. CloudFormation reports ${outcome.status}.`,
        cause === null
          ? "AWS reported no failing resource, which is unusual — read the stack's events yourself."
          : `The cause, first by time: ${cause.logicalId} (${cause.resourceType}) ${cause.status} — ${cause.reason}. Every other failure in that list is a consequence of this one.`,
        ...(outcome.survivors.length === 0
          ? [
              rollbackFailed
                ? "The events list no surviving resources."
                : "CloudFormation reports nothing left standing from this attempt.",
            ]
          : [`Still standing from this attempt: ${outcome.survivors.join(", ")}.`]),
        ...strandedCertificateLines(outcome.stranded ?? []),
        ...(act.disclosure.retains.length === 0
          ? []
          : [
              `Kept even by a delete: ${act.disclosure.retains.map((r) => (r.name === "" ? r.logicalId : r.name)).join(", ")}.`,
            ]),
        ...rollbackNext(outcome.stackId, outcome.status, region),
      ];
    }
    case "unknown":
      if (outcome.reason.startsWith("BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH:")) return [outcome.reason];
      if (outcome.reason.startsWith("CFN_OUTCOME_UNKNOWN:"))
        return [
          ...(outcome.awsFacts ?? []),
          formatSetupRefusal("CFN_OUTCOME_UNKNOWN", "APPROVED", "The outcome is unknown. Nothing is lost."),
        ];
      return [
        ...(outcome.awsFacts ?? []),
        `${act.id} is UNKNOWN, which is not the same as failed.`,
        outcome.reason === "credential_expired_while_watching"
          ? "Your AWS session expired while watching. CloudFormation is still building: that work continues without you — losing your session did not stop it."
          : outcome.reason,
        `The stack is ${outcome.stackId ?? "not known here"}; last status ${outcome.lastStatus ?? "not seen"}.`,
        "Refresh your session and run the same command again: it reads the environment and picks up where the environment is.",
      ];
    case "executed_unverified":
      return [
        `${act.id} ran and is NOT yet verified. CloudFormation completed the stack operation and what AWS reports it`,
        `executed is what you approved — and ${act.verifiedBy} has not read an environment that says this step is done.`,
        verifySentence(act, outcome.verdict),
        "The next setup run checks readiness again.",
      ];
    case "verify_failed":
      return [
        `${act.id} VERIFY FAILED — the dangerous one. AWS said the stack operation succeeded and the environment says the step is not done.`,
        verifySentence(act, outcome.verdict),
        "Warden will not retry this. Read both, decide which is wrong, and act yourself.",
      ];
    case "diverged":
      return [
        `${act.id} DIVERGED: what you approved is not what AWS reports it executed. The install stops here.`,
        ...divergenceLines(outcome.rederivation),
      ];
    case "denied":
      return outcome.awsLines
        ? [...outcome.awsLines]
        : [
            `${act.id} DENIED: your session may not ${outcome.service}:${outcome.action}. AWS said ${outcome.code}.`,
            "The environment may be partly changed. Nothing is retried and nothing is undone; the next run re-reads it.",
          ];
    case "window_refused":
      return [...outcome.lines];
    case "failed":
      return outcome.awsLines
        ? [...outcome.awsLines]
        : [`${act.id} failed: ${outcome.reason}. Nothing is retried and nothing is undone.`];
  }
}
