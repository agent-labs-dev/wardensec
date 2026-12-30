import { ZodError } from "zod";
import { AwsError, TransportError } from "../awslite/http.js";
import { refusalKind } from "../install/aws.js";
import { AwsCallError } from "../install/aws-call.js";
import { KubeClientError } from "../install/kube/client.js";
import { KubeTokenError } from "../install/kube/token.js";
import { VENDOR_CONTACT } from "../install/vendor-contact.js";
import type { DnsEnv } from "../launch/dns.js";
import { zoneIssue } from "./answers.js";
import { awsReadFailure } from "./aws-failure-words.js";
import { classifyExpiry, refreshCommand } from "./session.js";
import { identity, SharedReadError, SharedSessionUnavailable } from "./shared-baseline.js";
import { DelegationReadError, externalRecords, UnexpectedAnswer } from "./shared-observations.js";
import { classifyUpgradeObserveError } from "./upgrade-observe.js";

export class ClusterAccessUnavailable extends Error {
  override readonly name = "ClusterAccessUnavailable";
}

const AGAIN = `Run setup again. If it stops here again, send the run record to ${VENDOR_CONTACT.support}.`;
const WAIT = "Wait a few minutes, then run setup again.";

const OUTCOME: Record<string, string> = {
  answered: "answered",
  "no-answer": "did not answer",
  "no-address": "has no address",
  "no-delegation": "gave no delegation",
};
const servers = (e: DelegationReadError) =>
  e.servers
    .map(
      (s) =>
        `${s.ns} (${s.ip ?? "no address"}) ${OUTCOME[s.outcome] ?? (s.outcome.startsWith("answer ") ? `gave ${s.outcome}` : `answered ${s.outcome}`)}`,
    )
    .join(", ");

function delegationWords(e: DelegationReadError): string[] {
  const parent = e.parent ?? "the parent zone";
  switch (e.reason) {
    case "no-address":
      return [
        `Setup could not resolve the addresses of the name servers of ${parent}, ${e.servers
          .filter((s) => s.outcome === "no-address")
          .map((s) => s.ns)
          .join(", ")}: the resolvers ${e.resolvers.join(", ")} gave none.`,
        "Run setup from a network whose resolvers resolve those names, then run setup again.",
      ];
    case "unreachable": {
      const silent = e.servers.filter((s) => s.outcome !== "answered");
      const named = silent.map((s) => `${s.ns} (${s.ip ?? "no address"})`).join(", ");
      const port = "did not answer on UDP or TCP port 53 (no answer, refused or blocked)";
      return [
        !e.servers.length
          ? `Setup could not ask the name servers of ${parent} directly on UDP or TCP port 53.`
          : silent.length < e.servers.length
            ? `Of the name servers of ${parent}, ${named} ${port}; the others answered.`
            : `The name servers of ${parent}, ${named}, ${port}.`,
        `With --where-dns-lives elsewhere, setup records how ${parent} delegates ${e.zone} from those name servers, and removal reads it from them the same way.`,
        `Run setup from a network that reaches them on port 53, or answer --where-dns-lives route53-here if ${parent} is a Route 53 zone in this account.`,
      ];
    }
    case "no-parent":
      return [
        `Setup could not find the zone above ${e.zone}: the resolvers ${e.resolvers.join(", ")} returned no name servers for any zone above it.`,
        "Setup asks them on UDP or TCP port 53. Run setup from a network whose resolvers answer on port 53, then run setup again.",
      ];
    case "disagree":
      return [
        `The name servers of ${parent} gave different answers for ${e.zone}: ${servers(e)}.`,
        "This happens while a change to the delegation is still spreading. Wait until they agree, then run setup again.",
      ];
    case "answered-unusably":
      return [
        `The name servers of ${parent} did not give a usable delegation for ${e.zone}: ${servers(e)}.`,
        `Check how ${parent} delegates ${e.zone}, then run setup again.`,
      ];
  }
}

/**
 * `setup answers` with --where-dns-lives elsewhere asks the parent's own name servers once, the read `setup go` makes
 * before approval, so a network that cannot reach them on port 53 is named before the administrator applies any
 * prerequisite. Only a parent the resolvers cannot find, or whose name servers cannot be resolved or reached, stops
 * here; a delegation that does not exist yet or is still spreading is go's to judge, as is any other failure.
 * `zone` is the normalized answer. The DNS client drops a trailing dot itself, so a name that still has one is refused
 * before it is looked up.
 */
export async function answersDelegationStop(zone: string, dns: DnsEnv): Promise<string[] | null> {
  const issue = zoneIssue(zone);
  if (issue !== undefined) return [`zone: ${issue}. Nothing was written.`];
  try {
    await externalRecords(zone.toLowerCase(), dns);
    return null;
  } catch (e) {
    if (!(e instanceof DelegationReadError) || !["unreachable", "no-address", "no-parent"].includes(e.reason))
      return null;
    return [...delegationWords(e), "Nothing was written."];
  }
}

function awsWords(e: AwsCallError | AwsError): string[] {
  const op = awsReadFailure(e.service, e instanceof AwsCallError ? e.action : e.operation, e);
  const action = `${e.service}:${e instanceof AwsCallError ? e.action : e.operation}`;
  switch (classifyUpgradeObserveError(e).errorClass) {
    case "denied": {
      const kind = e instanceof AwsCallError ? refusalKind(e) : "grant";
      const policy = e instanceof AwsCallError ? (e.deniedBy ?? "") : "";
      if (kind === "explicit")
        return [
          `${op} was denied by an explicit deny in ${/^[aeiou]/.test(policy) ? "an" : "a"} ${policy}, which no grant overrides.`,
          `Remove that deny for the setup session's read access to ${action}, then run setup again.`,
        ];
      if (kind === "service")
        return [
          `${op} was denied: no resource-based policy allows this account the read.`,
          "Run setup in the account that may read it, then run setup again.",
        ];
      return [`${op} was denied.`, `Grant the setup session read access to ${action}, then run setup again.`];
    }
    case "throttled":
      return [`AWS throttled ${op}.`, WAIT];
    case "server_5xx":
      return [`AWS failed ${op} with a server error.`, WAIT];
    case "timeout":
    case "network":
      return [
        `${op} did not complete: the network to AWS failed or timed out.`,
        "Check this machine's connection to AWS, then run setup again.",
      ];
    case "malformed":
      return [`AWS answered ${op} in a shape setup does not expect.`, AGAIN];
    default:
      return [`AWS refused ${op}.`, AGAIN];
  }
}

function why(cause: unknown, read: boolean, profile: string | null): string[] {
  if (cause instanceof DelegationReadError) return delegationWords(cause);
  if (cause instanceof SharedSessionUnavailable)
    return [
      "The approved administrator session is unavailable, and setup reads the shared settings through it.",
      "Run setup again when that session is available.",
    ];
  if (classifyExpiry(cause) === "expired")
    return [`Your AWS session expired. To continue, ${refreshCommand(profile)}, then run setup again.`];
  if (cause instanceof AwsCallError || cause instanceof AwsError) return awsWords(cause);
  if (cause instanceof TransportError)
    return [
      "The request to AWS did not complete: the network failed or timed out.",
      "Check this machine's connection to AWS, then run setup again.",
    ];
  if (cause instanceof ClusterAccessUnavailable)
    return [
      "This run has no approved Kubernetes access to the cluster.",
      "Finish the cluster administrator's setup eks-access step, then run setup again.",
    ];
  if (cause instanceof KubeClientError || cause instanceof KubeTokenError)
    return [
      `The cluster's Kubernetes API did not answer this read${cause instanceof KubeClientError ? ` (${cause.code})` : ""}.`,
      "Check that this machine reaches the cluster's API and the setup session's access entry may read the object, then run setup again.",
    ];
  // Nothing was read yet: the failure is in this setup directory's saved state or the baseline it would form.
  if (!read)
    return [
      "Setup could not prepare the shared settings from this setup directory's saved state.",
      `Check that this is the setup directory the install was planned in. ${AGAIN}`,
    ];
  if (cause instanceof UnexpectedAnswer || cause instanceof ZodError || cause instanceof SyntaxError)
    return ["The answer was not in the shape setup expects.", AGAIN];
  return ["Setup could not tell why the read failed.", AGAIN];
}

// Words for a failed shared settings read. They never repeat a provider message, only service:Action, status and code.
export function sharedReadStop(error: unknown, when: "before" | "installed", profile: string | null = null): string[] {
  const target = error instanceof SharedReadError ? error.target : null;
  const cause = error instanceof SharedReadError ? error.cause : error;
  const phase = when === "before" ? "before installation" : "after installation";
  const lines = [
    `Setup could not read ${target ? identity(target) : "the shared settings"} ${phase}.`,
    ...why(cause, target !== null, profile),
  ];
  return when === "before" ? [...lines, "Nothing was submitted."] : lines;
}

// A saved baseline that is gone or differs from the approved plan is tampering, never a read to retry.
export const changedBaselineStop = (file: string) =>
  `The saved shared settings baseline ${file} is missing or does not match the approved plan. Run warden setup go again to review a new plan. Nothing was submitted.`;
