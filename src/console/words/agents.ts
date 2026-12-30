import { VULN_INVESTIGATIONS_PER_DAY } from "../../agent/jobs/vulns.js";
import type { AgentDeniedCode } from "../../awslite/svc/bedrock-runtime.js";
import type { RouteProofMark } from "../../model/agent-memory.js";
import type { Route } from "../../model/bedrock-serving.js";
import { PolicyFile } from "../../model/config.js";
import { shortCommand } from "../../release/command.js";
import type { LanePause } from "../../run/agents/signed-model-state.js";
import { failureCopy } from "./failure-copy.js";

// the sentences the Agents page's record says. Pages import words; they do not hold sentences
// (tools/words-one-place.test.ts).

export const MODEL_HEALTH_WORDS = {
  off: "Off: no model is called",
  on: "On",
  tripped: "Tripped: model calls are paused",
  unavailable: failureCopy`Unavailable: the model request failed. Check model access and retry.`,
} as const;

export const AGENTS_RECORD_WORDS = Object.freeze({
  signed_after_scan: "Signed AI checks run after the full scan.",
  review_lanes: "Review the state, the use and the limits of each AI check",
  /** A job run's name: when it ran. */
  run_of: (when: string): string => `Run of ${when}`,
  // Every agent run carries a planted instruction the models must ignore: a test that they read what they are given as
  // data and never as orders.
  decoy_none: "No run today carried the planted instruction the models must ignore.",
  decoy_line: (ignored: string, runs: string, followed: string | null): string =>
    `Each run carries a planted instruction the models must ignore: ${ignored} of ${runs} ignored it${followed === null ? "" : `, and ${followed} followed it`}.`,
  geo_us: "United States regions (cross-region profile)",
  geo_apac: "Asia Pacific regions (cross-region profile)",
  geo_eu: "European regions (cross-region profile)",
  geo_au: "Australian regions (cross-region profile)",
  geo_jp: "Japanese regions (cross-region profile)",
  geo_in: "Indian regions (cross-region profile)",
  geo_global: "Any region worldwide (signed global profile)",
  logging_on: "On: Bedrock logs each call in your account",
  transcript_note: "Each transcript is bound by its fingerprint in the run's record.",
  trip_unknown:
    "No model was called on the last run: the record that shows whether model help is stopped could not be read whole. Model help resumes on the first run that can read it. The agent record request failed. Review the latest run in Agents.",
  trip_acted: " acted on planted content. It resumes by itself on ",
  trip_tail: ", 7 days after the record of that hit.",
  no_record_head: "Roles, ceilings and job runs",
  no_record: "No agent run has finished yet. Each role's spend and job history appear after the first one.",
  read_only: "Models and ceilings are read only here; they change on Settings, under Agents.",
  not_granted: "chosen, not granted, so not used",
});

// What the run says when Bedrock refuses an agent's model call, by the policy type AWS's refusal named. Each sentence
// names only Regions the run read: the hub's own and the destinations the release's serving table gives for the route.
// The one check that tells the causes apart is the call's CloudTrail event, which Bedrock records in the Region the
// call was made from with the Region that processed it
// (https://docs.aws.amazon.com/bedrock/latest/userguide/cross-region-inference.html,
// https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html).

export const AGENT_DENIED_WORDS = Object.freeze({
  AGENT_DENIED_ORG_POLICY:
    "AWS refused this agent model call and named a service or resource control policy of your organization.",
  AGENT_DENIED_IDENTITY:
    "AWS refused this agent model call and named the agent role's own policy, its permissions boundary or its session policy.",
  AGENT_DENIED_UNNAMED:
    "AWS refused this agent model call and named no policy type: not an organization policy, the role's own policy, its permissions boundary or its session policy.",
  some_region: "the hub's Region",
  any_region: "any commercial Region; the release's serving table names none of them",
  no_route:
    "The release's serving table gives no route for this call, so this message names no Region it could be processed in.",
  head: "Model calls AWS refused on the last run",
  line: "AWS refused some of their model calls; the Agents page names the policy that refused them.",
});

export interface DeniedCallPlace {
  /** The Region the call was made from. */
  readonly hubRegion: string;
  /** The route the call took, from the release's serving table; null when the run has none for it. */
  readonly route: Route | null;
}

const REGION = /^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$/;
const regions = (rs: readonly string[]): string[] => [...new Set(rs.filter((r) => REGION.test(r)))];

/** The sentence for a refused agent model call: what AWS named, where the call may be processed, and the one check. */
export function agentDeniedSentence(code: AgentDeniedCode, place: DeniedCallPlace): string {
  const W = AGENT_DENIED_WORDS;
  const hub = REGION.test(place.hubRegion) ? place.hubRegion : W.some_region;
  const route = place.route;
  let where: string;
  if (route === null) where = W.no_route;
  else if (route.kind === "in_region") where = `Called from ${hub}, ${route.invoke} is processed in ${hub} only.`;
  else if (route.kind === "global") where = `Called from ${hub}, ${route.invoke} may be processed in ${W.any_region}.`;
  else {
    const to = regions(route.destinations);
    where =
      to.length === 0
        ? W.no_route
        : `Called from ${hub}, ${route.invoke} may be processed in ${to.join(", ")}, the Regions the release's serving table lists for it.`;
  }
  const check = `To tell which policy and Region refused it, open the CloudTrail event for this call in ${hub} (event source bedrock.amazonaws.com, event name Converse): its errorCode and additionalEventData.inferenceRegion name the Region that refused it.`;
  return `${W[code]} ${where} ${check}`;
}

// The route proof, on the agents line (300 characters).

export const ROUTE_PROOF_WORDS = Object.freeze({
  max: 300,
  generic_model: "a model reachable only through its profile",
  next_step: "Next step: re-sign the model choice on Settings, under Agents.",
  rules_only: "no other model call ran this run",
  retried: "It is tried again on the next run.",
  once: "It is not tried again until the model choice changes.",
  no_answer: "no answer came in time",
  unsettled: "answered a direct call right after the agents' grant changed, and AWS may still be applying that change",
  NO_HUB_REGION_ROUTE: "no model the choice routes to is served in the hub's Region",
  HUB_ROUTE_ON_DEMAND: "the only model it routes to in the hub's Region is also called directly",
  OtherError: "Bedrock answered an error outside the ones it documents",
});

const answered = (code: string): string => `Bedrock answered ${code}`;

function sentenceFor(mark: RouteProofMark, model: string, now: boolean): string {
  const W = ROUTE_PROOF_WORDS;
  switch (mark.outcome) {
    case "held":
      return `Route check held: AWS refused a direct call of ${model}, which the signed choice reaches only through its profile (${mark.code}).`;
    case "open":
      return now
        ? `Route check: ${model} answered a direct call, so the agents' grant is wider than the signed choice; ${W.rules_only}. ${W.next_step}`
        : `Route check: ${model} answered a direct call on an earlier run, so the agents' grant is wider than the signed choice. ${W.next_step}`;
    case "not_read":
      if (mark.code === "GRANT_UNSETTLED") {
        return `Route check incomplete this run: ${model} ${W.unsettled}; ${W.rules_only}. ${W.retried}`;
      }
      return `Route check incomplete this run: ${mark.code === "NoAnswer" ? W.no_answer : answered(mark.code)}. ${W.retried}`;
    default: {
      const why =
        mark.code === "NO_HUB_REGION_ROUTE" || mark.code === "HUB_ROUTE_ON_DEMAND" || mark.code === "OtherError"
          ? W[mark.code]
          : answered(mark.code);
      return `Route check cannot be made here: ${why}. ${W.once}`;
    }
  }
}

// `now`: made this run. The ARN is named only when the sentence still fits.
export function routeProofSentence(mark: RouteProofMark, now: boolean): string {
  const named = sentenceFor(mark, mark.arn ?? ROUTE_PROOF_WORDS.generic_model, now);
  return named.length <= ROUTE_PROOF_WORDS.max ? named : sentenceFor(mark, ROUTE_PROOF_WORDS.generic_model, now);
}

// When each agent job runs (src/agent/jobs/schedule.ts): the one statement of the cadence, which the Agents page, the
// docs and the website's facts (tools/site-facts.ts) carry as written here.

const SCAN = PolicyFile.shape.scan.parse({});

export const AGENT_JOB_CADENCE = Object.freeze({
  head: "When each job runs",
  intro: `The agents run inside the full scan: once a day from ${SCAN.anchor_utc} UTC by default, or at the interval the signed policy sets.`,
  jobs: Object.freeze([
    "Triage: on every full scan that finds something new, changed or reopened.",
    `Investigate: on every full scan with a case over the bar, and for up to ${VULN_INVESTIGATIONS_PER_DAY} vulnerability looks a day.`,
    "Hunt: when code finds oddities. Once each UTC day it looks over everything since its last daily look, up to two days back; on later full scans that day, over everything since its last look, up to two hours back.",
    "Harden: once each UTC day, and on the first full scan that sees a case closed.",
    "A hunt or harden that a ceiling or a stop cut short runs again on the next full scan.",
    "While a case is active, hunt and harden wait for a full scan after it, and that case is worked first.",
  ] as const),
});

const OPEN_AGENTS = `Run ${shortCommand("status")} to find your console and open Agents.`;

export const LANE_PAUSE_WORDS = {
  pending: `Waiting for the model access check. ${OPEN_AGENTS}`,
  denied: `Paused. Bedrock denied access to the signed model. ${OPEN_AGENTS} Fix its access, then sign the choice again to run a new check.`,
  "invalid-schema": `Paused. The model did not return the required tool response. ${OPEN_AGENTS} Review the model choice.`,
  unknown: `Paused. Warden could not confirm the model call's outcome. ${OPEN_AGENTS} Review the access check, then sign the choice again to run a new one.`,
  budget: `Paused until the next UTC day. The investigation limit was reached. ${OPEN_AGENTS}`,
  throttled: `Paused until the next UTC day. Bedrock throttled the model twice. ${OPEN_AGENTS}`,
  transient: `Paused for this run. Repeated provider failures pause the AI check until the next UTC day. ${OPEN_AGENTS}`,
  route: `Paused. Warden could not verify the installed permissions for the signed model. Run ${shortCommand("footprint", undefined, ["--plain"])} to inspect the grant.`,
} as const satisfies Record<LanePause, string>;

export function signedLanePauseSentence(reason: LanePause, onAgentsPage = false): string {
  const words = LANE_PAUSE_WORDS[reason];
  return onAgentsPage ? words.replace(` ${OPEN_AGENTS}`, "") : words;
}

/** Recorded activity describes a preview. Keep the qualification in the same element as the claim. */
export function modelPreview(recorded?: string | boolean | null): string {
  return recorded ? " (preview, not in this release)" : "";
}

/** The one notice above a list that draws agent roles, and the short tag each role carries under it. */
export const AGENT_PREVIEW_WORDS = Object.freeze({
  notice: "AI agents are a preview. This release does not run them.",
  tag: "Preview",
  rest: ", not in this release",
  /** In place of the agents' own state line in Settings, under a heading that already says "preview". */
  state: "AI agents are a preview, not in this release. This release does not run them.",
});

/** The tag beside an agent's role: "Preview" on the screen, the whole qualification for a screen reader. */
export function previewTag(recorded?: string | boolean | null): string {
  const W = AGENT_PREVIEW_WORDS;
  return recorded ? ` <span class="tag" title="${W.notice}">${W.tag}<span class="sr-only">${W.rest}</span></span>` : "";
}
