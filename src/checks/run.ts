import type { ModelRole, ModelsLock } from "../model/config.js";
import { subscriptionCounts } from "../notify/subscription-counts.js";
import { type BedrockReadPorts, checkModelAccess, type ProbeOutcome } from "../setup/agents.js";
import {
  CHECK_REFUSED,
  type CheckAnswer,
  type CheckId,
  type CheckItem,
  callClaimKey,
  type EmailRecipient,
  HUB_TOPICS,
  MAX_CLUSTERS,
  MAX_PROBES_PER_DAY,
  overallStatus,
  PROBE_WORST_USD,
  parseCheckRequest,
  probeClaimKey,
  type Reason,
} from "./catalogue.js";

// The checks function validates the request and claims the check's minute before reading.
// A claim already there answers "limited" and reads nothing.

export type Claim = "claimed" | "taken";

export interface ClaimStore {
  // Puts a small object at `key` only if no object is there (If-None-Match: *). Throws when S3 answers neither.
  claim(key: string, body: Uint8Array): Promise<Claim>;
}

export interface Cluster {
  readonly account: string;
  readonly region: string;
  readonly name: string;
}

export interface BoardFacts {
  // When the scanner's last run finished.
  readonly finished: string;
  readonly clusters: readonly Cluster[];
}

export interface ResolverAnswer {
  readonly server: string;
  readonly rcode: string;
  readonly nameServers: readonly string[];
}

export interface Subscription {
  readonly hint: string;
  readonly state: EmailRecipient["state"] | "authenticated";
}

export interface GateStackSetResult {
  readonly at: string;
  readonly outcome: "ok" | "trusted_access_refused" | "other";
}

export interface CheckReads {
  readonly bedrock: Pick<BedrockReadPorts, "region" | "listFoundationModels" | "listInferenceProfiles"> & {
    // One Converse call with maxTokens 1, as the function's own role, sent to `region`.
    probe(modelId: string, region: string): Promise<ProbeOutcome>;
  };
  // The console's zone as the edge stack records it, or "no_edge" when there is no edge stack. Throws when unread.
  edgeZone(): Promise<{ readonly name: string; readonly nameServers: readonly string[] } | "no_edge">;
  // The zone's NS records from each public resolver.
  resolverNameServers(zone: string): Promise<readonly ResolverAnswer[]>;
  // Each e-mail subscription of one hub topic, including whether confirmed Pager mail is protected.
  emailSubscriptions(topic: (typeof HUB_TOPICS)[number]): Promise<readonly Subscription[]>;
  // The scanner's last board, or null when it could not be read.
  board(): Promise<BoardFacts | null>;
  // The cluster's authentication mode through its account's read role. Throws when unread.
  clusterMode(cluster: Cluster): Promise<string | null>;
  // "none": the account is in no organisation. Throws when unread.
  organisation(): Promise<{ readonly management: boolean } | "none">;
  // Whether StackSets has trusted access (management account only). Throws when unread.
  stackSetsTrustedAccess(): Promise<boolean>;
  // The gate's last StackSet operation, or null when it has none.
  gateStackSet(): Promise<GateStackSetResult | null>;
}

export interface ChecksDeps {
  readonly instance: string;
  readonly now: () => Date;
  readonly claims: ClaimStore;
  readonly reads: CheckReads;
  // The release's models.lock: which models each role may use (src/checks/models.ts).
  readonly lock: ModelsLock;
}

export type ChecksResponse = CheckAnswer | { readonly refused: typeof CHECK_REFUSED };

const encoder = new TextEncoder();
const body = (value: Readonly<Record<string, string | number>>): Uint8Array => encoder.encode(JSON.stringify(value));

const ROLES: readonly ModelRole[] = ["lead", "triage", "hunt", "refuter"];

function item(subject: string, status: CheckItem["status"], reason: Reason, detail?: string): CheckItem {
  return detail === undefined ? { subject, status, reason } : { subject, status, reason, detail };
}

function answer(
  check: CheckId,
  source: CheckAnswer["source"],
  at: string | null,
  items: readonly CheckItem[],
  extra: Partial<Pick<CheckAnswer, "seen_at" | "probes">> = {},
): CheckAnswer {
  return { check, status: overallStatus(items), source, at, items, ...extra };
}

// ---- bedrock_access ----

const PROBE_REASON: Readonly<Record<ProbeOutcome, Reason>> = {
  ok: "model_ok",
  no_access: "model_no_access",
  not_in_region: "model_not_in_region",
  throttled: "model_throttled",
  failed: "model_failed",
  not_probed: "model_not_probed",
};

async function bedrockAccess(deps: ChecksDeps, at: Date): Promise<CheckAnswer> {
  let used = 0;
  let exhausted = false;
  // Each probe first claims one of today's ten slots, in order. All ten taken: not probed, nothing sent.
  const claimSlot = async (model: string): Promise<boolean> => {
    if (exhausted) return false;
    for (let slot = 1; slot <= MAX_PROBES_PER_DAY; slot++) {
      const got = await deps.claims.claim(
        probeClaimKey(deps.instance, at, slot),
        body({ model, usd: PROBE_WORST_USD, at: at.toISOString() }),
      );
      if (got === "claimed") return true;
    }
    exhausted = true;
    return false;
  };
  const ports: BedrockReadPorts = {
    region: deps.reads.bedrock.region,
    listFoundationModels: () => deps.reads.bedrock.listFoundationModels(),
    listInferenceProfiles: () => deps.reads.bedrock.listInferenceProfiles(),
    async probe(principal, modelId, region) {
      if (principal !== "agent_role") return "not_probed";
      let claimed: boolean;
      try {
        claimed = await claimSlot(modelId);
      } catch {
        return "not_probed";
      }
      if (!claimed) return "not_probed";
      used += 1;
      return await deps.reads.bedrock.probe(modelId, region);
    },
    quotas: () => Promise.reject(new Error("quotas are not read by the checks function")),
  };
  const report = await checkModelAccess(deps.lock, ports, {
    maxProbes: MAX_PROBES_PER_DAY,
    // Every probe is sent from the hub region, where the agents call from; no probe can show where a profile sends a
    // call, so the destinations are named as a prerequisite instead (src/setup/agents.ts destinationsSentence).
    adminProbe: false,
  });
  const items: CheckItem[] = [];
  for (const role of ROLES) {
    const r = report.roles[role];
    if (!report.bedrock_in_region) {
      items.push(item(role, "unknown", "bedrock_unreadable"));
      continue;
    }
    if (r.chosen !== null) {
      items.push(item(role, "done", "model_ok", r.chosen));
      continue;
    }
    const last = r.attempts[r.attempts.length - 1];
    if (last === undefined) {
      items.push(item(role, "needed", "model_not_listed"));
      continue;
    }
    const reason = PROBE_REASON[last.outcome];
    // Not probed, failed or throttled prove nothing about access; only a refusal or an absence is "needed".
    const status = last.outcome === "no_access" || last.outcome === "not_in_region" ? "needed" : "unknown";
    items.push(item(role, status, reason, last.model));
  }
  return answer("bedrock_access", "aws", at.toISOString(), items, { probes: { used, limit_reached: exhausted } });
}

// ---- dns_delegation ----

const normalise = (name: string): string => name.toLowerCase().replace(/\.$/, "");

function sameSet(a: readonly string[], b: readonly string[]): boolean {
  const x = new Set(a.map(normalise));
  const y = new Set(b.map(normalise));
  return x.size === y.size && [...x].every((n) => y.has(n));
}

async function dnsDelegation(deps: ChecksDeps, at: Date): Promise<CheckAnswer> {
  let zone: Awaited<ReturnType<CheckReads["edgeZone"]>>;
  try {
    zone = await deps.reads.edgeZone();
  } catch {
    return answer("dns_delegation", null, null, [item("zone", "unknown", "zone_unread")]);
  }
  if (zone === "no_edge")
    return answer("dns_delegation", "aws", at.toISOString(), [item("zone", "not_needed", "no_edge")]);
  if (zone.nameServers.length === 0)
    return answer("dns_delegation", null, null, [item(zone.name, "unknown", "zone_unread")]);
  let answers: readonly ResolverAnswer[];
  try {
    answers = await deps.reads.resolverNameServers(zone.name);
  } catch {
    answers = [];
  }
  const items: CheckItem[] = answers.map((a) => {
    if (a.rcode !== "NOERROR" || a.nameServers.length === 0)
      return item(zone.name, "unknown", "ns_unanswered", a.server);
    return sameSet(a.nameServers, zone.nameServers)
      ? item(zone.name, "done", "ns_match", a.server)
      : item(zone.name, "needed", "ns_mismatch", a.server);
  });
  if (items.length === 0) items.push(item(zone.name, "unknown", "ns_unanswered"));
  return answer("dns_delegation", "aws", at.toISOString(), items);
}

// ---- email_confirmed ----

async function emailConfirmed(deps: ChecksDeps, at: Date): Promise<CheckAnswer> {
  const items: CheckItem[] = [];
  const recipients: Partial<Record<(typeof HUB_TOPICS)[number], EmailRecipient[]>> = {};
  for (const topic of HUB_TOPICS) {
    let subs: readonly Subscription[];
    try {
      subs = await deps.reads.emailSubscriptions(topic);
    } catch {
      items.push(item(topic, "unknown", "topic_unread"));
      continue;
    }
    recipients[topic] = subs.map(({ hint, state }) => ({
      hint,
      state: state === "authenticated" ? "confirmed" : state,
    }));
    const counts = subscriptionCounts(subs.map((s) => s.state));
    if (counts.confirmed + counts.pending === 0) {
      items.push(item(topic, "needed", "no_email_subscription"));
      continue;
    }
    const { pending, authenticated } = counts;
    const confirmed = counts.confirmed - authenticated;
    const pager = topic === "wardensec-pager";
    if (authenticated > 0)
      items.push(item(topic, pager ? "needed" : "done", "sub_authenticated", String(authenticated)));
    if (confirmed > 0)
      items.push(
        item(
          topic,
          pager ? "needed" : "done",
          pager ? "sub_protection_unverified" : "sub_confirmed",
          String(confirmed),
        ),
      );
    if (pending > 0) items.push(item(topic, "needed", "sub_pending", String(pending)));
  }
  return { ...answer("email_confirmed", "aws", at.toISOString(), items), email_recipients: recipients };
}

// ---- eks_access_entries ----

const ACCESS_ENTRY_MODES: ReadonlySet<string> = new Set(["API", "API_AND_CONFIG_MAP"]);

async function eksAccessEntries(deps: ChecksDeps, at: Date): Promise<CheckAnswer> {
  let board: BoardFacts | null;
  try {
    board = await deps.reads.board();
  } catch {
    board = null;
  }
  if (board === null) return answer("eks_access_entries", null, null, [item("clusters", "unknown", "board_unread")]);
  if (board.clusters.length === 0) {
    return {
      check: "eks_access_entries",
      status: "not_needed",
      source: "scanner",
      at: board.finished,
      seen_at: board.finished,
      items: [item("clusters", "not_needed", "no_clusters_seen")],
    };
  }
  const items: CheckItem[] = [];
  for (const [i, c] of board.clusters.entries()) {
    const subject = `${c.account}/${c.region}/${c.name}`;
    if (i >= MAX_CLUSTERS) {
      items.push(item(subject, "unknown", "cluster_over_cap"));
      continue;
    }
    let mode: string | null;
    try {
      mode = await deps.reads.clusterMode(c);
    } catch {
      items.push(item(subject, "unknown", "cluster_unread"));
      continue;
    }
    if (mode !== null && ACCESS_ENTRY_MODES.has(mode)) items.push(item(subject, "done", "mode_api", mode));
    else if (mode === "CONFIG_MAP") items.push(item(subject, "needed", "mode_config_map", mode));
    else items.push(item(subject, "unknown", "cluster_unread"));
  }
  return answer("eks_access_entries", "aws", at.toISOString(), items, { seen_at: board.finished });
}

// ---- org_trusted_access ----

async function orgTrustedAccess(deps: ChecksDeps, at: Date): Promise<CheckAnswer> {
  let org: Awaited<ReturnType<CheckReads["organisation"]>>;
  try {
    org = await deps.reads.organisation();
  } catch {
    return answer("org_trusted_access", null, null, [item("organisation", "unknown", "org_unread")]);
  }
  if (org === "none")
    return answer("org_trusted_access", "aws", at.toISOString(), [
      item("organisation", "not_needed", "no_organisation"),
    ]);
  if (org.management) {
    try {
      const on = await deps.reads.stackSetsTrustedAccess();
      return answer("org_trusted_access", "aws", at.toISOString(), [
        on ? item("organisation", "done", "trusted_access_on") : item("organisation", "needed", "trusted_access_off"),
      ]);
    } catch {
      return answer("org_trusted_access", null, null, [item("organisation", "unknown", "org_unread")]);
    }
  }
  // Not the management account: it cannot read the setting, so the gate's last StackSet result answers, with its time.
  let result: GateStackSetResult | null;
  try {
    result = await deps.reads.gateStackSet();
  } catch {
    result = null;
  }
  if (result === null)
    return answer("org_trusted_access", null, null, [item("organisation", "unknown", "gate_no_result")]);
  if (result.outcome === "ok")
    return answer("org_trusted_access", "gate", result.at, [item("organisation", "done", "gate_stackset_ok")]);
  if (result.outcome === "trusted_access_refused")
    return answer("org_trusted_access", "gate", result.at, [
      item("organisation", "needed", "gate_trusted_access_refused"),
    ]);
  return answer("org_trusted_access", null, null, [item("organisation", "unknown", "gate_no_result")]);
}

const RUN: Readonly<Record<CheckId, (deps: ChecksDeps, at: Date) => Promise<CheckAnswer>>> = {
  bedrock_access: bedrockAccess,
  dns_delegation: dnsDelegation,
  email_confirmed: emailConfirmed,
  eks_access_entries: eksAccessEntries,
  org_trusted_access: orgTrustedAccess,
};

/** The checks function over its ports: the Lambda entry (src/checks/aws.ts) and the tests call this. */
export function createChecks(deps: ChecksDeps): (event: unknown) => Promise<ChecksResponse> {
  return async (event) => {
    const request = parseCheckRequest(event);
    if (!request.ok) return { refused: CHECK_REFUSED };
    const at = deps.now();
    let claim: Claim;
    try {
      claim = await deps.claims.claim(callClaimKey(deps.instance, request.check, at), body({ at: at.toISOString() }));
    } catch {
      // The minute cannot be claimed, so the limit cannot be shown to hold: read nothing.
      return { check: request.check, status: "unknown", source: null, at: null, items: [] };
    }
    if (claim === "taken") return { check: request.check, status: "limited", source: null, at: null, items: [] };
    try {
      const answer = await RUN[request.check](deps, at);
      if (request.recipient_states === true || answer.email_recipients === undefined) return answer;
      const { email_recipients: _, ...legacy } = answer;
      return legacy;
    } catch {
      return { check: request.check, status: "unknown", source: null, at: null, items: [] };
    }
  };
}
