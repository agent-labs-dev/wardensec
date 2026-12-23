// Records for the managed templates' triggers (templates.ts, trigger.ts): one attack record per template that must
// fire, and harmless twins that must not (a deploy pipeline, a rotation, a help-desk reset, an admin with history, a
// CI role on a new runner address, a team's own trail, Warden's own stack). Every identifier is synthetic.

import type { HistoryEvidence } from "../../../defend/creation-history-contract.js";
import { ACCT, at, event, type Raw, role, user } from "../../../rules/clauses/__fixtures__/trail.js";
import { creatorOf } from "../../../rules/clauses/creator.js";
import { h32 } from "../../../rules/clauses/creator-digest.js";
import type { Inventory } from "../../../rules/clauses/trail-view.js";
import { decisionDigest } from "../accept.js";
import type { InstallFacts, KnownPolicies } from "../caller-clauses.js";
import type { CallerBaselines } from "../caller-history.js";
import { resolveTemplate, TEMPLATE_REGISTRY, type Template } from "../templates.js";

export { ACCT, at, event, role, user };

export const MALLORY_KEY = "AKIAEXAMPLEMALLORY01";
export const mallory = (): Raw => user("mallory", MALLORY_KEY);
export const PIPELINE_ROLE = `arn:aws:iam::${ACCT}:role/deploy-pipeline`;
export const pipeline = (): Raw => role("deploy-pipeline");
export const helpdesk = (): Raw => user("helpdesk", "AKIAEXAMPLEHELPDESK1");

/** The bundled template by id, as the verifier resolves it. */
export function template(id: string): Template {
  const e = TEMPLATE_REGISTRY.find((x) => x.ok && x.template.id === id);
  if (e === undefined || !e.ok) throw new Error(`no template ${id}`);
  const r = resolveTemplate({ id, version: e.template.version, sha256: e.sha256 });
  if (!r.ok) throw new Error(`template ${id}: ${r.why}`);
  return r.template;
}

/** The inventory: a minted key belongs to the user the request names, else to the caller. */
export const INVENTORY: Inventory = {
  ipClass: () => "unknown",
  keyOwner: (v) => ({ arn: v.target_user === null ? v.caller.arn : `arn:aws:iam::${v.account}:user/${v.target_user}` }),
  tor_list_fresh: true,
};

/**
 * Baselines in which these principals have history of every kind (every other principal is new). `newNetwork` names
 * principals with history whose call comes from an address they never used (a hotel, a new CI runner).
 */
export function baselines(
  withHistory: readonly string[],
  newNetwork: readonly string[] = [],
  /** What the digests cannot answer: every question (`all`, an install younger than 30 digest days), or a network. */
  unread?: { readonly all?: true; readonly network?: readonly string[] },
): CallerBaselines {
  const is = (p: string, names: readonly string[]) => names.some((n) => p.endsWith(`/${n}`));
  const seen = (p: string) => (unread?.all === true ? null : is(p, withHistory) ? "seen" : "new");
  return {
    creations: seen,
    network: (p) => (unread?.all === true || is(p, unread?.network ?? []) ? null : is(p, newNetwork) ? "new" : seen(p)),
    nightActivity: seen,
    calls: seen,
  };
}

export function historyEvidence(raw: Raw, prior: CallerBaselines = baselines([])): HistoryEvidence | null {
  const { principal } = creatorOf(raw);
  const at = Date.parse(String(raw.eventTime));
  const seen = principal === null ? null : prior.creations(principal, at);
  return seen === null
    ? null
    : {
        account: String(raw.recipientAccountId),
        generation: { number: 1, attempt: "00000000-0000-4000-8000-000000000000", sha256: "f".repeat(64) },
        creator: principal === null ? null : h32(principal),
        trigger_at: at,
        trigger_sha256: decisionDigest(raw),
        reason: seen === "seen" ? "seen" : null,
      };
}

/** Warden's own trail (the organisation trail it reads) and its deploy and stack-set roles. */
export const ORG_TRAIL = `arn:aws:cloudtrail:us-east-1:${ACCT}:trail/org-trail`;
export const WARDEN_DEPLOY = `arn:aws:iam::${ACCT}:role/Wardensec-Deploy`;
export const STACKSET_EXEC = `arn:aws:iam::${ACCT}:role/stacksets-exec-0123456789abcdef`;
export const INSTALL: InstallFacts = {
  rules: [
    "wardensec-trail",
    "wardensec-trail-integrity",
    "wardensec-trail-ecr",
    "wardensec-trail-recon",
    "wardensec-defend-orders",
    "wardensec-trail/wardensec-defend-orders-in",
    "wardensec-trail/wardensec-defend-intake-in",
  ].map((x) => `arn:aws:events:us-east-1:${ACCT}:rule/${x}`),
  trails: [ORG_TRAIL],
  roles: [WARDEN_DEPLOY, STACKSET_EXEC],
};

/** Customer policy documents the intake index proved, by ARN. */
export function policies(docs: Readonly<Record<string, unknown>>): KnownPolicies {
  return { document: (arn) => (Object.hasOwn(docs, arn) ? JSON.stringify(docs[arn]) : null) };
}

export function createAccessKey(caller: Raw, owner: string | null, seconds = 0, over: Raw = {}): Raw {
  return event({
    userIdentity: caller,
    eventTime: at(seconds),
    eventName: "CreateAccessKey",
    readOnly: false,
    requestParameters: owner === null ? null : { userName: owner },
    responseElements: {
      accessKey: {
        accessKeyId: `AKIAEXAMPLE${String(seconds + 1000).padStart(9, "0")}`,
        status: "Active",
        userName: owner ?? String(caller.userName ?? "unknown"),
        createDate: "Oct 20, 2026 2:00:00 AM",
      },
    },
    ...over,
  });
}

export function createUser(caller: Raw, name: string, over: Raw = {}): Raw {
  return event({
    userIdentity: caller,
    eventName: "CreateUser",
    readOnly: false,
    requestParameters: { userName: name },
    responseElements: {
      user: {
        userName: name,
        userId: `AIDAEXAMPLE${name.toUpperCase().padEnd(10, "0").slice(0, 10)}`,
        arn: `arn:aws:iam::${ACCT}:user/${name}`,
        path: "/",
      },
    },
    ...over,
  });
}

export function createRole(caller: Raw, name: string, seconds = 0): Raw {
  return event({
    userIdentity: caller,
    eventTime: at(seconds),
    eventName: "CreateRole",
    readOnly: false,
    requestParameters: { roleName: name },
    responseElements: {
      role: {
        roleName: name,
        roleId: `AROAEXAMPLE${name.toUpperCase().padEnd(10, "0").slice(0, 10)}`,
        arn: `arn:aws:iam::${ACCT}:role/${name}`,
        path: "/",
      },
    },
  });
}

export function attachUserPolicy(caller: Raw, grantee: string, policy: string, seconds = 0): Raw {
  const policyArn = policy.startsWith("arn:") ? policy : `arn:aws:iam::aws:policy/${policy}`;
  return event({
    userIdentity: caller,
    eventTime: at(seconds),
    eventName: "AttachUserPolicy",
    readOnly: false,
    requestParameters: { userName: grantee, policyArn },
  });
}

export function putRolePolicy(caller: Raw, roleName: string, document: unknown, seconds = 0): Raw {
  return event({
    userIdentity: caller,
    eventTime: at(seconds),
    eventName: "PutRolePolicy",
    readOnly: false,
    requestParameters: { roleName, policyName: "inline", policyDocument: JSON.stringify(document) },
  });
}

export function loginProfile(
  caller: Raw,
  name: "CreateLoginProfile" | "UpdateLoginProfile",
  target?: string,
  seconds = 0,
): Raw {
  return event({
    userIdentity: caller,
    eventTime: at(seconds),
    eventName: name,
    readOnly: false,
    requestParameters: target === undefined ? { passwordResetRequired: true } : { userName: target },
    // AWS's response names the user a new login profile is for.
    responseElements:
      name === "CreateLoginProfile"
        ? { loginProfile: { userName: target ?? String(caller.userName ?? ""), passwordResetRequired: true } }
        : null,
  });
}

export function trailCall(caller: Raw, source: "cloudtrail" | "events", name: string, request: Raw): Raw {
  return event({
    userIdentity: caller,
    eventSource: `${source}.amazonaws.com`,
    eventName: name,
    readOnly: false,
    requestParameters: request,
  });
}

export const ADMIN_DOCUMENT = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
export const READ_DOCUMENT = {
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Action: ["s3:GetObject"], Resource: "arn:aws:s3:::reports/*" }],
};
