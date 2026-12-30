import type { RawPage } from "../../collectors/aws/types.js";
import type { EvidenceKind, EvidenceSource, IsoDateTime, JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// Resource-policy pages (collectors/aws/resource-policies.ts) → lambda.function, sqs.queue, sns.topic, ecr.repository
// and backup.vault items (stage 2 → 3).

type Obj = Record<string, JsonValue>;

export const RESOURCE_POLICY_KINDS = {
  lambda: { kind: "lambda.function", list: "lambda:ListFunctions", policy: "lambda:GetPolicy" },
  sqs: { kind: "sqs.queue", list: "sqs:ListQueues", policy: "sqs:GetQueueAttributes" },
  sns: { kind: "sns.topic", list: "sns:ListTopics", policy: "sns:GetTopicAttributes" },
  ecr: { kind: "ecr.repository", list: "ecr:DescribeRepositories", policy: "ecr:GetRepositoryPolicy" },
  backup: { kind: "backup.vault", list: "backup:ListBackupVaults", policy: "backup:GetBackupVaultAccessPolicy" },
  secretsmanager: {
    kind: "secretsmanager.secret",
    list: "secretsmanager:ListSecrets",
    policy: "secretsmanager:GetResourcePolicy",
  },
} as const satisfies Record<string, { kind: EvidenceKind; list: string; policy: string }>;
export type ResourcePolicyCollector = keyof typeof RESOURCE_POLICY_KINDS;

export function isResourcePolicyCollector(c: string): c is ResourcePolicyCollector {
  return Object.hasOwn(RESOURCE_POLICY_KINDS, c);
}

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

function str(v: JsonValue | undefined): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

function statementsOf(text: string): JsonValue[] | undefined {
  try {
    const statement = obj(JSON.parse(text) as JsonValue)?.Statement;
    return statement === undefined ? undefined : Array.isArray(statement) ? statement : [statement];
  } catch {
    return undefined;
  }
}

// A function's record with what its aliases grant: whoever may call an alias runs the function. Only the grants are
// added, because a deny on one alias does not close the function's other ways in. A function whose own policy was not
// read stays unread.
function withAliases(own: Obj | undefined, aliases: ReadonlyMap<string, string> | undefined): Obj | undefined {
  if (own === undefined || aliases === undefined) return own;
  const text = str(own.Policy);
  const base = text === undefined ? [] : statementsOf(text);
  if (base === undefined) return own;
  const granted = [...aliases]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .flatMap(([, policy]) => statementsOf(policy) ?? [])
    .filter((s) => obj(s)?.Effect === "Allow");
  if (granted.length === 0) return own;
  return { Policy: JSON.stringify({ Version: "2012-10-17", Statement: [...base, ...granted] }), PolicyRead: "present" };
}

interface Buffered {
  raw: Obj;
  source: EvidenceSource;
  observed_at: IsoDateTime;
}

export class ResourcePolicyJoin {
  readonly unmapped: Record<string, number> = {};
  private readonly spec: (typeof RESOURCE_POLICY_KINDS)[ResourcePolicyCollector];
  private readonly listed = new Map<string, Buffered>();
  private readonly policies = new Map<string, Obj>();
  // By function ARN, then alias: the policy text of each alias a function URL answers on.
  private readonly aliases = new Map<string, Map<string, string>>();

  constructor(collector: ResourcePolicyCollector) {
    this.spec = RESOURCE_POLICY_KINDS[collector];
  }

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    const api = page.source.api;
    if (api === this.spec.list) {
      const resources = Array.isArray(body.Resources) ? body.Resources : [];
      for (const r of resources) {
        const o = obj(r);
        const arn = str(o?.Arn);
        if (o !== undefined && arn !== undefined)
          this.listed.set(arn, { raw: o, source: page.source, observed_at: page.observed_at });
      }
      return [];
    }
    if (api === this.spec.policy) {
      const arn = str(body.Arn);
      if (arn === undefined) return [];
      const policy = str(body.Policy);
      const alias = str(body.Alias);
      if (alias !== undefined) {
        const of = this.aliases.get(arn) ?? new Map<string, string>();
        if (policy !== undefined) this.aliases.set(arn, of.set(alias, policy));
        return [];
      }
      if (policy !== undefined) this.policies.set(arn, { Policy: policy, PolicyRead: "present" });
      else if (body.PolicyAbsent === true) this.policies.set(arn, { PolicyRead: "absent" });
      return [];
    }
    this.unmapped[api] = (this.unmapped[api] ?? 0) + 1;
    return [];
  }

  finish(): KindItem[] {
    const out: KindItem[] = [];
    for (const [arn, r] of this.listed) {
      out.push({
        kind: this.spec.kind,
        raw: { ...r.raw, ...withAliases(this.policies.get(arn), this.aliases.get(arn)) },
        source: r.source,
        observed_at: r.observed_at,
      });
    }
    this.listed.clear();
    this.policies.clear();
    this.aliases.clear();
    return out;
  }
}
