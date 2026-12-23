import type { AssetClass, AssetClassRule, EvidenceKind } from "../model/index.js";

// asset_class: derived from the record's kind and a few trusted attributes, then overlaid by the signed policy's
// `assets.classes` rules.

export interface Tag {
  key: string;
  value: string;
}

export interface AssetInput {
  kind: EvidenceKind | string;
  arn?: string | undefined;
  tags?: readonly Tag[] | undefined;
  // kms.key KeyUsage.
  keyUsage?: string | undefined;
}

const IDENTITY_KINDS: ReadonlySet<string> = new Set([
  "iam.user",
  "iam.role",
  "iam.group",
  "iam.access_key",
  "iam.credential_report",
  "iam.oidc_provider",
  "iam.saml_provider",
  "iam.instance_profile",
  "eks.access_entry",
  "eks.pod_identity_assoc",
  "k8s.serviceaccount",
  "k8s.aws_auth",
]);

const SECRET_STORE_KINDS: ReadonlySet<string> = new Set(["sm.resource_policy", "k8s.externalsecret"]);

// KMS SIGN_VERIFY → signing_key, trails → audit_log, SM/SSM → secret_store; principals → identity.
export function deriveAssetClass(input: AssetInput): AssetClass {
  const kind = input.kind;
  if (kind === "kms.key") return input.keyUsage === "SIGN_VERIFY" ? "signing_key" : "none";
  if (kind.startsWith("cloudtrail.")) return "audit_log";
  if (SECRET_STORE_KINDS.has(kind) || kind.startsWith("secretsmanager.") || kind.startsWith("ssm."))
    return "secret_store";
  if (IDENTITY_KINDS.has(kind)) return "identity";
  return "none";
}

// "*" matches any run of characters, "?" one; everything else literal.
export function globToRegExp(pattern: string): RegExp {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`);
}

interface CompiledRule {
  arn: RegExp | null;
  tagKey: string | null;
  tagValue: string | null;
  cls: AssetClass;
}

// Classes calibration weighs (asset_class:audit_log|secret_store) or a pack keys on: never overlaid downward.
const STRUCTURAL: ReadonlySet<AssetClass> = new Set(["audit_log", "secret_store", "signing_key"]);

export class AssetClassifier {
  readonly #rules: CompiledRule[];

  constructor(rules: readonly AssetClassRule[] = []) {
    this.#rules = rules.map((r) => {
      const tag = r.match.tag;
      const eq = tag === undefined ? -1 : tag.indexOf("=");
      return {
        arn: r.match.arn_pattern === undefined ? null : globToRegExp(r.match.arn_pattern),
        tagKey: tag === undefined ? null : tag.slice(0, eq),
        // "key=" matches the key alone.
        tagValue: tag === undefined || eq === tag.length - 1 ? null : tag.slice(eq + 1),
        cls: r.class,
      };
    });
  }

  classify(input: AssetInput): AssetClass {
    const derived = deriveAssetClass(input);
    for (const rule of this.#rules) {
      if (rule.arn !== null && (input.arn === undefined || !rule.arn.test(input.arn))) continue;
      if (rule.tagKey !== null) {
        const hit = (input.tags ?? []).some(
          (t) => t.key === rule.tagKey && (rule.tagValue === null || t.value === rule.tagValue),
        );
        if (!hit) continue;
      }
      return STRUCTURAL.has(derived) ? derived : rule.cls;
    }
    return derived;
  }
}
