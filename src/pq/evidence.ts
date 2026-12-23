import { z } from "zod";
import { parentKey } from "../verifier/actions/table.js";

export { parentKey } from "../verifier/actions/table.js";

const nonblank = z.string().refine((value) => value.trim().length > 0);

export const CryptoUseSchema = z.enum([
  "key-establishment",
  "signature",
  "hash",
  "symmetric",
  "firmware-signing",
  "software-signing",
]);
export type CryptoUse = z.infer<typeof CryptoUseSchema>;

const algorithm = z
  .strictObject({
    kind: z.literal("algorithm"),
    algorithm: nonblank,
    parameter: nonblank.optional(),
    profile: nonblank.optional(),
    groupId: z.number().int().positive().optional(),
    application: z.enum(["internal-hardware", "general"]).optional(),
  })
  .readonly();
export type AlgorithmParameters = Omit<z.infer<typeof algorithm>, "kind">;

const choice = z.discriminatedUnion("kind", [
  algorithm,
  z.strictObject({ kind: z.literal("tls-group"), name: nonblank }).readonly(),
]);
export type CryptoChoice = z.infer<typeof choice>;

const origin = {
  protocol: nonblank,
  protocolVersion: nonblank,
  role: nonblank,
  timestamp: z.iso.datetime({ offset: true }),
  source: nonblank,
  confidence: z.enum(["direct", "documented", "hint"]),
};

const configuration = z
  .strictObject({
    ...origin,
    scope: z.literal("configuration"),
    policyName: nonblank.optional(),
    choices: z.array(choice).readonly().optional(),
    complete: z.boolean().optional(),
    documentation: z
      .strictObject({
        url: z.url({ protocol: /^https$/ }),
        dateRead: z.iso.date(),
        sha256: z.string().regex(/^[0-9a-f]{64}$/),
      })
      .readonly()
      .optional(),
  })
  .readonly();
export type ConfiguredOffer = z.infer<typeof configuration>;

const negotiation = z
  .strictObject({
    ...origin,
    scope: z.literal("negotiation"),
    selected: choice.optional(),
  })
  .readonly();
export type NegotiatedSelection = z.infer<typeof negotiation>;

export const CryptoEvidenceSchema = z
  .strictObject({
    use: CryptoUseSchema,
    configured: configuration.optional(),
    observed: negotiation.optional(),
    providerLimitation: z
      .strictObject({ operation: nonblank, reason: nonblank, source: nonblank })
      .readonly()
      .optional(),
  })
  .readonly();
export type CryptoEvidence = z.infer<typeof CryptoEvidenceSchema>;

export type CryptoPurpose =
  | "certificate-subject-key"
  | "issuer-signature"
  | "chain-or-root"
  | "handshake-authentication"
  | "key-establishment"
  | "artifact-signature"
  | "at-rest-wrapping"
  | "other";

const effectiveArn = z
  .string()
  .regex(/^arn:[a-z0-9-]+:[a-z0-9-]+:[a-z0-9-]*:[0-9]*:[^\s]+$/)
  .brand<"EffectiveResourceKey">();
export type EffectiveResourceKey = z.infer<typeof effectiveArn>;
export type EffectiveReference =
  | { readonly kind: "arn"; readonly arn: string }
  | {
      readonly kind: "resolved-alias";
      readonly alias: string;
      readonly bindings: readonly { readonly alias: string; readonly arn: string }[];
    }
  | { readonly kind: "service-id"; readonly namespace: string; readonly id: string };

/** Bind an alias to the exact effective resource using readback joins. Refuse missing or ambiguous joins. */
export function canonicalEffectiveResource(reference: EffectiveReference): EffectiveResourceKey | undefined {
  switch (reference.kind) {
    case "arn":
      return effectiveArn.safeParse(reference.arn).data;
    case "resolved-alias": {
      const arns = new Set(
        reference.bindings.filter((binding) => binding.alias === reference.alias).map(({ arn }) => arn),
      );
      if (arns.size !== 1) return undefined;
      return effectiveArn.safeParse(arns.values().next().value).data;
    }
    case "service-id":
      return effectiveLocal.safeParse([reference.namespace, reference.id]).data;
  }
}

const effectiveLocal = z
  .tuple([nonblank, nonblank])
  .transform((parts) => JSON.stringify(parts))
  .brand<"EffectiveResourceKey">();

export interface FindingParent {
  readonly account: string;
  readonly region: string;
  /** Effective resource ID even when the evidence was read from a declaration. */
  readonly resource: EffectiveResourceKey;
  readonly leg: string;
  readonly use: CryptoUse;
  readonly purpose: CryptoPurpose;
}

export interface FindingComponent {
  readonly kind: "group" | "sni-certificate" | "mtls-anchor";
  /** Stable component ID. Include the SNI binding identity when a certificate has multiple bindings. */
  readonly id: string;
}

export interface DeclarativeOwner {
  readonly resource: string;
  readonly relationship: "declares" | "attaches";
}

export interface PostQuantumFinding {
  readonly parent: FindingParent;
  readonly component?: FindingComponent;
  readonly declarations?: readonly DeclarativeOwner[];
  readonly owner?: string;
  readonly exposure?: "internet-facing" | "private" | "unknown";
  readonly retention?: "long-lived" | "unknown";
  readonly retentionHint?: { readonly duration: string; readonly source: string };
  readonly criticality?: { readonly critical?: boolean; readonly shared?: boolean; readonly source: string };
  readonly serviceVersion?: string;
  readonly controllerVersion?: string;
  readonly evidence: CryptoEvidence;
}

export function componentKey(parent: FindingParent, component: FindingComponent): string {
  return JSON.stringify([parentKey(parent), component.kind, component.id]);
}
