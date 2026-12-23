// When CloudFormation's handler sends a new resource's tags: in the create call itself, or in a tag call after it.
// A create grant may require a request tag only where the handler sends it in the create call. This is read from the
// handlers' own calls as recorded by CloudTrail (each create's requestParameters), not from the registry schemas: the
// certificate's schema says tagOnCreate, yet its handler requests the certificate with no tags and tags it after.

export interface TagTiming {
  /** "unproven": no handler call recorded yet; reported by name, and a release refuses to ship while any remains. */
  readonly when: "in-create" | "after" | "unproven";
  /** The call that carries the tags when they come after the create. */
  readonly tagCall?: string;
  /** Where the tags travel in the create call, or what follows it, as CloudTrail records the handler's request. */
  readonly evidence: string;
}

const inCreate = (evidence: string): TagTiming => ({ when: "in-create", evidence });
const EC2 = "TagSpecifications on the create call";
const ELB = "Tags on the create call";
const EKS = "tags on the create call";

export const CREATE_TAG_TIMING: Readonly<Record<string, TagTiming>> = {
  "acm:RequestCertificate": {
    when: "after",
    tagCall: "acm:AddTagsToCertificate",
    evidence: "no tags in the request; AddTagsToCertificate with every tag follows in the same second",
  },
  "ec2:AllocateAddress": inCreate(EC2),
  "ec2:CreateInternetGateway": inCreate(EC2),
  "ec2:CreateLaunchTemplate": inCreate(EC2),
  "ec2:CreateNatGateway": inCreate(EC2),
  "ec2:CreateRouteTable": inCreate(EC2),
  "ec2:CreateSecurityGroup": inCreate(EC2),
  "ec2:CreateSubnet": inCreate(EC2),
  "ec2:CreateVpc": inCreate(EC2),
  "ec2:CreateVpcEndpoint": inCreate(EC2),
  "ec2:CreateVpcPeeringConnection": inCreate(EC2),
  "ec2:RunInstances": inCreate("the node group's dry run names the launch template, whose tag specifications apply"),
  "eks:CreateAccessEntry": inCreate(EKS),
  "eks:CreateAddon": {
    when: "unproven",
    evidence: "The fresh EKS walk already had the add-on and did not call its create handler",
  },
  "eks:CreateNodegroup": inCreate("CloudTrail recorded tags on the CreateNodegroup request denied at A05"),
  "eks:CreatePodIdentityAssociation": inCreate(EKS),
  "elasticloadbalancing:CreateListener": inCreate(ELB),
  "elasticloadbalancing:CreateLoadBalancer": inCreate(ELB),
  "elasticloadbalancing:CreateRule": inCreate(ELB),
  "elasticloadbalancing:CreateTargetGroup": inCreate(ELB),
  "lambda:CreateCodeSigningConfig": inCreate("Tags on the create call"),
  "servicediscovery:CreatePrivateDnsNamespace": inCreate("Tags on the create call"),
  "servicediscovery:CreateService": inCreate("Tags on the create call"),
  "signer:PutSigningProfile": inCreate("tags on the create call"),
  "wafv2:CreateIPSet": inCreate(
    "tags on the create call (CloudTrail, sandbox probe 2026-12-03T19:50:51Z: CloudFormation's request carries tags with the template's tag and the aws:cloudformation:* keys)",
  ),
};

/** The calls that only add or remove tags: a condition on the request's tags is what they are for. */
export const TAG_ONLY = new Set([
  "acm:AddTagsToCertificate",
  "acm:RemoveTagsFromCertificate",
  "ec2:CreateTags",
  "ec2:DeleteTags",
  "eks:TagResource",
  "eks:UntagResource",
  "elasticloadbalancing:AddTags",
  "elasticloadbalancing:RemoveTags",
  "lambda:TagResource",
  "lambda:UntagResource",
  "servicediscovery:TagResource",
  "servicediscovery:UntagResource",
  "signer:TagResource",
  "signer:UntagResource",
  "wafv2:TagResource",
  "wafv2:UntagResource",
]);

/** Allow statements that name what they exclude rather than what they grant, by Sid, each with its reason. */
export const NOT_ACTION_STATEMENTS: Readonly<Record<string, string>> = {};

/**
 * Actions whose live CloudFormation requests populate aws:RequestTag/aws:* during IAM evaluation.
 * Other services carry aws:cloudformation:* in the request payload yet omit aws:-prefixed keys from aws:RequestTag,
 * so conditioning on aws:RequestTag/aws:* on any unlisted action blocks live deploys.
 */
export const SYSTEM_REQUEST_TAG_ACTIONS: Readonly<Record<string, string>> = {
  "servicediscovery:CreateService": "Cloud Map evaluates CloudFormation system tags under aws:RequestTag",
  "signer:PutSigningProfile": "Signer evaluates CloudFormation system tags under aws:RequestTag",
};

/** Condition keys that inspect aws:-reserved request tags across any operator. */
export const systemRequestTagKeys = (condition: unknown): string[] =>
  Object.values((condition ?? {}) as Record<string, Record<string, unknown>>).flatMap((keys) =>
    Object.keys(keys).filter((k) => k.toLowerCase().startsWith("aws:requesttag/aws:")),
  );

export interface SystemRequestTagCheck {
  readonly disallowed: string[];
  readonly overlap: string[];
  readonly pending: string[];
}

/**
 * Checks statements that condition on aws:RequestTag/aws:* against the proven and pending maps, refusing unlisted
 * actions and actions listed in both maps, and naming the pending actions the statements rely on.
 */
export function checkSystemRequestTags(
  statements: readonly {
    readonly Sid?: string;
    readonly Action?: string | readonly string[];
    readonly Condition?: unknown;
  }[],
  proven: Readonly<Record<string, string>> = SYSTEM_REQUEST_TAG_ACTIONS,
  pending: Readonly<Record<string, string>> = {},
): SystemRequestTagCheck {
  const disallowed: string[] = [];
  const pendingUsed = new Set<string>();
  const overlap = Object.keys(pending)
    .filter((a) => Object.hasOwn(proven, a))
    .sort();
  for (const s of statements) {
    const keys = systemRequestTagKeys(s.Condition);
    if (keys.length === 0) continue;
    const actions = [s.Action ?? []].flat() as string[];
    const unlisted = actions.filter((a) => !Object.hasOwn(proven, a) && !Object.hasOwn(pending, a));
    if (actions.length === 0 || unlisted.length > 0)
      disallowed.push(`${s.Sid} (${unlisted.join(", ") || "no Action"}): ${keys.join(", ")}`);
    for (const a of actions) if (Object.hasOwn(pending, a)) pendingUsed.add(a);
  }
  return { disallowed, overlap, pending: [...pendingUsed].sort() };
}
