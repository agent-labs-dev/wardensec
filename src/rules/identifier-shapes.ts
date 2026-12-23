import { CREDENTIAL_DETECTOR_IDS, DETECTORS, detect } from "../fieldpolicy/detectors.js";
import { highEntropy } from "../fieldpolicy/packs/core.js";

// AWS identifier shapes: an ARN, an EC2-family id, a provider finding id, or a name read with its resource type. Every
// shaped detector reads the whole value. The entropy detector reads the text past an ARN's prefix (or the whole name)
// unsplit, with its own normalisation and tokens, "/" included, so a key holding "/" is read whole. Only a whole
// component in the exact shape of an id AWS writes (32 hex, a UUID, a 12-digit account, an EC2-family id) is set apart
// first: alone it cannot pass the detector's bar (hex and digits stay at or under 4 bits a character), and joined to
// the words around it by the ARN's own "/" it would read as a key.

const PARTITION = "aws(?:-cn|-us-gov|-iso(?:-[a-z])?)?";
const ARN = new RegExp(`^arn:${PARTITION}:[a-z0-9-]{1,63}:[a-z0-9-]{0,32}:(?:[0-9]{12}|aws)?:[!-~]{1,1600}$`);
const ARN_PREFIX = new RegExp(`^arn:${PARTITION}:[a-z0-9-]{1,63}:[a-z0-9-]{0,32}:(?:[0-9]{12}|aws)?:`);
const RESOURCE_ID =
  /^(?:i|eni|sg|vpc|subnet|vol|snap|ami|igw|eigw|nat|rtb|acl|eipalloc|lt|tgw|tgw-attach|pcx|vpce|vgw|cgw|dopt|fs|fsap|eks|r)-[0-9a-f]{8}(?:[0-9a-f]{9})?$/;
const PROVIDER_ID = /^(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;
const AWS_NAME = /^[A-Za-z0-9+=,.@_/-]{1,512}$/;
// An ARN's resource separates its components with "/" and ":".
const PART = /([/:])/;
const ACCOUNT_ID = /^[0-9]{12}$/;

const NAMED_KINDS: readonly RegExp[] = [
  /^cluster$/,
  /^(?:role|user|group|policy|principal|function|instance)(?:_name|_id|_arn)?$/,
  // An access key's name is its key id: never an identifier here, so it keeps the access-key detector's own handling.
  /^AWS::(?:IAM|EKS|Lambda|EC2|ECS|GuardDuty|Inspector2?|SecurityHub)::(?!AccessKey$)[A-Za-z]+$/,
];

export type IdentifierShape = "arn" | "resource_id" | "provider_id" | "aws_name";

/** Which identifier shape the value has, when it has one; a bare name counts only when its kind says it is a name. */
export function identifierShape(value: string, kind?: string): IdentifierShape | undefined {
  if (ARN.test(value)) return "arn";
  if (RESOURCE_ID.test(value)) return "resource_id";
  if (PROVIDER_ID.test(value)) return "provider_id";
  if (kind !== undefined && AWS_NAME.test(value) && NAMED_KINDS.some((re) => re.test(kind))) return "aws_name";
  return undefined;
}

const awsId = (part: string): boolean => RESOURCE_ID.test(part) || PROVIDER_ID.test(part) || ACCOUNT_ID.test(part);

/** The text of an identifier past what AWS writes, unsplit: whole AWS-id components set apart by a space. */
export function ownerText(value: string, shape: IdentifierShape): string {
  if (shape === "resource_id" || shape === "provider_id") return "";
  const rest = shape === "arn" ? value.replace(ARN_PREFIX, "") : value;
  return rest
    .split(PART)
    .map((part) => (awsId(part) ? " " : part))
    .join("");
}

const SHAPED: readonly (typeof DETECTORS)[number][] = DETECTORS.filter((d) => d.id !== "high_entropy");

/** Why an identifier is withheld: a shaped detector anywhere in it, or the entropy detector on one of its components. */
export function identifierReason(
  value: string,
  shape: IdentifierShape,
  hint?: string,
): "secret" | "instruction" | undefined {
  const hit = detect(value, hint === undefined ? {} : { hint }, SHAPED);
  if (hit?.detector === "instruction_bait") return "instruction";
  if (hit !== undefined && CREDENTIAL_DETECTOR_IDS.has(hit.detector)) return "secret";
  const ctx = hint === undefined ? {} : { hint };
  return highEntropy.match(ownerText(value, shape), ctx) === undefined ? undefined : "secret";
}
