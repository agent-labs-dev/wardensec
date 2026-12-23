// The names a Proof run owns and the ARN patterns that make something a flag; the boundary, sessions, escapes and
// arena all read them from here. A flag's name begins `wdp-<run>-`, anchored at the start of the name inside one
// resource type's ARN space (`arn:aws:s3:::payments/wdp-<run>-x`, an object key in a real bucket, matches nothing).
// Services whose ARNs carry no chosen name (EC2, KMS, Cognito ids) have no flag pattern, so nothing there is a flag.

export class ProofRenderError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProofRenderError";
  }
}

/** The tag every resource a run creates carries, keyed by the run id (frozen wire name until the rename pass). */
export const RUN_TAG = "wardensec-proof";
export const PROOF_PATH = "/wardensec-proof/";
export const BOUNDARY_NAME = "wardensec-proof-boundary";

const RUN = /^[a-z0-9]{6,12}$/;
const ORG = /^o-[a-z0-9]{10,32}$/;
const OU_PATH = /^o-[a-z0-9]{10,32}\/r-[0-9a-z]{4,32}(\/ou-[0-9a-z]{4,32}-[a-z0-9]{8,32})*\/$/;
const ACCOUNT = /^\d{12}$/;
const REGION = /^[a-z]{2}(-gov)?-[a-z]+-\d$/;

export function checkRun(run: string): string {
  if (!RUN.test(run)) throw new ProofRenderError(`run id "${run}" is not 6 to 12 lower-case letters and digits`);
  return run;
}
export function checkOrg(org: string): string {
  if (!ORG.test(org)) throw new ProofRenderError(`organization id "${org}" is not an AWS organization id`);
  return org;
}
export function checkOrgPath(p: string): string {
  if (!OU_PATH.test(p)) throw new ProofRenderError(`"${p}" is not an organization path ending in /`);
  return p;
}
export function checkAccount(a: string): string {
  if (!ACCOUNT.test(a)) throw new ProofRenderError(`"${a}" is not a 12-digit account id`);
  return a;
}
export function checkRegion(r: string): string {
  if (!REGION.test(r)) throw new ProofRenderError(`"${r}" is not a Region name`);
  return r;
}

export const flagPrefix = (run: string): string => `wdp-${checkRun(run)}-`;
/** The source identity every executor session carries: `wdp-<run>-<chain>`. */
export const sourceIdentityPattern = (run: string): string => `${flagPrefix(run)}*`;

export const boundaryArn = (account: string): string =>
  `arn:aws:iam::${checkAccount(account)}:policy${PROOF_PATH}${BOUNDARY_NAME}`;
export const BOUNDARY_ARN_ANY = `arn:aws:iam::*:policy${PROOF_PATH}${BOUNDARY_NAME}`;

export const footholdRoleName = (run: string, n: number): string => `foothold-${checkRun(run)}-${n}`;
export const footholdUserName = (run: string): string => `foothold-${checkRun(run)}-f4`;
/** A planted escalation target: a flag, so its name carries the flag prefix. */
export const flagRoleName = (run: string, n: number): string => `${flagPrefix(run)}flag-role-${n}`;

export const footholdArns = (run: string): string[] => [`arn:aws:iam::*:*${PROOF_PATH}foothold-${checkRun(run)}-*`];

/**
 * Flag ARN patterns, one per service the arena plants a flag in, and nothing else: a name-only pattern on a service
 * the arena never plants would open that whole service to the boundary's A2.
 */
export function flagArns(run: string): string[] {
  const f = flagPrefix(run);
  return [`arn:aws:s3:::${f}*`, `arn:aws:iam::*:*${PROOF_PATH}${f}*`, `arn:aws:secretsmanager:*:*:secret:${f}*`];
}

export const FLAG_SERVICES = ["s3", "iam", "secretsmanager"] as const;

/**
 * Warden's own resources and the run's own machinery: no call by a bounded principal reaches them, reads included.
 * The install names everything `Wardensec-*` / `wardensec-*` (`?` takes either case); the run's working principals
 * are `Proof-*` under the proof path; the boundary is the managed policy under it.
 */
export const WARDEN_AND_RUN_ARNS: readonly string[] = [
  `arn:aws:iam::*:*${PROOF_PATH}${BOUNDARY_NAME}`,
  `arn:aws:iam::*:*${PROOF_PATH}Proof-*`,
  "arn:aws:iam::*:*/Wardensec-*",
  // The install's lower-case roles, named one by one: a `?ardensec-*` pattern would also match the proof path itself.
  "arn:aws:iam::*:role/wardensec-s*",
  "arn:aws:iam::*:role/wardensec-node",
  "arn:aws:s3:::wardensec-*",
  "arn:aws:cloudformation:*:*:stack/?ardensec-*",
  "arn:aws:lambda:*:*:function:?ardensec-*",
  "arn:aws:kms:*:*:alias/wardensec*",
  "arn:aws:logs:*:*:log-group:/wardensec/*",
];
