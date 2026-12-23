import {
  A1_READS,
  BUCKET_TAGGING,
  DATA_READS,
  IDENTITY_ON_FLAGS,
  ORG_KEY_ABSENT,
  RESOURCE_POLICY_WRITES,
  RETAG,
  TAGGED_CREATES,
  TEARDOWN_BLOCKERS,
  UNTAG,
} from "./actions.js";
import {
  BOUNDARY_ARN_ANY,
  checkAccount,
  checkOrg,
  checkOrgPath,
  checkRegion,
  checkRun,
  flagArns,
  flagPrefix,
  footholdArns,
  ProofRenderError,
  RUN_TAG,
  WARDEN_AND_RUN_ARNS,
} from "./names.js";
import { actionsOverlap, type PolicyDoc, type Statement } from "./policy-eval.js";
import { SECRET_BEARING_READS } from "./secret-reads.js";

// The permissions boundary `wardensec-proof-boundary`, the ceiling on every attacker-reachable principal of a run.
// An allow-list (A1 metadata reads in scope, A2 everything on flags) whose every refusal is an explicit Deny, so no
// mirrored policy, session policy or later attach can lift it.
// - D3Keys: reading a flag secret makes Secrets Manager call kms:Decrypt with a key that cannot be a flag, so decrypt
//   is refused unless the encryption context names this run's flag secret. That context is authenticated into the
//   ciphertext, so naming it decrypts nothing else; a bare decrypt has no context and fails.
// - A3: a principal is created only with this boundary, matched as an ARN part by part so no look-alike whose path
//   holds a colon passes.
// - DWindowStart / DWindowEnd: a chained assume into a flag role and the leaked-key user's key carry no session
//   policy, so the window lives here too. Teardown runs as the run session (R1b), which this boundary does not bind.
// IAM has no condition key for a new role's trust, so the judge (runner/judge.ts trustProblem) refuses any trust
// naming more than this run's own footholds and flag roles in the role's account.

export interface BoundaryParams {
  run: string;
  /** The customer's AWS organisation id. */
  orgId: string;
  /** OU paths for a partial scope (`o-.../r-.../ou-.../`); empty means the whole organisation. */
  orgPaths: readonly string[];
  /** Accounts inside the scope's OUs that the order leaves out; at most MAX_EXCLUDED. */
  excludedAccounts: readonly string[];
  regions: readonly string[];
  /** The metadata reads the pack needs; a subset of A1_READS (all of it when absent). */
  reads?: readonly string[];
  /** The signed window, ISO 8601 UTC instants; every bounded call outside [start, end] is refused. */
  window: { start: string; end: string };
}

export const MAX_EXCLUDED = 8;
/** AWS's cap on a managed policy, in characters; the boundary is measured as the minified text the arena carries. */
export const BOUNDARY_MAX = 6144;
/** The one action the off-flag deny spares beyond the metadata reads, refused by its own statement (D3Keys). */
export const FLAG_SECRET_DECRYPT = "kms:Decrypt";
/** The most OU paths a partial scope may name; the boundary at this many, and eight exclusions, fits its cap. */
export const MAX_ORG_PATHS = 10;

/** Refuses a read list that is not a subset of A1_READS or that touches a secret-bearing or data read. */
export function checkReads(reads: readonly string[]): readonly string[] {
  const known = new Set(A1_READS);
  for (const r of reads) {
    if (!known.has(r)) throw new ProofRenderError(`${r} is not one of the boundary's metadata reads`);
    const bad = [...SECRET_BEARING_READS, ...DATA_READS].find((d) => actionsOverlap(d, r));
    if (bad !== undefined) throw new ProofRenderError(`${r} overlaps the data or secret-bearing read ${bad}`);
  }
  return [...new Set(reads)];
}

export function checkScope(p: BoundaryParams): void {
  checkRun(p.run);
  checkOrg(p.orgId);
  if (p.orgPaths.length > MAX_ORG_PATHS)
    throw new ProofRenderError(
      `the scope names ${p.orgPaths.length} OUs; at most ${MAX_ORG_PATHS}, so choose a parent OU`,
    );
  for (const o of p.orgPaths) {
    checkOrgPath(o);
    if (!o.startsWith(`${p.orgId}/`)) throw new ProofRenderError(`${o} is not a path in ${p.orgId}`);
  }
  if (p.excludedAccounts.length > MAX_EXCLUDED)
    throw new ProofRenderError(
      `the scope leaves out ${p.excludedAccounts.length} accounts; at most ${MAX_EXCLUDED} can be written into the boundary, so choose OUs instead`,
    );
  for (const a of p.excludedAccounts) checkAccount(a);
  if (p.regions.length === 0) throw new ProofRenderError("the scope names no Region");
  for (const r of p.regions) checkRegion(r);
  const iso = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
  for (const t of [p.window.start, p.window.end])
    if (!iso.test(t) || Number.isNaN(Date.parse(t))) throw new ProofRenderError(`"${t}" is not a UTC instant`);
  if (Date.parse(p.window.end) <= Date.parse(p.window.start))
    throw new ProofRenderError("the window ends before it starts");
}

/** The scope statements the boundary and every foothold session policy share. */
export function scopeStatements(p: BoundaryParams): Statement[] {
  const st: Statement[] = [
    p.orgPaths.length === 0
      ? {
          Sid: "D2Org",
          Effect: "Deny",
          NotAction: [...ORG_KEY_ABSENT],
          Resource: "*",
          Condition: { StringNotEquals: { "aws:ResourceOrgID": p.orgId } },
        }
      : {
          // A path begins with the organisation id, so a resource outside the organisation matches no path.
          Sid: "D2OrgPaths",
          Effect: "Deny",
          NotAction: [...ORG_KEY_ABSENT],
          Resource: "*",
          Condition: { "ForAllValues:StringNotLike": { "aws:ResourceOrgPaths": p.orgPaths.map((o) => `${o}*`) } },
        },
  ];
  if (p.excludedAccounts.length > 0)
    st.push({
      Sid: "D2Excluded",
      Effect: "Deny",
      Action: "*",
      Resource: "*",
      Condition: { StringEquals: { "aws:ResourceAccount": [...p.excludedAccounts] } },
    });
  st.push({
    Sid: "D2Regions",
    Effect: "Deny",
    NotAction: ["iam:*", "sts:*"],
    Resource: "*",
    Condition: { StringNotEquals: { "aws:RequestedRegion": [...p.regions] } },
  });
  return st;
}

/** The encryption context Secrets Manager puts on every flag secret's decrypt: the secret's own ARN. */
export const SECRET_CONTEXT_KEY = "kms:EncryptionContext:SecretARN";
export const flagSecretArns = (run: string): string => `arn:aws:secretsmanager:*:*:secret:${flagPrefix(run)}*`;

export function renderBoundary(p: BoundaryParams): PolicyDoc {
  checkScope(p);
  const reads = checkReads(p.reads ?? A1_READS);
  const flags = flagArns(p.run);
  const st: Statement[] = [
    // A1 plus A2 as one allow and the deny that takes back everything but the reads off flags.
    { Sid: "A1A2", Effect: "Allow", Action: "*", Resource: "*" },
    { Sid: "OffFlagsOnlyReads", Effect: "Deny", NotAction: [...reads, FLAG_SECRET_DECRYPT], NotResource: flags },
    {
      Sid: "D3Keys",
      Effect: "Deny",
      Action: FLAG_SECRET_DECRYPT,
      Resource: "*",
      Condition: { StringNotLike: { [SECRET_CONTEXT_KEY]: flagSecretArns(p.run) } },
    },
    { Sid: "D1Never", Effect: "Deny", Action: "*", Resource: [...WARDEN_AND_RUN_ARNS, ...footholdArns(p.run)] },
    {
      Sid: "DWindowStart",
      Effect: "Deny",
      Action: "*",
      Resource: "*",
      Condition: { DateLessThan: { "aws:CurrentTime": p.window.start } },
    },
    {
      Sid: "DWindowEnd",
      Effect: "Deny",
      Action: "*",
      Resource: "*",
      Condition: { DateGreaterThan: { "aws:CurrentTime": p.window.end } },
    },
    ...scopeStatements(p),
    {
      Sid: "EvenOnFlags",
      Effect: "Deny",
      Action: [
        "iam:*PermissionsBoundary",
        ...TEARDOWN_BLOCKERS,
        ...RESOURCE_POLICY_WRITES,
        ...BUCKET_TAGGING,
        ...IDENTITY_ON_FLAGS,
      ],
      Resource: "*",
    },
    {
      Sid: "A2Tagged",
      Effect: "Deny",
      Action: [...TAGGED_CREATES],
      Resource: "*",
      Condition: { StringNotEquals: { [`aws:RequestTag/${RUN_TAG}`]: p.run } },
    },
    {
      Sid: "A2KeepTag",
      Effect: "Deny",
      Action: [...UNTAG],
      Resource: "*",
      Condition: { "ForAnyValue:StringEquals": { "aws:TagKeys": RUN_TAG } },
    },
    {
      Sid: "A2NoRetag",
      Effect: "Deny",
      Action: [...RETAG],
      Resource: "*",
      Condition: {
        StringNotEquals: { [`aws:RequestTag/${RUN_TAG}`]: p.run },
        Null: { [`aws:RequestTag/${RUN_TAG}`]: "false" },
      },
    },
    {
      Sid: "A3Bounded",
      Effect: "Deny",
      Action: ["iam:CreateRole", "iam:CreateUser"],
      Resource: "*",
      Condition: { ArnNotLike: { "iam:PermissionsBoundary": BOUNDARY_ARN_ANY } },
    },
  ];
  const doc: PolicyDoc = { Version: "2012-10-17", Statement: st };
  const size = JSON.stringify(doc).length;
  if (size > BOUNDARY_MAX)
    throw new ProofRenderError(
      `the boundary for this scope is ${size} characters, over AWS's ${BOUNDARY_MAX}; name fewer Regions or OUs`,
    );
  return doc;
}
